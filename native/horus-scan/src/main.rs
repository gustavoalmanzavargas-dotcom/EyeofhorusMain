// horus-scan: native scan sidecar for the Cyverax Horus Shield endpoint agent.
//
// Why a sidecar process (never FFI into Node): the agent stays a single
// zero-dependency .mjs; this binary is optional. If it is missing, the
// wrong architecture, fails its integrity check, or errors, the agent
// falls back to the identical JavaScript implementation. Outputs are
// JSON lines whose parsed values match the JS implementation exactly
// (feature vectors are the same doubles; see
// scripts/phase18-native-scan-e2e.mjs golden tests).
//
// Subcommands:
//   --version                      -> {"name":"horus-scan","version":..,"protocol":1}
//   scan --max-files N [--skip-prefix P]... -- ROOT...
//       Parallel walk + SHA-256 of every file (same skip rules and caps
//       as the agent's walkFiles: symlinks skipped, proc/sys/dev/run/
//       node_modules/.git dirs skipped, files >512MB skipped).
//       One {"path","sha256","size"} line per file in walk order, then
//       {"done":true,"filesScanned":N,"truncated":bool}.
//   features                       (NUL-separated paths on stdin)
//       One {"path","sha256","features":[24 numbers]|null} line per
//       path, in input order. Features replicate neuralFileFeatures.
//   hash                           (NUL-separated paths on stdin)
//       Parallel SHA-256 of exactly the named files (phase 19: FIM
//       baselines/checks, canary checks, snapshot manifest + rollback
//       verification). One {"path","sha256","size","error"} line per
//       path, in input order; error is null on success, otherwise a
//       short reason and sha256 is "". No walk, no skip rules: the
//       agent names every file, so a missing/unreadable file is
//       reported, never silently dropped.
//   deep --cap N -- PATH
//       {"path","size","scannedBytes","truncated","sha256","magic",
//        "entropy","findings":[{"id","label","severity"}]}
//       replicating the string/heuristic part of deepScanFile (YARA is
//       still run by the agent). sha256 is "" when size > 64MB, exactly
//       like the JS implementation.
//
// The binary never ships file content anywhere; it only prints hashes,
// feature vectors, and rule ids to its parent (the agent) on stdout.

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PROTOCOL: u32 = 1;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FEATURE_BYTES: u64 = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Small JSON writer (paths are lossy UTF-8, same as Node fs strings).
// ---------------------------------------------------------------------------
fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}
fn json_f64(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string(); // also normalises -0 like JSON.stringify
    }
    if !v.is_finite() {
        return "null".to_string(); // JSON.stringify(Infinity/NaN) === "null"
    }
    // Rust's Display for f64 is shortest round-trip, same double back.
    format!("{}", v)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
fn hash_file(path: &Path) -> Option<(String, u64)> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total: u64 = 0;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                total += n as u64;
            }
            Err(_) => return None,
        }
    }
    Some((hex(&h.finalize()), total))
}

fn threads() -> usize {
    std::env::var("EOH_NATIVE_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n: &usize| n >= 1 && n <= 64)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(1, 8)
        })
}

/// Parallel map preserving input order.
fn par_map<T, F>(items: &[PathBuf], f: F) -> Vec<Option<T>>
where
    T: Send,
    F: Fn(&Path) -> Option<T> + Sync,
{
    let n = items.len();
    let mut results: Vec<Option<T>> = Vec::with_capacity(n);
    results.resize_with(n, || None);
    if n == 0 {
        return results;
    }
    let workers = threads().min(n);
    if workers <= 1 {
        for (i, p) in items.iter().enumerate() {
            results[i] = f(p);
        }
        return results;
    }
    let next = AtomicUsize::new(0);
    // SAFETY-free approach: each worker returns its (index, value) pairs.
    let f = &f;
    let next = &next;
    let collected: Vec<Vec<(usize, Option<T>)>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            handles.push(scope.spawn(move || {
                let mut mine = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    mine.push((i, f(&items[i])));
                }
                mine
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    for chunk in collected {
        for (i, v) in chunk {
            results[i] = v;
        }
    }
    results
}

// ---------------------------------------------------------------------------
// scan: walk (agent walkFiles semantics) + parallel SHA-256
// ---------------------------------------------------------------------------
const SKIP_DIRS: [&str; 6] = ["proc", "sys", "dev", "run", "node_modules", ".git"];

fn walk(roots: &[String], skip_prefixes: &[String], max_files: usize) -> (Vec<PathBuf>, bool) {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<PathBuf> = roots.iter().map(PathBuf::from).collect();
    while let Some(p) = stack.pop() {
        let md = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            let base = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            if SKIP_DIRS.contains(&base.as_str()) && p != Path::new("/") {
                continue;
            }
            let pstr = p.to_string_lossy();
            if skip_prefixes.iter().any(|pre| !pre.is_empty() && pstr.starts_with(pre.as_str())) {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(&p) {
                for e in entries.flatten() {
                    stack.push(e.path());
                }
            }
        } else if md.is_file() {
            if md.len() > MAX_HASH_BYTES {
                continue;
            }
            files.push(p);
            if files.len() >= max_files {
                truncated = true;
                break;
            }
        }
    }
    (files, truncated)
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut max_files: usize = 200_000;
    let mut skip_prefixes: Vec<String> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let mut i = 0;
    let mut rest = false;
    while i < args.len() {
        let a = &args[i];
        if rest {
            roots.push(a.clone());
        } else if a == "--" {
            rest = true;
        } else if a == "--max-files" && i + 1 < args.len() {
            max_files = args[i + 1].parse().unwrap_or(200_000).max(1);
            i += 1;
        } else if a == "--skip-prefix" && i + 1 < args.len() {
            skip_prefixes.push(args[i + 1].clone());
            i += 1;
        } else {
            roots.push(a.clone());
        }
        i += 1;
    }
    let (files, truncated) = walk(&roots, &skip_prefixes, max_files);
    let hashes = par_map(&files, |p| hash_file(p));
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut scanned = 0usize;
    for (p, h) in files.iter().zip(hashes.iter()) {
        if let Some((sha, size)) = h {
            let mut line = String::with_capacity(160);
            line.push_str("{\"path\":");
            json_escape(&p.to_string_lossy(), &mut line);
            line.push_str(",\"sha256\":\"");
            line.push_str(sha);
            line.push_str(&format!("\",\"size\":{}}}\n", size));
            let _ = out.write_all(line.as_bytes());
            scanned += 1;
        }
    }
    let _ = writeln!(
        out,
        "{{\"done\":true,\"filesScanned\":{},\"truncated\":{}}}",
        scanned, truncated
    );
    0
}

// ---------------------------------------------------------------------------
// Neural file features (exact replica of neuralFileFeatures in the agent)
// ---------------------------------------------------------------------------
const NEURAL_SUSPICIOUS: [&str; 37] = [
    "virtualalloc", "writeprocessmemory", "createremotethread", "shellcode",
    "mimikatz", "sekurlsa", "lsass", "ransom", "bitcoin", "wallet.dat",
    "vssadmin", "shadow copy", "bcdedit", "powershell -enc", "encodedcommand",
    "frombase64string", "downloadstring", "invoke-expression", "iex(",
    "wscript.shell", "cmd.exe /c", "reg add", "schtasks /create",
    "cryptencrypt", "aesencrypt", "keylogger", "getasynckeystate", "socket",
    "connect(", "reverse shell", "bind shell", "cobalt", "meterpreter",
    "beacon", "c2", "exfiltrat", "credential dump",
];

fn entropy_of(counts: &[u64; 256], len: usize) -> f64 {
    if len == 0 {
        return 0.0;
    }
    let mut h = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / len as f64;
            h -= p * p.log2();
        }
    }
    h
}
fn entropy(buf: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    entropy_of(&counts, buf.len())
}

// Feature needle search (suspicious + import DLLs + packer names = 49
// patterns, one bit each): SIMD memmem (memchr crate) over an
// ASCII-lowercased copy, skipping patterns already found. Benchmarked
// faster than an Aho-Corasick automaton on the phase-18 corpus
// (docs in native/README.md). Needles contain no '\n', so searching
// the buffer and each wide string separately is equivalent to
// searching the JS lowerText (buffer + '\n' + wide strings joined).
const IMPORT_DLLS: [&str; 7] = ["kernel32", "ntdll", "ws2_32", "wininet", "advapi32", "user32", "shell32"];
const PACKER_NAMES: [&str; 5] = ["upx", "aspack", "themida", "vmprotect", "packed"];
const FEATURE_PATTERNS: usize = 37 + 7 + 5;
fn feature_patterns() -> [&'static str; FEATURE_PATTERNS] {
    let mut pats = [""; FEATURE_PATTERNS];
    pats[..37].copy_from_slice(&NEURAL_SUSPICIOUS);
    pats[37..44].copy_from_slice(&IMPORT_DLLS);
    pats[44..].copy_from_slice(&PACKER_NAMES);
    pats
}
fn needle_scan(lower: &[u8], mask: &mut u64) {
    for (i, pat) in feature_patterns().iter().enumerate() {
        if *mask & (1u64 << i) == 0
            && memchr::memmem::find(lower, pat.as_bytes()).is_some()
        {
            *mask |= 1u64 << i;
        }
    }
}

fn is_printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}


/// Wide strings (?:[\x20-\x7e]\x00){4,} with JS regex scan semantics.
/// Zero bytes are located with SIMD memchr; each maximal run of
/// (printable, 0) pairs is extended around the first zero found in it.
/// A run shorter than 4 pairs cannot contain a shifted match (the
/// shifted alignment starts on a zero byte), so skipping it is exact.
fn wide_strings(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for z in memchr::memchr_iter(0, buf) {
        if z == 0 || z < cursor || !is_printable(buf[z - 1]) {
            continue;
        }
        // Extend backwards over complete pairs.
        let mut start = z - 1;
        while start >= cursor + 2 && buf[start - 1] == 0 && is_printable(buf[start - 2]) {
            start -= 2;
        }
        if start < cursor {
            continue;
        }
        // Extend forwards over complete pairs.
        let mut end = z + 1;
        while end + 1 < buf.len() && is_printable(buf[end]) && buf[end + 1] == 0 {
            end += 2;
        }
        let chars = (end - start) / 2;
        if chars >= 4 {
            out.push((0..chars).map(|k| buf[start + 2 * k]).collect());
        }
        cursor = end;
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return needle.is_empty();
    }
    let first = needle[0];
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|&b| b == first) {
            Some(off) => {
                let at = i + off;
                if &hay[at..at + needle.len()] == needle {
                    return true;
                }
                i = at + 1;
            }
            None => return false,
        }
    }
    false
}

fn is_js_space(b: u8) -> bool {
    // In latin1 text JS \s covers \t\n\v\f\r, space and U+00A0.
    matches!(b, 9 | 10 | 11 | 12 | 13 | 32 | 160)
}

/// (lowerText.match(/https?:\/\/[^\s"'<>]+/g) || []).length
fn url_count(lower: &[u8]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lower.len() {
        let start = if lower[i] != b'h' && lower[i] != b'H' {
            None
        } else if lower.len() - i >= 8
            && lower[i..i + 8].eq_ignore_ascii_case(b"https://") {
            Some(i + 8)
        } else if lower.len() - i >= 7
            && lower[i..i + 7].eq_ignore_ascii_case(b"http://") {
            Some(i + 7)
        } else {
            None
        };
        if let Some(mut j) = start {
            let body_start = j;
            while j < lower.len() && !is_js_space(lower[j]) && !matches!(lower[j], b'"' | b'\'' | b'<' | b'>') {
                j += 1;
            }
            if j > body_start {
                count += 1;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// (lowerText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).length
/// with regex backtracking semantics.
fn ip_count(lower: &[u8]) -> usize {
    fn try_match(s: &[u8], start: usize) -> Option<usize> {
        // \b before: start is word char, prev is not (checked by caller).
        fn group(s: &[u8], pos: usize, groups_left: usize) -> Option<usize> {
            // \d{1,3} greedy with backtracking
            let mut digits = 0;
            while digits < 3 && pos + digits < s.len() && s[pos + digits].is_ascii_digit() {
                digits += 1;
            }
            let mut take = digits;
            while take >= 1 {
                let after = pos + take;
                if groups_left > 1 {
                    if after < s.len() && s[after] == b'.' {
                        if let Some(end) = group(s, after + 1, groups_left - 1) {
                            return Some(end);
                        }
                    }
                } else {
                    // trailing \b: next char must not be a word char
                    if after >= s.len() || !is_word(s[after]) {
                        return Some(after);
                    }
                }
                take -= 1;
            }
            None
        }
        group(s, start, 4)
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lower.len() {
        if lower[i].is_ascii_digit() && (i == 0 || !is_word(lower[i - 1])) {
            if let Some(end) = try_match(lower, i) {
                count += 1;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    count
}


fn ext_in(filename_lower: &str, exts: &[&str]) -> bool {
    // /\.(ext|...)$/i  -- JS $ also matches before a trailing \n; a
    // filename ending in \n is pathological; strip one trailing \n.
    let name = filename_lower.strip_suffix('\n').unwrap_or(filename_lower);
    exts.iter().any(|e| {
        name.len() > e.len() + 1
            && name.ends_with(e)
            && name.as_bytes()[name.len() - e.len() - 1] == b'.'
    })
}

fn features_for(path: &Path) -> Option<(String, Option<Vec<f64>>)> {
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() {
        return Some((String::new(), None));
    }
    if md.len() > MAX_FEATURE_BYTES {
        let (sha, _) = hash_file(path)?;
        return Some((sha, None));
    }
    let buf = std::fs::read(path).ok()?;
    Some((sha256_hex(&buf), Some(compute_features(path, &buf))))
}

fn compute_features(path: &Path, buf: &[u8]) -> Vec<f64> {
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let filename_lower = filename.to_ascii_lowercase();
    let size = buf.len();

    // Single pass: histogram, printable/zero/high, per-4096 chunk
    // entropies, ASCII string stats, base64-blob bytes.
    let mut counts = [0u64; 256];
    let mut chunk_counts = [0u64; 256];
    let mut chunk_len = 0usize;
    let mut chunk_entropies: Vec<f64> = Vec::with_capacity(size / 4096 + 1);
    let (mut printable, mut zeros, mut high) = (0usize, 0usize, 0usize);
    let (mut str_count, mut str_total, mut str_run) = (0usize, 0usize, 0usize);
    let (mut b64_total, mut b64_run) = (0usize, 0usize);
    for (idx, &b) in buf.iter().enumerate() {
        counts[b as usize] += 1;
        chunk_counts[b as usize] += 1;
        chunk_len += 1;
        if chunk_len == 4096 {
            chunk_entropies.push(entropy_of(&chunk_counts, 4096));
            chunk_counts = [0u64; 256];
            chunk_len = 0;
        }
        if b == 0 { zeros += 1; }
        if b >= 0x80 { high += 1; }
        if is_printable(b) {
            printable += 1;
            str_run += 1;
        } else {
            if matches!(b, 9 | 10 | 13) { printable += 1; }
            if str_run >= 4 { str_count += 1; str_total += str_run; }
            str_run = 0;
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
            b64_run += 1;
        } else {
            if b64_run >= 120 {
                b64_total += b64_run;
                if b == b'=' {
                    b64_total += 1;
                    if buf.get(idx + 1) == Some(&b'=') { b64_total += 1; }
                }
            }
            b64_run = 0;
        }
    }
    if chunk_len > 0 {
        chunk_entropies.push(entropy_of(&chunk_counts, chunk_len));
    }
    if str_run >= 4 { str_count += 1; str_total += str_run; }
    if b64_run >= 120 { b64_total += b64_run; }
    let ent = entropy_of(&counts, size);
    let max_chunk = chunk_entropies.iter().cloned().fold(0.0f64, f64::max);
    let mean_chunk = if chunk_entropies.is_empty() {
        0.0
    } else {
        chunk_entropies.iter().sum::<f64>() / chunk_entropies.len() as f64
    };
    let entropy_std = if chunk_entropies.is_empty() {
        0.0
    } else {
        (chunk_entropies.iter().map(|e| (e - mean_chunk).powi(2)).sum::<f64>()
            / chunk_entropies.len() as f64)
            .sqrt()
    };

    let wide = wide_strings(buf);
    let wide_count = wide.len();
    let wide_total: usize = wide.iter().map(|s| s.len()).sum();
    let all_count = str_count + wide_count;
    let all_total = str_total + wide_total;

    // Needle hits + URL/IP counts over buffer and wide strings (see the
    // needle-search note: equivalent to scanning JS lowerText).
    let lower: Vec<u8> = buf.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut mask: u64 = 0;
    needle_scan(&lower, &mut mask);
    let mut urls = url_count(&lower);
    let mut ips = ip_count(&lower);
    for w in &wide {
        let wlower: Vec<u8> = w.iter().map(|b| b.to_ascii_lowercase()).collect();
        needle_scan(&wlower, &mut mask);
        urls += url_count(&wlower);
        ips += ip_count(&wlower);
    }
    let suspicious_hits = (mask & ((1u64 << NEURAL_SUSPICIOUS.len()) - 1)).count_ones() as usize;
    let b64 = b64_total;

    let is_pe = size > 0x40 && buf[0] == 0x4d && buf[1] == 0x5a;
    let (mut pe_sections, mut pe_max_section_entropy, mut pe_exec, mut overlay) =
        (0f64, 0f64, 0f64, 0f64);
    let mut file_type = "unknown";
    if is_pe {
        file_type = "pe";
        let u32le = |off: usize| -> u32 {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        };
        let u16le = |off: usize| -> u16 { u16::from_le_bytes([buf[off], buf[off + 1]]) };
        let pe_off = u32le(0x3c) as usize;
        if pe_off + 24 <= size && &buf[pe_off..pe_off + 4] == b"PE\0\0" {
            pe_sections = u16le(pe_off + 6) as f64;
            let opt_size = u16le(pe_off + 20) as usize;
            let sec_table = pe_off + 24 + opt_size;
            let mut last_end = 0usize;
            for i in 0..std::cmp::min(pe_sections as usize, 32) {
                let off = sec_table + i * 40;
                if off + 40 > size {
                    break;
                }
                let raw_size = u32le(off + 16) as usize;
                let raw_ptr = u32le(off + 20) as usize;
                if u32le(off + 36) & 0x2000_0000 != 0 {
                    pe_exec += 1.0;
                }
                if raw_ptr < size && raw_size > 0 {
                    let end = std::cmp::min(size, raw_ptr.saturating_add(raw_size));
                    pe_max_section_entropy =
                        pe_max_section_entropy.max(entropy(&buf[raw_ptr..end]));
                    last_end = last_end.max(raw_ptr.saturating_add(raw_size));
                }
            }
            if last_end > 0 && last_end < size {
                overlay = (size - last_end) as f64 / size as f64;
            }
        }
    }
    let is_elf = size > 4 && buf[0] == 0x7f && buf[1] == 0x45 && buf[2] == 0x4c && buf[3] == 0x46;
    if is_elf {
        file_type = "elf";
    }
    let head = &buf[..std::cmp::min(512, size)];
    let head_lower: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    let is_script = head.starts_with(b"#!")
        || contains(&head_lower, b"<?php")
        || contains(&head_lower, b"<script")
        || contains(&head_lower, b"powershell")
        || regex_word_call(&head_lower, b"function")
        || regex_word_call(&head_lower, b"import")
        || ext_in(&filename_lower, &["ps1", "bat", "cmd", "vbs", "js", "sh", "py", "pl", "rb"]);
    if file_type == "unknown" && is_script {
        file_type = "script";
    }
    if file_type == "unknown" && printable as f64 / std::cmp::max(1, size) as f64 > 0.95 {
        file_type = "text";
    }
    let import_strings = ((mask >> NEURAL_SUSPICIOUS.len())
        & ((1u64 << IMPORT_DLLS.len()) - 1)).count_ones() as usize;
    let packed = (if ent > 7.2 { 1 } else { 0 })
        + (if pe_max_section_entropy > 7.5 { 1 } else { 0 })
        + (if mask >> (NEURAL_SUSPICIOUS.len() + IMPORT_DLLS.len()) != 0 { 1 } else { 0 })
        + (if overlay > 0.3 { 1 } else { 0 });
    let extension_mismatch = if (ext_in(
        &filename_lower,
        &["txt", "md", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "json", "xml", "log", "png", "jpg", "jpeg", "gif"],
    ) && (is_pe || is_elf))
        || (ext_in(
            &filename_lower,
            &["exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "elf", "so", "dylib"],
        ) && file_type == "text")
    {
        1.0
    } else {
        0.0
    };

    let denom = std::cmp::max(1, size) as f64;
    vec![
        (size as f64 + 1.0).log10(),
        ent,
        max_chunk,
        entropy_std,
        printable as f64 / denom,
        zeros as f64 / denom,
        high as f64 / denom,
        all_count as f64 / (size as f64 / 1024.0).max(1.0),
        if all_count > 0 { all_total as f64 / all_count as f64 } else { 0.0 },
        suspicious_hits as f64 / NEURAL_SUSPICIOUS.len() as f64,
        std::cmp::min(urls, 50) as f64,
        std::cmp::min(ips, 50) as f64,
        if is_pe { 1.0 } else { 0.0 },
        if is_elf { 1.0 } else { 0.0 },
        if is_script { 1.0 } else { 0.0 },
        pe_sections,
        pe_max_section_entropy,
        pe_exec,
        import_strings as f64,
        overlay,
        extension_mismatch,
        packed as f64,
        b64 as f64 / denom,
        0.0,
    ]
}

/// /function\s+\w+\s*\(/i or /import\s+\w+/i on already-lowercased head.
/// For "function" the trailing \s*\( is required; for "import" it is not.
fn regex_word_call(head_lower: &[u8], keyword: &[u8]) -> bool {
    let mut i = 0usize;
    while i + keyword.len() <= head_lower.len() {
        if &head_lower[i..i + keyword.len()] == keyword {
            let mut j = i + keyword.len();
            let ws_start = j;
            while j < head_lower.len() && is_js_space(head_lower[j]) {
                j += 1;
            }
            if j > ws_start {
                let word_start = j;
                while j < head_lower.len() && is_word(head_lower[j]) {
                    j += 1;
                }
                if j > word_start {
                    if keyword == b"import" {
                        return true;
                    }
                    let mut k = j;
                    while k < head_lower.len() && is_js_space(head_lower[k]) {
                        k += 1;
                    }
                    if k < head_lower.len() && head_lower[k] == b'(' {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn read_nul_paths() -> Option<Vec<PathBuf>> {
    let mut input = Vec::new();
    if std::io::stdin().read_to_end(&mut input).is_err() {
        return None;
    }
    Some(
        input
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(String::from_utf8_lossy(s).into_owned()))
            .collect(),
    )
}

fn cmd_hash() -> i32 {
    let paths = match read_nul_paths() {
        Some(p) => p,
        None => return 1,
    };
    // Per-file result: (sha256, bytes hashed) or a short error reason.
    // Directories are refused explicitly (hashing one is a caller bug;
    // on some platforms opening a directory succeeds and reads fail).
    let results = par_map(&paths, |p| -> Option<Result<(String, u64), String>> {
        let r = match std::fs::metadata(p) {
            Ok(m) if m.is_dir() => Err("is a directory".to_string()),
            Ok(_) => hash_file(p).ok_or_else(|| "unreadable".to_string()),
            Err(e) => Err(if e.kind() == std::io::ErrorKind::NotFound {
                "not found".to_string()
            } else {
                "unreadable".to_string()
            }),
        };
        Some(r)
    });
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for (p, r) in paths.iter().zip(results.iter()) {
        let mut line = String::with_capacity(192);
        line.push_str("{\"path\":");
        json_escape(&p.to_string_lossy(), &mut line);
        match r {
            Some(Ok((sha, size))) => {
                line.push_str(",\"sha256\":\"");
                line.push_str(sha);
                line.push_str(&format!("\",\"size\":{},\"error\":null}}", size));
            }
            Some(Err(reason)) => {
                line.push_str(",\"sha256\":\"\",\"size\":0,\"error\":");
                json_escape(reason, &mut line);
                line.push('}');
            }
            None => line.push_str(",\"sha256\":\"\",\"size\":0,\"error\":\"unreadable\"}"),
        }
        line.push('\n');
        let _ = out.write_all(line.as_bytes());
    }
    0
}

fn cmd_features() -> i32 {
    let paths = match read_nul_paths() {
        Some(p) => p,
        None => return 1,
    };
    let results = par_map(&paths, |p| features_for(p));
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for (p, r) in paths.iter().zip(results.iter()) {
        let mut line = String::with_capacity(512);
        line.push_str("{\"path\":");
        json_escape(&p.to_string_lossy(), &mut line);
        match r {
            Some((sha, feats)) => {
                line.push_str(",\"sha256\":\"");
                line.push_str(sha);
                line.push_str("\",\"features\":");
                match feats {
                    Some(v) => {
                        line.push('[');
                        for (i, x) in v.iter().enumerate() {
                            if i > 0 {
                                line.push(',');
                            }
                            line.push_str(&json_f64(*x));
                        }
                        line.push(']');
                    }
                    None => line.push_str("null"),
                }
            }
            _ => line.push_str(",\"sha256\":\"\",\"features\":null"),
        }
        line.push_str("}\n");
        let _ = out.write_all(line.as_bytes());
    }
    0
}

// ---------------------------------------------------------------------------
// deep: replica of deepScanFile's string/heuristic rules.
// Text views: ascii = latin1 bytes; utf16 = UTF-16LE code units mapped to
// bytes (ASCII kept, JS whitespace -> space, everything else -> 0x80
// sentinel which matches "." / "[^\n]" but no literal/class in the rules).
// Case-insensitive rules run on ASCII-lowercased views.
// ---------------------------------------------------------------------------
fn ascii_view(buf: &[u8]) -> Vec<u8> {
    buf.iter()
        .map(|&b| if b == 160 { b' ' } else if b >= 128 { 0x80 } else { b })
        .collect()
}
fn utf16_view(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len() / 2);
    let mut i = 0;
    while i + 1 < buf.len() {
        let unit = u16::from_le_bytes([buf[i], buf[i + 1]]);
        out.push(match unit {
            9 | 10 | 11 | 12 | 13 | 32 | 160 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029
            | 0x202f | 0x205f | 0x3000 | 0xfeff => {
                if unit == 10 { b'\n' } else { b' ' }
            }
            0..=127 => unit as u8,
            _ => 0x80,
        });
        i += 2;
    }
    out
}
fn lower_view(v: &[u8]) -> Vec<u8> {
    v.iter().map(|b| b.to_ascii_lowercase()).collect()
}

fn positions(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > hay.len() {
        return out;
    }
    let mut i = 0usize;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|&b| b == needle[0]) {
            Some(off) => {
                let at = i + off;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                }
                i = at + 1;
            }
            None => break,
        }
    }
    out
}

/// exists A ... B with gap (chars between end of A and start of B) <= max_gap,
/// optionally forbidding '\n' (and extra byte) inside the gap.
fn within(hay: &[u8], a: &[u8], bs: &[&[u8]], max_gap: usize, forbid: &[u8]) -> bool {
    let a_pos = positions(hay, a);
    if a_pos.is_empty() {
        return false;
    }
    for b in bs {
        for bp in positions(hay, b) {
            for &ap in &a_pos {
                let a_end = ap + a.len();
                if bp >= a_end && bp - a_end <= max_gap {
                    if forbid.is_empty()
                        || !hay[a_end..bp].iter().any(|c| forbid.contains(c))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}
fn any_contains(hay: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|n| contains(hay, n))
}

/// \s+ after position p (at least one), returns end or None.
fn skip_ws(hay: &[u8], mut p: usize, min_one: bool) -> Option<usize> {
    let start = p;
    while p < hay.len() && is_js_space(hay[p]) {
        p += 1;
    }
    if min_one && p == start {
        None
    } else {
        Some(p)
    }
}

fn deep_rule_matches(id: &str, lower: &[u8], raw: &[u8]) -> bool {
    match id {
        "eicar" => contains(raw, b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
        "cred-dumping" => any_contains(lower, &[b"mimikatz", b"sekurlsa", b"lsadump", b"logonpasswords"]),
        "browser-stealer" => {
            any_contains(lower, &[b"cryptunprotectdata", b"lazagne", b"sharpchrome", b"firefox_decrypt"])
                || [b"login data".as_slice(), b"logins.json", b"key4.db"]
                    .iter()
                    .any(|a| within(lower, a, &[b"dpapi", b"sqlite3", b"decrypt"], 200, &[]))
        }
        "lsass-dump" => {
            contains(lower, b"minidumpwritedump")
                || within(lower, b"comsvcs.dll", &[b"minidump"], 80, b"\n")
                || within(lower, b"procdump", &[b"lsass"], 80, b"\n")
        }
        "reverse-shell" => {
            // /dev/tcp/\d
            positions(lower, b"/dev/tcp/")
                .iter()
                .any(|&p| lower.get(p + 9).map(|c| c.is_ascii_digit()).unwrap_or(false))
                // nc(\.exe)?\s+[^\n]{0,60}\s-e\s
                || positions(lower, b"nc").iter().any(|&p| {
                    let mut q = p + 2;
                    if lower[q..].starts_with(b".exe") {
                        q += 4;
                    }
                    match skip_ws(lower, q, true) {
                        Some(start) => positions(&lower[start..], b"-e")
                            .iter()
                            .any(|&off| {
                                let at = start + off;
                                at - start <= 60
                                    && !lower[start..at].contains(&b'\n')
                                    && at > start
                                    && is_js_space(lower[at - 1])
                                    && lower.get(at + 2).map(|c| is_js_space(*c)).unwrap_or(false)
                            }),
                        None => false,
                    }
                })
                // bash\s+-i\s*>&
                || positions(lower, b"bash").iter().any(|&p| {
                    skip_ws(lower, p + 4, true)
                        .filter(|&q| lower[q..].starts_with(b"-i"))
                        .and_then(|q| skip_ws(lower, q + 2, false))
                        .map(|q| lower[q..].starts_with(b">&"))
                        .unwrap_or(false)
                })
                || within(lower, b"socat", &[b"exec:"], 80, b"\n")
        }
        "download-exec" => {
            any_contains(lower, &[b"downloadstring", b"downloadfile", b"invoke-expression"])
                // iex\s*\(
                || positions(lower, b"iex").iter().any(|&p| {
                    skip_ws(lower, p + 3, false)
                        .map(|q| lower.get(q) == Some(&b'('))
                        .unwrap_or(false)
                })
                // (curl|wget)\b[^\n|]{0,160}\|\s*(sudo\s+)?(ba|z|da)?sh\b
                || [b"curl".as_slice(), b"wget"].iter().any(|kw| {
                    positions(lower, kw).iter().any(|&p| {
                        let after = p + kw.len();
                        if after < lower.len() && is_word(lower[after]) {
                            return false; // \b fails
                        }
                        positions(&lower[after..], b"|").iter().any(|&off| {
                            let pipe = after + off;
                            if pipe - after > 160 || lower[after..pipe].iter().any(|c| *c == b'\n') {
                                return false;
                            }
                            let mut q = match skip_ws(lower, pipe + 1, false) {
                                Some(q) => q,
                                None => return false,
                            };
                            if lower[q..].starts_with(b"sudo") {
                                if let Some(q2) = skip_ws(lower, q + 4, true) {
                                    q = q2;
                                }
                            }
                            for shell in [b"bash".as_slice(), b"zsh", b"dash", b"sh"] {
                                if lower[q..].starts_with(shell) {
                                    let end = q + shell.len();
                                    if end >= lower.len() || !is_word(lower[end]) {
                                        return true;
                                    }
                                }
                            }
                            false
                        })
                    })
                })
        }
        "ransom-note" => {
            any_contains(
                lower,
                &[
                    b"your files have been encrypted",
                    b"your files are encrypted",
                    b"all your files",
                    b"decrypt your files",
                    b"ransom note",
                ],
            ) || [b"pay".as_slice(), b"payment"].iter().any(|a| {
                // pay(ment)?[^\n]{0,40}(bitcoin|btc|monero): the "pay"
                // alternative with gap covering "ment" is equivalent.
                within(lower, a, &[b"bitcoin", b"btc", b"monero"], 40, b"\n")
            })
        }
        "shadow-delete" => {
            // vssadmin[^\n]{0,60}delete\s+shadows
            positions(lower, b"delete").iter().any(|&p| {
                skip_ws(lower, p + 6, true)
                    .map(|q| lower[q..].starts_with(b"shadows"))
                    .unwrap_or(false)
                    && positions(lower, b"vssadmin").iter().any(|&a| {
                        p >= a + 8 && p - (a + 8) <= 60 && !lower[a + 8..p].contains(&b'\n')
                    })
            }) || within(lower, b"wbadmin", &[b"delete"], 60, b"\n")
                // bcdedit[^\n]{0,60}recoveryenabled\s+no
                || positions(lower, b"recoveryenabled").iter().any(|&p| {
                    skip_ws(lower, p + 15, true)
                        .map(|q| lower[q..].starts_with(b"no"))
                        .unwrap_or(false)
                        && positions(lower, b"bcdedit").iter().any(|&a| {
                            p >= a + 7 && p - (a + 7) <= 60 && !lower[a + 7..p].contains(&b'\n')
                        })
                })
        }
        "amsi-bypass" => any_contains(
            lower,
            &[b"amsiscanbuffer", b"amsiinitfailed", b"amsi.dll"],
        ) || within(lower, b"etweventwrite", &[b"patch", b"ret"], 60, b"\n"),
        "process-injection" => {
            any_contains(
                lower,
                &[b"createremotethread", b"ntqueueapcthread", b"queueuserapc"],
            ) || within(lower, b"virtualallocex", &[b"writeprocessmemory"], 400, &[])
        }
        "persistence-write" => {
            // CurrentVersion\Run\b
            positions(lower, b"currentversion\\run").iter().any(|&p| {
                let end = p + 18;
                end >= lower.len() || !is_word(lower[end])
            }) || within(lower, b"authorized_keys", &[b">>", b"append", b"write"], 60, b"\n")
                // crontab\s+-[^\n]{0,40}\|\s*crontab
                || positions(lower, b"crontab").iter().any(|&p| {
                    skip_ws(lower, p + 7, true)
                        .filter(|&q| lower.get(q) == Some(&b'-'))
                        .map(|q| {
                            positions(&lower[q + 1..], b"|").iter().any(|&off| {
                                let pipe = q + 1 + off;
                                pipe - (q + 1) <= 40
                                    && !lower[q + 1..pipe].contains(&b'\n')
                                    && skip_ws(lower, pipe + 1, false)
                                        .map(|r| lower[r..].starts_with(b"crontab"))
                                        .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false)
                })
        }
        "encoded-payload" => {
            // [A-Za-z0-9+/]{400,}={0,2}[\s\S]{0,300}(keyword) -- with
            // backtracking, a keyword starting at k matches iff some
            // base64 run of length >=400 starts at s <= k-400 and
            // k <= run_end + 2 + 300.
            let is_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            let mut runs: Vec<(usize, usize)> = Vec::new();
            let mut i = 0usize;
            while i < raw.len() {
                if is_b64(raw[i]) {
                    let start = i;
                    while i < raw.len() && is_b64(raw[i]) {
                        i += 1;
                    }
                    if i - start >= 400 {
                        runs.push((start, i));
                    }
                } else {
                    i += 1;
                }
            }
            if runs.is_empty() {
                return false;
            }
            let mut keyword_starts: Vec<usize> = Vec::new();
            for kw in [b"frombase64string".as_slice(), b"atob", b"eval"] {
                for p in positions(lower, kw) {
                    let ok = if kw == b"frombase64string" {
                        true
                    } else {
                        skip_ws(lower, p + kw.len(), false)
                            .map(|q| lower.get(q) == Some(&b'('))
                            .unwrap_or(false)
                    };
                    if ok {
                        keyword_starts.push(p);
                    }
                }
            }
            // base64\s+(-d|--decode)
            for p in positions(lower, b"base64") {
                if let Some(q) = skip_ws(lower, p + 6, true) {
                    if lower[q..].starts_with(b"-d") || lower[q..].starts_with(b"--decode") {
                        keyword_starts.push(p);
                    }
                }
            }
            keyword_starts.iter().any(|&k| {
                runs.iter().any(|&(s, e)| k >= s + 400 && k <= e + 302)
            })
        }
        _ => false,
    }
}

const DEEP_RULES: [(&str, u32, &str); 12] = [
    ("eicar", 10, "EICAR test signature"),
    ("cred-dumping", 9, "credential-dumping strings (mimikatz/sekurlsa/lsadump)"),
    ("browser-stealer", 9, "browser credential stealer strings (Login Data / DPAPI / LaZagne)"),
    ("lsass-dump", 9, "LSASS dump strings (comsvcs MiniDump / procdump lsass)"),
    ("reverse-shell", 8, "reverse-shell strings (/dev/tcp, nc -e, bash -i redirect)"),
    ("download-exec", 8, "download-and-execute strings (DownloadString/IEX, curl|sh)"),
    ("ransom-note", 8, "ransom-note strings"),
    ("shadow-delete", 8, "shadow-copy deletion strings (vssadmin/wbadmin/bcdedit)"),
    ("amsi-bypass", 8, "AMSI/ETW bypass strings"),
    ("process-injection", 7, "process-injection API strings (VirtualAllocEx/WriteProcessMemory/CreateRemoteThread)"),
    ("persistence-write", 6, "persistence-write strings (Run key / authorized_keys / crontab)"),
    ("encoded-payload", 6, "long base64 blob with decode/execute keywords"),
];

fn cmd_deep(args: &[String]) -> i32 {
    let mut cap: usize = 8 * 1024 * 1024;
    let mut file: Option<String> = None;
    let mut i = 0;
    let mut rest = false;
    while i < args.len() {
        let a = &args[i];
        if rest {
            file = Some(a.clone());
        } else if a == "--" {
            rest = true;
        } else if a == "--cap" && i + 1 < args.len() {
            cap = args[i + 1].parse().unwrap_or(cap).min(16 * 1024 * 1024);
            i += 1;
        } else {
            file = Some(a.clone());
        }
        i += 1;
    }
    let file = match file {
        Some(f) => f,
        None => {
            eprintln!("usage: horus-scan deep --cap N -- PATH");
            return 2;
        }
    };
    let path = Path::new(&file);
    let md = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => {
            eprintln!("not a file: {}", file);
            return 1;
        }
    };
    let size = md.len();
    let read_len = std::cmp::min(size, cap as u64) as usize;
    let mut buf = vec![0u8; read_len];
    {
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
        let mut filled = 0;
        while filled < read_len {
            match f.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            }
        }
        buf.truncate(filled);
    }
    let ascii = ascii_view(&buf);
    let utf16 = utf16_view(&buf);
    let ascii_lower = lower_view(&ascii);
    let utf16_lower = lower_view(&utf16);
    let mut findings = String::new();
    for (id, sev, label) in DEEP_RULES.iter() {
        if deep_rule_matches(id, &ascii_lower, &ascii)
            || deep_rule_matches(id, &utf16_lower, &utf16)
        {
            if !findings.is_empty() {
                findings.push(',');
            }
            findings.push_str("{\"id\":");
            json_escape(id, &mut findings);
            findings.push_str(",\"label\":");
            json_escape(label, &mut findings);
            findings.push_str(&format!(",\"severity\":{}}}", sev));
        }
    }
    let magic = if buf.len() >= 4 && buf[0] == 0x7f && &buf[1..4] == b"ELF" {
        "ELF"
    } else if buf.len() >= 2 && &buf[0..2] == b"MZ" {
        "PE"
    } else if buf.starts_with(b"#!") {
        "script"
    } else {
        "other"
    };
    let ent = (entropy(&buf[..std::cmp::min(buf.len(), 262144)]) * 1000.0).round() / 1000.0;
    let sha = if size <= 64 * 1024 * 1024 {
        hash_file(path).map(|(s, _)| s).unwrap_or_default()
    } else {
        String::new()
    };
    let mut line = String::with_capacity(512);
    line.push_str("{\"path\":");
    json_escape(&file, &mut line);
    line.push_str(&format!(
        ",\"size\":{},\"scannedBytes\":{},\"truncated\":{},\"sha256\":\"{}\",\"magic\":\"{}\",\"entropy\":{},\"findings\":[{}]}}",
        size,
        buf.len(),
        size > buf.len() as u64,
        sha,
        magic,
        json_f64(ent),
        findings
    ));
    println!("{}", line);
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("--version") | Some("version") => {
            println!(
                "{{\"name\":\"horus-scan\",\"version\":\"{}\",\"protocol\":{}}}",
                VERSION, PROTOCOL
            );
            0
        }
        Some("scan") => cmd_scan(&args[1..]),
        Some("features") => cmd_features(),
        Some("hash") => cmd_hash(),
        Some("deep") => cmd_deep(&args[1..]),
        _ => {
            eprintln!("usage: horus-scan --version | scan --max-files N [--skip-prefix P]... -- ROOT... | features < nul-paths | hash < nul-paths | deep --cap N -- PATH");
            2
        }
    };
    std::process::exit(code);
}

