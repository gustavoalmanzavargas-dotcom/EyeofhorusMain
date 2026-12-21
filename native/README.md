# Native scan sidecar (phases 18-19)

`horus-scan` is a small Rust binary (~0.5 MB, static musl on Linux)
that accelerates the endpoint agent's three scan hot paths:

| Hot path | Before (JS) | With sidecar |
|---|---|---|
| Walk + SHA-256 of up to 200k files | sequential `hashFile` per file | parallel walk + hash (up to 8 threads) |
| Neural file features (24-vector) | many passes + latin1/UTF-16 string copies per file | single-pass stats, SIMD substring search (`memchr`), wide-string scan via SIMD zero search |
| Deep string scan | 12 regexes over ASCII + UTF-16LE copies | linear-time manual matchers over both views |
| Batch hash of named files (phase 19: FIM, canary, snapshot/rollback) | sequential streaming SHA-256 per file | parallel batch (`hash` subcommand), per-file errors reported, never dropped |

It is a **sidecar process, never FFI**: the agent stays a single
zero-dependency `.mjs`, spawns `native/horus-scan[.exe]` beside the
daemon, and reads JSON lines. Outputs are golden-tested identical to
the JS implementations (feature vectors equal to within 1 ulp,
deep-scan findings byte-identical, same detections/known-good
samples) in `scripts/phase18-native-scan-e2e.mjs`.

**Fallback is automatic and honest.** Missing binary, wrong
architecture, failed probe, non-zero exit, malformed output, timeout,
or an `INTEGRITY.json` hash mismatch (tampered sidecar) all fall back
to the JS scanner, and the scan result records which engine actually
ran (`nativeScan: {used, engine, version}`, `enginesUsed` gains
`native-rust` only when it ran). `EOH_NATIVE_SCAN=off` forces JS;
`EOH_NATIVE_SCAN=/path` overrides the binary (tests).
`EOH_NATIVE_THREADS` caps sidecar threads (default: cores, max 8).

Phase 19 measured the batch hash at ~2.3x the sequential JS loop
(2,000 x 64 KiB files, medians 376 ms JS vs 166 ms native on the build
VM) -- both sides use SHA-NI, so the win is parallelism, not a faster
hash. FIM/canary/snapshot/rollback results record `hashEngine`
(`rust-sidecar` or `js`) so the engine that ran is never misclaimed.

Crypto was already native C (OpenSSL SHA-256 in Node, Argon2, ClamAV,
YARA) and is untouched. SIEM ingest is database-I/O-bound; a native
sidecar there would add IPC without removing the bottleneck, so it
was deliberately not done.

## Benchmarks (JS vs Rust vs C)

Deterministic corpus (`scripts/native-scan-corpus.mjs`): 3,009 files,
160 MiB — logs, JSON, scripts, PE/ELF-like binaries, UTF-16, base64
blobs, random data, EICAR. `node scripts/native-scan-bench.mjs
--files 3000 --rounds 3`, medians, on the 4-vCPU build VM (shared,
noisy; treat ratios as approximate):

| Workload | JS | Rust sidecar | Speedup |
|---|---|---|---|
| Walk + SHA-256 all files | 1,333 ms | 200 ms | **6.7×** |
| Neural features, all files | 14,601 ms | 2,182 ms | **6.7×** |
| Deep scan, 400 files ≤64 KiB | 33,436 ms | 4,481 ms (incl. spawn/file) | **7.5×** |
| Deep scan, crafted 259 KiB UTF-16/base64 file | >60 s (quadratic regex) | 26 ms | **>2,000×** |

### Why no C?

`native/bench/c_scan.c` is a C kernel doing a *subset* of the feature
work (OpenSSL SHA-256, histogram/entropy, ASCII strings, 37
`memmem` needle searches; no wide strings, URL/IP/base64 counts, PE
parsing, chunk entropies, or JSON). It is therefore a lower bound on
C cost. On the same corpus it took 3,000 ms single-threaded and
1,723 ms at 4 threads vs the full Rust implementation's 2,182 ms —
i.e. even doing materially less work, C was only ~1.27× faster at
equal thread count, and ablation showed the omitted Rust work (wide
strings, URL/IP) is a large share of the remaining time. A full C
implementation would erode that margin below the 15–20% sustained
threshold set for accepting C, while adding memory-safety risk on
exactly the untrusted-input parsing path. **Decision: Rust only; no
C shipped.** The kernel stays in-tree so the decision can be
re-measured.

## Building

```bash
native/build.sh                 # all targets
native/build.sh linux-x64       # one target
```

Targets: `linux-x64`, `linux-arm64` (static musl via rustc's bundled
lld), `windows-x64`, `macos-arm64`, `macos-x64` (via `cargo-zigbuild`
+ zig as linker driver). Output lands in `agent/native/<target>/`
(gitignored); agent packaging stages the matching binary into each
package and records it in `INTEGRITY.json`, and the console bundle
carries all five so Deploy Agent can serve any endpoint platform.
Release builds set `EOH_REQUIRE_NATIVE=1` so a missing binary fails
the build instead of silently shipping a JS-only agent.

Honest limits: the Linux x64 sidecar is live-tested end to end
(golden equivalence, scan, fallback, tamper refusal). The
linux-arm64/windows/macos binaries are cross-compiled and inspected
(ELF/PE/Mach-O architecture) but **not yet run on real ARM64/Windows/
Mac hardware**, and they are unsigned like the rest of the agent —
SmartScreen/Gatekeeper warnings remain until signing certificates
exist. If a sidecar cannot run on a given host, the agent detects
that at probe time and uses the JS scanner; protection is unchanged,
only scan speed differs.
