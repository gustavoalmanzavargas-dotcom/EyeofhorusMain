#!/usr/bin/env node
// Pure-Node self-signed TLS certificate generator for the Cyverax Horus Shield
// one-click installers. No openssl dependency: uses only the bundled
// Node.js runtime (crypto key generation + hand-rolled DER encoding +
// RSA signing), so it works offline on Linux, macOS and Windows.
//
//   node gen-self-signed-cert.cjs --cert <cert.pem> --key <key.pem>
//        [--hostname NAME] [--ip 192.168.1.10,10.0.0.5] [--days 825]
//        [--force]
//
// Behaviour:
//   - If a usable cert+key pair already exists (parses, key matches,
//     not expired) it is KEPT (persist across upgrade/repair) unless
//     --force is given. The existing SANs are left as they are.
//   - Otherwise a fresh RSA-2048 self-signed cert is generated with
//     SANs: localhost, 127.0.0.1, ::1, the hostname, and every LAN
//     IPv4/IPv6 address found on this machine (plus any --ip values).
//   - Key file is written mode 0600, cert 0644 (best effort on Windows,
//     where the installer ACLs the config directory instead).
//   - Prints machine-readable lines on stdout:
//       CERT=<path>  KEY=<path>  KEPT=0|1
//       FINGERPRINT_SHA256=<colon-separated hex of the cert DER>
//       PIN_SHA256=<base64 SHA-256 of the SubjectPublicKeyInfo>
//     PIN_SHA256 is the value curl --pinnedpubkey and the agent's
//     EOH_TLS_PIN pin against.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

function parseArgs(argv) {
  const out = { ips: [], days: 825, force: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--force') out.force = true;
    else if (a === '--cert') out.cert = argv[++i];
    else if (a === '--key') out.key = argv[++i];
    else if (a === '--hostname') out.hostname = argv[++i];
    else if (a === '--ip') out.ips.push(...String(argv[++i] || '').split(',').filter(Boolean));
    else if (a === '--days') out.days = Number(argv[++i]) || 825;
    else { console.error(`unknown argument: ${a}`); process.exit(2); }
  }
  return out;
}

// --- Minimal DER encoder ----------------------------------------------------
function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}
const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
const oid = (bytes) => tlv(0x06, Buffer.from(bytes));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const printable = (s) => tlv(0x13, Buffer.from(s, 'ascii'));
const ia5 = (s) => tlv(0x16, Buffer.from(s, 'ascii'));
const boolDer = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const nullDer = () => Buffer.from([0x05, 0x00]);
function intDer(buf) {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0x00 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return tlv(0x02, b);
}
function bitString(buf, unusedBits = 0) {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}
function octetString(buf) { return tlv(0x04, buf); }
function explicit(n, content) { return tlv(0xa0 + n, content); }
function implicitPrimitive(n, content) { return tlv(0x80 + n, content); }
function utcTime(date) {
  const p = (v) => String(v).padStart(2, '0');
  const s = `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
}
function generalizedTime(date) {
  const p = (v) => String(v).padStart(2, '0');
  const s = `${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x18, Buffer.from(s, 'ascii'));
}
// UTCTime is only valid through 2049; use GeneralizedTime after that.
function timeDer(date) {
  return date.getUTCFullYear() < 2050 ? utcTime(date) : generalizedTime(date);
}

// OIDs
const OID = {
  sha256WithRSAEncryption: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
  commonName: [0x55, 0x04, 0x03],
  organizationName: [0x55, 0x04, 0x0a],
  basicConstraints: [0x55, 0x1d, 0x13],
  keyUsage: [0x55, 0x1d, 0x0f],
  extKeyUsage: [0x55, 0x1d, 0x25],
  subjectAltName: [0x55, 0x1d, 0x11],
  subjectKeyIdentifier: [0x55, 0x1d, 0x0e],
  serverAuth: [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
};

function ipv4Bytes(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const bytes = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (bytes.some((b) => !(b >= 0 && b <= 255))) return null;
  return Buffer.from(bytes);
}
function ipv6Bytes(ip) {
  let addr = ip.split('%')[0].toLowerCase();
  if (addr.includes('.')) { // IPv4-embedded tail, e.g. ::ffff:192.168.1.1
    const idx = addr.lastIndexOf(':');
    const v4 = ipv4Bytes(addr.slice(idx + 1));
    if (!v4) return null;
    addr = `${addr.slice(0, idx + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const parse = (s) => (s === '' ? [] : s.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  if ([...left, ...right].some((g) => Number.isNaN(g))) return null;
  let groups;
  if (halves.length === 2) {
    if (left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  const buf = Buffer.alloc(16);
  groups.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
  return buf;
}
function ipBytes(ip) { return ip.includes(':') ? ipv6Bytes(ip) : ipv4Bytes(ip); }

function collectSans(extraIps, hostnameArg) {
  const dns = new Set(['localhost']);
  const ips = new Set(['127.0.0.1', '::1']);
  const host = String(hostnameArg || os.hostname() || '').trim();
  if (host && /^[A-Za-z0-9._-]+$/.test(host)) dns.add(host);
  for (const list of Object.values(os.networkInterfaces())) {
    for (const iface of list || []) {
      if (iface.internal) continue;
      if (iface.family === 'IPv4' || iface.family === 4) ips.add(iface.address);
      else if (iface.family === 'IPv6' || iface.family === 6) {
        // Link-local IPv6 needs a zone id in URLs; skip it as a SAN.
        if (!/^fe[89ab]/i.test(iface.address)) ips.add(iface.address.split('%')[0]);
      }
    }
  }
  for (const ip of extraIps) if (ipBytes(ip)) ips.add(ip);
  return { dns: [...dns], ips: [...ips].filter((ip) => ipBytes(ip)) };
}

function buildCertificate({ publicKey, privateKey, dnsNames, ipAddrs, days }) {
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const sigAlg = seq(oid(OID.sha256WithRSAEncryption), nullDer());
  const cn = (dnsNames.find((d) => d !== 'localhost') || 'localhost').slice(0, 64);
  const name = seq(
    set(seq(oid(OID.organizationName), utf8('Cyverax Horus Shield'))),
    set(seq(oid(OID.commonName), utf8(cn))),
  );
  const now = Date.now();
  const notBefore = new Date(now - 24 * 3600 * 1000); // tolerate clock skew
  const notAfter = new Date(now + days * 24 * 3600 * 1000);
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f; // positive
  if (serial.every((b) => b === 0)) serial[15] = 1;

  const sanEntries = [
    ...dnsNames.map((d) => implicitPrimitive(2, Buffer.from(d, 'ascii'))), // dNSName IA5
    ...ipAddrs.map((ip) => implicitPrimitive(7, ipBytes(ip))), // iPAddress
  ];
  // KeyUsage bits: digitalSignature(0), keyEncipherment(2), keyCertSign(5)
  // -> 10100100 with 2 unused bits. CA:TRUE so the cert can double as its
  // own trust anchor (operator may import it; ctl/agent pin against it).
  const extensions = seq(
    seq(oid(OID.basicConstraints), boolDer(true),
      octetString(seq(boolDer(true), intDer(Buffer.from([0]))))),
    seq(oid(OID.keyUsage), boolDer(true),
      octetString(bitString(Buffer.from([0xa4]), 2))),
    seq(oid(OID.extKeyUsage),
      octetString(seq(oid(OID.serverAuth)))),
    seq(oid(OID.subjectAltName), octetString(seq(...sanEntries))),
    seq(oid(OID.subjectKeyIdentifier),
      octetString(octetString(crypto.createHash('sha1').update(spki).digest()))),
  );
  const tbs = seq(
    explicit(0, intDer(Buffer.from([2]))), // version v3
    intDer(serial),
    sigAlg,
    name, // issuer
    seq(timeDer(notBefore), timeDer(notAfter)),
    name, // subject (self-signed)
    spki,
    explicit(3, extensions),
  );
  const signature = crypto.sign('sha256', tbs, {
    key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING,
  });
  return seq(tbs, sigAlg, bitString(signature));
}

function toPem(label, der) {
  const b64 = der.toString('base64').replace(/(.{64})/g, '$1\n').trimEnd();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function describe(certPem) {
  const cert = new crypto.X509Certificate(certPem);
  const spki = cert.publicKey.export({ type: 'spki', format: 'der' });
  return {
    fingerprint: cert.fingerprint256,
    pin: crypto.createHash('sha256').update(spki).digest('base64'),
    validTo: cert.validTo,
    subjectAltName: cert.subjectAltName || '',
  };
}

// Phase 42: capped descriptor read (certs/keys are ~2 KiB; 1 MiB is
// generous). An oversize/substituted file is simply unusable and the
// pair regenerates, as with any other unusable pair -- without first
// buffering the whole file into memory.
function readFileCappedSync(file, maxBytes) {
  const fd = fs.openSync(file, 'r');
  try {
    const chunks = []; let total = 0;
    for (;;) {
      const want = Math.min(64 * 1024, maxBytes + 1 - total);
      if (want <= 0) break;
      const buf = Buffer.alloc(want);
      const n = fs.readSync(fd, buf, 0, want, null);
      if (n === 0) break;
      chunks.push(buf.subarray(0, n)); total += n;
      if (total > maxBytes) break;
    }
    if (total > maxBytes)
      throw new Error(`local file ${file} exceeds the ${maxBytes}-byte read cap`);
    return Buffer.concat(chunks, total);
  } finally { fs.closeSync(fd); }
}
const MAX_CERT_BYTES = 1024 * 1024;

function existingPairUsable(certPath, keyPath) {
  try {
    const certPem = readFileCappedSync(certPath, MAX_CERT_BYTES).toString('utf8');
    const keyPem = readFileCappedSync(keyPath, MAX_CERT_BYTES).toString('utf8');
    const cert = new crypto.X509Certificate(certPem);
    if (Date.parse(cert.validTo) <= Date.now()) return null; // expired
    // Key must match the cert: sign+verify a probe.
    const probe = Buffer.from('eyeofhorus-tls-probe');
    const sig = crypto.sign('sha256', probe, keyPem);
    if (!crypto.verify('sha256', probe, cert.publicKey, sig)) return null;
    return certPem;
  } catch { return null; }
}

function writeFileAtomic(file, content, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, content, { mode });
  try { fs.chmodSync(tmp, mode); } catch { /* Windows ACLs instead */ }
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, mode); } catch { /* Windows ACLs instead */ }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.cert || !args.key) {
    console.error('usage: gen-self-signed-cert.cjs --cert <cert.pem> --key <key.pem> [--hostname NAME] [--ip a,b] [--days N] [--force]');
    process.exit(2);
  }
  let kept = 0;
  let certPem = null;
  if (!args.force) certPem = existingPairUsable(args.cert, args.key);
  if (certPem) {
    kept = 1;
  } else {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const { dns, ips } = collectSans(args.ips, args.hostname);
    const der = buildCertificate({
      publicKey, privateKey, dnsNames: dns, ipAddrs: ips,
      days: Math.min(Math.max(args.days, 1), 3650),
    });
    certPem = toPem('CERTIFICATE', der);
    const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    // Key first, then cert: a crash between the two leaves a mismatched
    // pair the next run detects and regenerates.
    writeFileAtomic(args.key, keyPem, 0o600);
    writeFileAtomic(args.cert, certPem, 0o644);
    console.error(`generated self-signed cert (SAN dns=${dns.join(',')} ip=${ips.join(',')})`);
  }
  const info = describe(certPem);
  console.log(`CERT=${args.cert}`);
  console.log(`KEY=${args.key}`);
  console.log(`KEPT=${kept}`);
  console.log(`FINGERPRINT_SHA256=${info.fingerprint}`);
  console.log(`PIN_SHA256=${info.pin}`);
  console.log(`VALID_TO=${info.validTo}`);
}

main();
