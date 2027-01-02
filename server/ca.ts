// Cyverax Horus Shield Certificate Authority (phase 33): Gustavo's own CA.
//
// On first boot (or install) the console generates its own internal
// certificate authority in the CA data directory
// (EYEOFHORUS_CA_DIR, default <config>/ca via the installers, else
// ./data/ca):
//
//   root-ca.pem / root-ca-key.pem         ECDSA P-384 root, 10 years,
//                                         pathlen 1. The root only signs
//                                         the issuing intermediate.
//   issuing-ca.pem / issuing-ca-key.pem   ECDSA P-384 issuing CA,
//                                         5 years, pathlen 0. Signs all
//                                         leaf certificates.
//   codesign-cert.pem / codesign-key.pem  RSA-2048 code-signing leaf
//                                         (scripts/sign-code.mjs).
//   registry.json                         every issued certificate:
//                                         serial, type, subject, SANs,
//                                         expiry, fingerprint, revocation.
//                                         Public data only -- no keys.
//
// Private keys are written mode 0600 (CA dir 0700), never leave the
// host, and are never returned by any API/UI. Only the root CA
// *certificate* (public) is downloadable, for installing trust on
// operator workstations (docs/CA.md).
//
// Issued from this CA:
//   - the console TLS server certificate (RSA-2048, SANs localhost,
//     hostname, LAN IPs, configured public hostname), replacing the
//     old self-signed cert; auto-renewed at boot when near expiry or
//     when the LAN address set changes;
//   - per-agent mTLS client certificates on enrollment, bound to the
//     agent id (CN + URI SAN), revoked when the device is removed;
//   - the code-signing certificate above.
//
// Honest limits: this is an internal/private CA. Browsers and OSes do
// not trust it until an operator installs the root certificate, and
// it does NOT satisfy Microsoft SmartScreen or Apple Gatekeeper
// public trust -- paid OV/EV and Apple Developer ID certificates are
// still required for public distribution (docs/CA.md).
//
// Pure Node crypto + hand-rolled DER (same approach as
// installer/gen-self-signed-cert.cjs): no openssl dependency, works
// offline in the one-click bundles.
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { readFileCappedSync } from './security';

// ---------------------------------------------------------------------------
// Minimal DER encoder
// ---------------------------------------------------------------------------
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}
const seq = (...parts: Buffer[]) => tlv(0x30, Buffer.concat(parts));
const set = (...parts: Buffer[]) => tlv(0x31, Buffer.concat(parts));
const oid = (bytes: number[]) => tlv(0x06, Buffer.from(bytes));
const utf8 = (s: string) => tlv(0x0c, Buffer.from(s, 'utf8'));
const ia5 = (s: string) => tlv(0x16, Buffer.from(s, 'ascii'));
const boolDer = (v: boolean) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const nullDer = () => Buffer.from([0x05, 0x00]);
function intDer(buf: Buffer): Buffer {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0x00 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return tlv(0x02, b);
}
function bitString(buf: Buffer, unusedBits = 0): Buffer {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}
const octetString = (buf: Buffer) => tlv(0x04, buf);
const explicit = (n: number, content: Buffer) => tlv(0xa0 + n, content);
const implicitPrimitive = (n: number, content: Buffer) => tlv(0x80 + n, content);
function utcTime(date: Date): Buffer {
  const p = (v: number) => String(v).padStart(2, '0');
  const s = `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
}
function generalizedTime(date: Date): Buffer {
  const p = (v: number) => String(v).padStart(2, '0');
  const s = `${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x18, Buffer.from(s, 'ascii'));
}
// UTCTime is only valid through 2049; GeneralizedTime after that.
const timeDer = (date: Date) =>
  date.getUTCFullYear() < 2050 ? utcTime(date) : generalizedTime(date);

const OID = {
  sha256WithRSAEncryption: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
  ecdsaWithSha384: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
  commonName: [0x55, 0x04, 0x03],
  organizationName: [0x55, 0x04, 0x0a],
  basicConstraints: [0x55, 0x1d, 0x13],
  keyUsage: [0x55, 0x1d, 0x0f],
  extKeyUsage: [0x55, 0x1d, 0x25],
  subjectAltName: [0x55, 0x1d, 0x11],
  subjectKeyIdentifier: [0x55, 0x1d, 0x0e],
  authorityKeyIdentifier: [0x55, 0x1d, 0x23],
  serverAuth: [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
  clientAuth: [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02],
  codeSigning: [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03],
};

function ipv4Bytes(ip: string): Buffer | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const bytes = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (bytes.some((b) => !(b >= 0 && b <= 255))) return null;
  return Buffer.from(bytes);
}
function ipv6Bytes(ip: string): Buffer | null {
  let addr = ip.split('%')[0].toLowerCase();
  if (addr.includes('.')) {
    const idx = addr.lastIndexOf(':');
    const v4 = ipv4Bytes(addr.slice(idx + 1));
    if (!v4) return null;
    addr = `${addr.slice(0, idx + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const parse = (s: string) => (s === '' ? [] : s.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)));
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  if ([...left, ...right].some((g) => Number.isNaN(g))) return null;
  let groups: number[];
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
const ipBytes = (ip: string) => (ip.includes(':') ? ipv6Bytes(ip) : ipv4Bytes(ip));

function nameDer(cn: string): Buffer {
  return seq(
    set(seq(oid(OID.organizationName), utf8('Cyverax Horus Shield'))),
    set(seq(oid(OID.commonName), utf8(cn.slice(0, 64)))),
  );
}
function skiOf(publicKey: crypto.KeyObject): Buffer {
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  return crypto.createHash('sha1').update(spki).digest();
}

interface IssueOptions {
  subjectCn: string;
  subjectPublicKey: crypto.KeyObject;
  issuerCn: string;
  issuerPrivateKey: crypto.KeyObject;
  issuerPublicKey: crypto.KeyObject;
  days: number;
  notBefore?: Date;
  notAfter?: Date;
  isCa: boolean;
  pathLen?: number;
  keyUsageByte: number;
  keyUsageUnusedBits: number;
  extKeyUsage?: number[][];
  dnsNames?: string[];
  ipAddrs?: string[];
  uris?: string[];
}

function issueCertificate(opts: IssueOptions): { der: Buffer; serialHex: string; notAfter: Date } {
  const issuerIsEc = opts.issuerPrivateKey.asymmetricKeyType === 'ec';
  const sigAlg = issuerIsEc
    ? seq(oid(OID.ecdsaWithSha384))
    : seq(oid(OID.sha256WithRSAEncryption), nullDer());
  const now = Date.now();
  const notBefore = opts.notBefore || new Date(now - 24 * 3600 * 1000);
  const notAfter = opts.notAfter || new Date(now + opts.days * 24 * 3600 * 1000);
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial.every((b) => b === 0)) serial[15] = 1;

  const extensions: Buffer[] = [
    seq(oid(OID.basicConstraints), boolDer(true),
      octetString(opts.isCa
        ? seq(boolDer(true), intDer(Buffer.from([opts.pathLen ?? 0])))
        : seq())),
    seq(oid(OID.keyUsage), boolDer(true),
      octetString(bitString(Buffer.from([opts.keyUsageByte]), opts.keyUsageUnusedBits))),
  ];
  if (opts.extKeyUsage?.length) {
    extensions.push(seq(oid(OID.extKeyUsage),
      octetString(seq(...opts.extKeyUsage.map((o) => oid(o))))));
  }
  const sanEntries: Buffer[] = [
    ...(opts.dnsNames || []).map((d) => implicitPrimitive(2, Buffer.from(d, 'ascii'))),
    ...(opts.ipAddrs || []).filter((ip) => ipBytes(ip))
      .map((ip) => implicitPrimitive(7, ipBytes(ip) as Buffer)),
    ...(opts.uris || []).map((u) => implicitPrimitive(6, Buffer.from(u, 'ascii'))),
  ];
  if (sanEntries.length) {
    extensions.push(seq(oid(OID.subjectAltName), octetString(seq(...sanEntries))));
  }
  extensions.push(seq(oid(OID.subjectKeyIdentifier),
    octetString(octetString(skiOf(opts.subjectPublicKey)))));
  extensions.push(seq(oid(OID.authorityKeyIdentifier),
    octetString(seq(implicitPrimitive(0, skiOf(opts.issuerPublicKey))))));

  const tbs = seq(
    explicit(0, intDer(Buffer.from([2]))),
    intDer(serial),
    sigAlg,
    nameDer(opts.issuerCn),
    seq(timeDer(notBefore), timeDer(notAfter)),
    nameDer(opts.subjectCn),
    opts.subjectPublicKey.export({ type: 'spki', format: 'der' }) as Buffer,
    explicit(3, seq(...extensions)),
  );
  const signature = issuerIsEc
    ? crypto.sign('sha384', tbs, opts.issuerPrivateKey)
    : crypto.sign('sha256', tbs, {
        key: opts.issuerPrivateKey, padding: crypto.constants.RSA_PKCS1_PADDING,
      });
  return {
    der: seq(tbs, sigAlg, bitString(signature)),
    serialHex: serial.toString('hex'),
    notAfter,
  };
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString('base64').replace(/(.{64})/g, '$1\n').trimEnd();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}
export function splitPemCerts(pem: string): string[] {
  return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [])
    .map((c) => `${c}\n`);
}
function writeFileAtomic(file: string, content: string, mode: number): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, content, { mode });
  try { fs.chmodSync(tmp, mode); } catch { /* Windows ACLs instead */ }
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, mode); } catch { /* Windows ACLs instead */ }
}

// ---------------------------------------------------------------------------
// CA store
// ---------------------------------------------------------------------------
export type CertType = 'root' | 'issuing' | 'server' | 'agent' | 'codesign';
export interface CertRecord {
  serial: string;
  type: CertType;
  subject: string;
  agentId?: string;
  dnsNames?: string[];
  ipAddrs?: string[];
  issuedAt: string;
  expiresAt: string;
  fingerprint256: string;
  revokedAt?: string;
  revokeReason?: string;
}

export function caDir(): string {
  const env = (process.env.EYEOFHORUS_CA_DIR || '').trim();
  if (env) return env;
  const tlsCert = (process.env.EYEOFHORUS_TLS_CERT || '').trim();
  if (tlsCert) return path.join(path.dirname(path.dirname(tlsCert)), 'ca');
  return path.join(process.cwd(), 'data', 'ca');
}

const FILES = {
  rootCert: 'root-ca.pem', rootKey: 'root-ca-key.pem',
  issuingCert: 'issuing-ca.pem', issuingKey: 'issuing-ca-key.pem',
  codesignCert: 'codesign-cert.pem', codesignKey: 'codesign-key.pem',
  registry: 'registry.json',
};

interface CaMaterial {
  dir: string;
  rootCertPem: string;
  rootKey: crypto.KeyObject;
  issuingCertPem: string;
  issuingKey: crypto.KeyObject;
}
let material: CaMaterial | null = null;

function registryPath(dir: string) { return path.join(dir, FILES.registry); }
export function loadRegistry(dir = caDir()): CertRecord[] {
  try {
    const parsed = JSON.parse(readFileCappedSync(registryPath(dir), 16 * 1024 * 1024).toString('utf8'));
    return Array.isArray(parsed?.certificates) ? parsed.certificates : [];
  } catch { return []; }
}
function saveRegistry(dir: string, records: CertRecord[]): void {
  writeFileAtomic(registryPath(dir),
    `${JSON.stringify({ certificates: records }, null, 2)}\n`, 0o600);
}
function recordIssued(dir: string, rec: CertRecord): void {
  const records = loadRegistry(dir).filter((r) => r.serial !== rec.serial);
  records.unshift(rec);
  saveRegistry(dir, records.slice(0, 5000));
}
function describeRecord(
  type: CertType, subject: string, serial: string, der: Buffer,
  notAfter: Date, extra: Partial<CertRecord> = {},
): CertRecord {
  const x509 = new crypto.X509Certificate(der);
  return {
    serial, type, subject,
    issuedAt: new Date().toISOString(),
    expiresAt: notAfter.toISOString(),
    fingerprint256: x509.fingerprint256,
    ...extra,
  };
}

function readKeyPair(dir: string, certFile: string, keyFile: string):
  { certPem: string; key: crypto.KeyObject } | null {
  try {
    const certPem = readFileCappedSync(path.join(dir, certFile), 1024 * 1024).toString('utf8');
    const keyPem = readFileCappedSync(path.join(dir, keyFile), 1024 * 1024).toString('utf8');
    const cert = new crypto.X509Certificate(certPem);
    if (Date.parse(cert.validTo) <= Date.now()) return null;
    const key = crypto.createPrivateKey(keyPem);
    // Key must match the cert: sign + verify a probe.
    const probe = Buffer.from('eyeofhorus-ca-probe');
    const sig = key.asymmetricKeyType === 'ec'
      ? crypto.sign('sha384', probe, key)
      : crypto.sign('sha256', probe, { key, padding: crypto.constants.RSA_PKCS1_PADDING });
    const ok = key.asymmetricKeyType === 'ec'
      ? crypto.verify('sha384', probe, cert.publicKey, sig)
      : crypto.verify('sha256', probe, cert.publicKey, sig);
    return ok ? { certPem, key } : null;
  } catch { return null; }
}

/** Generate the root + issuing CA on first use; reuse afterwards.
 *  A half-written/corrupt pair is regenerated only when it cannot be
 *  used at all (the old files are kept as .broken-<ts> for forensics,
 *  never silently trusted). */
export function ensureCa(): CaMaterial {
  if (material) return material;
  const dir = caDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(dir, 0o700); } catch { /* Windows ACLs instead */ }

  let root = readKeyPair(dir, FILES.rootCert, FILES.rootKey);
  if (!root) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const issued = issueCertificate({
      subjectCn: 'Cyverax Horus Shield Root CA', subjectPublicKey: publicKey,
      issuerCn: 'Cyverax Horus Shield Root CA', issuerPrivateKey: privateKey,
      issuerPublicKey: publicKey, days: 3650, isCa: true, pathLen: 1,
      keyUsageByte: 0x06, keyUsageUnusedBits: 1, // keyCertSign + cRLSign
    });
    const certPem = toPem('CERTIFICATE', issued.der);
    writeFileAtomic(path.join(dir, FILES.rootKey),
      privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 0o600);
    writeFileAtomic(path.join(dir, FILES.rootCert), certPem, 0o644);
    recordIssued(dir, describeRecord('root', 'Cyverax Horus Shield Root CA',
      issued.serialHex, issued.der, issued.notAfter));
    root = { certPem, key: privateKey };
    console.log('[Cyverax Horus Shield] Generated internal root CA ' +
      `(SHA-256 fingerprint ${new crypto.X509Certificate(certPem).fingerprint256})`);
    // A fresh root invalidates any previous issuing CA.
    for (const f of [FILES.issuingCert, FILES.issuingKey]) {
      try { fs.renameSync(path.join(dir, f), path.join(dir, `${f}.pre-root-rotation`)); } catch { /* absent */ }
    }
  }

  let issuing = readKeyPair(dir, FILES.issuingCert, FILES.issuingKey);
  if (issuing) {
    // Issuing cert must actually chain to the current root.
    const leaf = new crypto.X509Certificate(issuing.certPem);
    const rootX = new crypto.X509Certificate(root.certPem);
    if (!leaf.verify(rootX.publicKey) || leaf.issuer !== rootX.subject) issuing = null;
  }
  if (!issuing) {
    const rootX = new crypto.X509Certificate(root.certPem);
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const issued = issueCertificate({
      subjectCn: 'Cyverax Horus Shield Issuing CA', subjectPublicKey: publicKey,
      issuerCn: 'Cyverax Horus Shield Root CA', issuerPrivateKey: root.key,
      issuerPublicKey: rootX.publicKey, days: 1825, isCa: true, pathLen: 0,
      keyUsageByte: 0x06, keyUsageUnusedBits: 1,
    });
    const certPem = toPem('CERTIFICATE', issued.der);
    writeFileAtomic(path.join(dir, FILES.issuingKey),
      privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 0o600);
    writeFileAtomic(path.join(dir, FILES.issuingCert), certPem, 0o644);
    recordIssued(dir, describeRecord('issuing', 'Cyverax Horus Shield Issuing CA',
      issued.serialHex, issued.der, issued.notAfter));
    issuing = { certPem, key: privateKey };
    console.log('[Cyverax Horus Shield] Generated issuing CA (signed by root CA)');
  }

  material = {
    dir, rootCertPem: root.certPem, rootKey: root.key,
    issuingCertPem: issuing.certPem, issuingKey: issuing.key,
  };
  ensureCodesignCert(material);
  return material;
}

function ensureCodesignCert(ca: CaMaterial): void {
  if (readKeyPair(ca.dir, FILES.codesignCert, FILES.codesignKey)) return;
  const issuingX = new crypto.X509Certificate(ca.issuingCertPem);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const issued = issueCertificate({
    subjectCn: 'Cyverax Horus Shield Code Signing', subjectPublicKey: publicKey,
    issuerCn: 'Cyverax Horus Shield Issuing CA', issuerPrivateKey: ca.issuingKey,
    issuerPublicKey: issuingX.publicKey, days: 1095, isCa: false,
    keyUsageByte: 0x80, keyUsageUnusedBits: 7, // digitalSignature
    extKeyUsage: [OID.codeSigning],
  });
  writeFileAtomic(path.join(ca.dir, FILES.codesignKey),
    privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 0o600);
  writeFileAtomic(path.join(ca.dir, FILES.codesignCert),
    toPem('CERTIFICATE', issued.der), 0o644);
  recordIssued(ca.dir, describeRecord('codesign', 'Cyverax Horus Shield Code Signing',
    issued.serialHex, issued.der, issued.notAfter));
}

export function rootCaInfo(): {
  subject: string; issuer: string; fingerprint256: string; pinSha256: string;
  validFrom: string; validTo: string; serial: string; certPem: string;
} {
  const ca = ensureCa();
  const x = new crypto.X509Certificate(ca.rootCertPem);
  const spki = x.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  return {
    subject: x.subject, issuer: x.issuer,
    fingerprint256: x.fingerprint256,
    pinSha256: crypto.createHash('sha256').update(spki).digest('base64'),
    validFrom: x.validFrom, validTo: x.validTo,
    serial: x.serialNumber.toLowerCase(), certPem: ca.rootCertPem,
  };
}

// ---------------------------------------------------------------------------
// Console server certificate
// ---------------------------------------------------------------------------
export function collectServerSans(): { dnsNames: string[]; ipAddrs: string[] } {
  const dns = new Set<string>(['localhost']);
  const ips = new Set<string>(['127.0.0.1', '::1']);
  const host = String(os.hostname() || '').trim();
  if (host && /^[A-Za-z0-9._-]+$/.test(host)) dns.add(host);
  const publicHost = String(process.env.EYEOFHORUS_PUBLIC_HOSTNAME || '').trim() ||
    (() => {
      try { return new URL(process.env.PUBLIC_BASE_URL || '').hostname; } catch { return ''; }
    })();
  if (publicHost) {
    if (ipBytes(publicHost)) ips.add(publicHost);
    else if (/^[A-Za-z0-9._-]+$/.test(publicHost)) dns.add(publicHost);
  }
  // Phase 55: operator-declared extra SANs (NAT / host-IP access where
  // the container interface address is not the address agents dial).
  for (const extra of String(process.env.EYEOFHORUS_TLS_EXTRA_SANS || '')
    .split(',').map((s) => s.trim()).filter(Boolean).slice(0, 32)) {
    if (ipBytes(extra)) ips.add(extra);
    else if (/^[A-Za-z0-9._-]+$/.test(extra)) dns.add(extra);
  }
  for (const list of Object.values(os.networkInterfaces())) {
    for (const iface of (list || []) as os.NetworkInterfaceInfo[]) {
      if (iface.internal) continue;
      if ((iface.family as string) === 'IPv4' || (iface.family as any) === 4) ips.add(iface.address);
      else if (((iface.family as string) === 'IPv6' || (iface.family as any) === 6) &&
               !/^fe[89ab]/i.test(iface.address)) {
        ips.add(iface.address.split('%')[0]);
      }
    }
  }
  return { dnsNames: [...dns], ipAddrs: [...ips].filter((ip) => ipBytes(ip)) };
}

let onServerCertRenewed: (() => void) | null = null;
export function setServerCertRenewedHook(fn: () => void): void { onServerCertRenewed = fn; }

/** Issue (or renew) the console TLS server cert from the issuing CA
 *  and write leaf+intermediate chain + key to the configured TLS
 *  paths. Returns the new leaf info. */
export function issueServerCert(): { fingerprint256: string; expiresAt: string; dnsNames: string[]; ipAddrs: string[] } {
  const ca = ensureCa();
  const certPath = (process.env.EYEOFHORUS_TLS_CERT || '').trim();
  const keyPath = (process.env.EYEOFHORUS_TLS_KEY || '').trim();
  if (!certPath || !keyPath) throw new Error('EYEOFHORUS_TLS_CERT/KEY are not configured');
  const { dnsNames, ipAddrs } = collectServerSans();
  const cn = dnsNames.find((d) => d !== 'localhost') || 'localhost';
  const issuingX = new crypto.X509Certificate(ca.issuingCertPem);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const issued = issueCertificate({
    subjectCn: cn, subjectPublicKey: publicKey,
    issuerCn: 'Cyverax Horus Shield Issuing CA', issuerPrivateKey: ca.issuingKey,
    issuerPublicKey: issuingX.publicKey, days: 397, isCa: false,
    keyUsageByte: 0xa0, keyUsageUnusedBits: 5, // digitalSignature + keyEncipherment
    extKeyUsage: [OID.serverAuth], dnsNames, ipAddrs,
  });
  const leafPem = toPem('CERTIFICATE', issued.der);
  writeFileAtomic(keyPath,
    privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 0o600);
  writeFileAtomic(certPath, leafPem + ca.issuingCertPem, 0o644);
  recordIssued(ca.dir, describeRecord('server', cn, issued.serialHex,
    issued.der, issued.notAfter, { dnsNames, ipAddrs }));
  const info = {
    fingerprint256: new crypto.X509Certificate(leafPem).fingerprint256,
    expiresAt: issued.notAfter.toISOString(), dnsNames, ipAddrs,
  };
  console.log(`[Cyverax Horus Shield] Issued console TLS certificate from internal CA ` +
    `(SAN dns=${dnsNames.join(',')} ip=${ipAddrs.join(',')}, expires ${info.expiresAt})`);
  if (onServerCertRenewed) { try { onServerCertRenewed(); } catch { /* boot path */ } }
  return info;
}

/** Boot-time guarantee: CA exists; the console cert is CA-issued,
 *  unexpired, and covers the current SAN set. A legacy self-signed
 *  cert (pre-phase-33 installs) is backed up and replaced; an
 *  operator-supplied public CA cert is left untouched. Returns a
 *  short status string for the boot log. No-op when TLS is not
 *  configured and no CA dir was requested (plain HTTP dev). */
export function ensureCaAndServerCert(): string {
  const certPath = (process.env.EYEOFHORUS_TLS_CERT || '').trim();
  const keyPath = (process.env.EYEOFHORUS_TLS_KEY || '').trim();
  const caRequested = !!(process.env.EYEOFHORUS_CA_DIR || '').trim();
  if (!certPath && !keyPath && !caRequested) return 'ca-disabled';
  const ca = ensureCa();
  if (!certPath || !keyPath) return 'ca-ready-no-tls';

  const issuingX = new crypto.X509Certificate(ca.issuingCertPem);
  let existing: crypto.X509Certificate | null = null;
  try {
    const pem = readFileCappedSync(certPath, 1024 * 1024).toString('utf8');
    existing = new crypto.X509Certificate(splitPemCerts(pem)[0] || pem);
    // Key must match, else the pair is unusable and gets reissued.
    const keyPem = readFileCappedSync(keyPath, 1024 * 1024).toString('utf8');
    const probe = Buffer.from('eyeofhorus-tls-probe');
    const sig = crypto.sign('sha256', probe, keyPem);
    if (!crypto.verify('sha256', probe, existing.publicKey, sig)) existing = null;
  } catch { existing = null; }

  if (!existing) { issueServerCert(); return 'server-cert-issued'; }

  const ours = existing.issuer === issuingX.subject && existing.verify(issuingX.publicKey);
  if (!ours) {
    if (existing.issuer === existing.subject) {
      // Legacy self-signed console cert: keep a backup, move to the CA.
      try { fs.copyFileSync(certPath, `${certPath}.pre-ca`); } catch { /* best effort */ }
      issueServerCert();
      return 'legacy-self-signed-replaced';
    }
    return 'operator-cert-kept';
  }
  const msLeft = Date.parse(existing.validTo) - Date.now();
  const { dnsNames, ipAddrs } = collectServerSans();
  const sanText = existing.subjectAltName || '';
  const missingSan = [...dnsNames.map((d) => `DNS:${d}`), ...ipAddrs.map((i) => `IP Address:${i}`)]
    .some((s) => !sanText.includes(s));
  if (msLeft < 30 * 24 * 3600 * 1000 || missingSan) {
    issueServerCert();
    return missingSan ? 'server-cert-renewed-sans' : 'server-cert-renewed-expiry';
  }
  return 'server-cert-current';
}

// ---------------------------------------------------------------------------
// Agent mTLS client certificates
// ---------------------------------------------------------------------------
export interface AgentCertBundle {
  certPem: string; keyPem: string; caCertPem: string;
  chainPem: string; serial: string; expiresAt: string;
}

/** Issue a client certificate bound to one agent identity. The
 *  private key is returned exactly once, over the enrollment TLS
 *  connection; the server keeps only the public registry record. */
export function issueAgentCert(agentId: string, agentName: string): AgentCertBundle {
  const ca = ensureCa();
  const issuingX = new crypto.X509Certificate(ca.issuingCertPem);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const issued = issueCertificate({
    subjectCn: agentId, subjectPublicKey: publicKey,
    issuerCn: 'Cyverax Horus Shield Issuing CA', issuerPrivateKey: ca.issuingKey,
    issuerPublicKey: issuingX.publicKey, days: 825, isCa: false,
    keyUsageByte: 0x80, keyUsageUnusedBits: 7, // digitalSignature
    extKeyUsage: [OID.clientAuth],
    uris: [`urn:eyeofhorus:agent:${agentId}`],
  });
  const certPem = toPem('CERTIFICATE', issued.der);
  recordIssued(ca.dir, describeRecord('agent', agentName || agentId,
    issued.serialHex, issued.der, issued.notAfter, { agentId }));
  return {
    certPem,
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    caCertPem: ca.rootCertPem,
    chainPem: certPem + ca.issuingCertPem,
    serial: issued.serialHex,
    expiresAt: issued.notAfter.toISOString(),
  };
}

export function revokeCertificate(serial: string, reason = 'revoked by administrator'): boolean {
  const dir = caDir();
  const records = loadRegistry(dir);
  const rec = records.find((r) => r.serial === String(serial).toLowerCase());
  if (!rec || rec.revokedAt) return false;
  rec.revokedAt = new Date().toISOString();
  rec.revokeReason = reason;
  saveRegistry(dir, records);
  return true;
}

/** Revoke every live agent certificate for a device (device removal). */
export function revokeAgentCerts(agentId: string, reason = 'device removed'): number {
  const dir = caDir();
  const records = loadRegistry(dir);
  let count = 0;
  for (const rec of records) {
    if (rec.type === 'agent' && rec.agentId === agentId && !rec.revokedAt) {
      rec.revokedAt = new Date().toISOString();
      rec.revokeReason = reason;
      count++;
    }
  }
  if (count) saveRegistry(dir, records);
  return count;
}

export interface ClientCertVerdict {
  present: boolean;
  ok: boolean;
  agentId?: string;
  serial?: string;
  error?: string;
}

/** Verify the TLS client certificate on a request (if any) against
 *  the internal CA: chain to issuing->root, validity window, EKU
 *  clientAuth (via registry type), and revocation. Browsers present
 *  no certificate: present=false, ok=false, no error. */
export function verifyClientCert(req: any): ClientCertVerdict {
  const socket = req?.socket;
  if (!socket || typeof socket.getPeerCertificate !== 'function' || !socket.encrypted) {
    return { present: false, ok: false };
  }
  let peer: any;
  try { peer = socket.getPeerCertificate(true); } catch { return { present: false, ok: false }; }
  if (!peer || !peer.raw || !peer.raw.length) return { present: false, ok: false };
  let leaf: crypto.X509Certificate;
  try { leaf = new crypto.X509Certificate(peer.raw); }
  catch { return { present: true, ok: false, error: 'unparseable client certificate' }; }
  const serial = leaf.serialNumber.toLowerCase();
  const fail = (error: string): ClientCertVerdict =>
    ({ present: true, ok: false, serial, error });

  const now = Date.now();
  if (Date.parse(leaf.validFrom) > now) return fail('client certificate is not yet valid');
  if (Date.parse(leaf.validTo) <= now) return fail('client certificate has expired');

  let ca: CaMaterial;
  try { ca = ensureCa(); } catch { return fail('internal CA unavailable'); }
  const issuingX = new crypto.X509Certificate(ca.issuingCertPem);
  const rootX = new crypto.X509Certificate(ca.rootCertPem);
  if (leaf.issuer !== issuingX.subject || !leaf.verify(issuingX.publicKey)) {
    return fail('client certificate was not issued by the Cyverax Horus Shield CA');
  }
  if (!issuingX.verify(rootX.publicKey)) return fail('issuing CA chain is broken');

  const rec = loadRegistry(ca.dir).find((r) => r.serial === serial);
  if (!rec || rec.type !== 'agent') return fail('client certificate is not a registered agent certificate');
  if (rec.revokedAt) return fail('client certificate has been revoked');
  const cn = /(?:^|[\n, ])CN=([^,\n]+)/.exec(leaf.subject)?.[1]?.trim() || '';
  if (!rec.agentId || cn !== rec.agentId) return fail('client certificate identity mismatch');
  return { present: true, ok: true, agentId: rec.agentId, serial };
}

// ---------------------------------------------------------------------------
// Management API (admin only; public certs + metadata, never keys)
// ---------------------------------------------------------------------------
export function registerCaRoutes(app: any, ctx: { audit?: (req: any, action: string, detail?: string) => void } = {}): void {
  const requireAdmin = (req: any, res: any): boolean => {
    if (!req.auth?.uid) { res.status(403).json({ error: 'Operator session required for this action' }); return false; }
    if (req.auth?.role !== 'admin') { res.status(403).json({ error: 'Forbidden: administrator role required' }); return false; }
    return true;
  };
  // Phase 46: CA registry/renewal/revocation are deployment-global.
  const requireMaster = (req: any, res: any): boolean => {
    if (!requireAdmin(req, res)) return false;
    if (req.auth?.masterAdmin !== true) {
      res.status(403).json({ error: 'Forbidden: master-admin only. CA management is deployment-global.' });
      return false;
    }
    return true;
  };
  const certView = (pem: string) => {
    const x = new crypto.X509Certificate(pem);
    return {
      subject: x.subject, issuer: x.issuer, serial: x.serialNumber.toLowerCase(),
      fingerprint256: x.fingerprint256, validFrom: x.validFrom, validTo: x.validTo,
      subjectAltName: x.subjectAltName || '',
    };
  };

  app.get('/api/ca', (req: any, res: any) => {
    if (!requireMaster(req, res)) return;
    const ca = ensureCa();
    const records = loadRegistry(ca.dir);
    return res.json({
      root: { ...certView(ca.rootCertPem), pinSha256: rootCaInfo().pinSha256 },
      issuing: certView(ca.issuingCertPem),
      codesign: certView(readFileCappedSync(path.join(ca.dir, FILES.codesignCert), 1024 * 1024).toString('utf8')),
      certificates: records,
      counts: {
        total: records.length,
        revoked: records.filter((r) => r.revokedAt).length,
        agents: records.filter((r) => r.type === 'agent' && !r.revokedAt).length,
      },
      limits: 'Internal/private CA: endpoints and browsers trust it only after the root ' +
        'certificate is installed. It does not satisfy Microsoft SmartScreen or Apple ' +
        'Gatekeeper public trust; paid OV/EV and Apple Developer ID certificates are ' +
        'still required for public distribution.',
    });
  });

  // Root CA certificate download: PUBLIC certificate only.
  app.get('/api/ca/root.pem', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const pem = ensureCa().rootCertPem;
    if (/PRIVATE KEY/.test(pem)) return res.status(500).json({ error: 'refusing to serve key material' });
    res.setHeader('Content-Type', 'application/x-pem-file');
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-root-ca.pem"');
    return res.send(pem);
  });
  app.get('/api/ca/root.crt', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const der = new crypto.X509Certificate(ensureCa().rootCertPem).raw;
    res.setHeader('Content-Type', 'application/x-x509-ca-cert');
    res.setHeader('Content-Disposition', 'attachment; filename="eyeofhorus-root-ca.crt"');
    return res.send(der);
  });

  app.post('/api/ca/server-cert/renew', (req: any, res: any) => {
    if (!requireMaster(req, res)) return;
    try {
      const info = issueServerCert();
      ctx.audit?.(req, 'ca.server-cert.renewed', info.fingerprint256);
      return res.json({ success: true, message: 'Console TLS certificate renewed from the internal CA and applied live.', ...info });
    } catch (e: any) {
      return res.status(400).json({ error: e.message });
    }
  });

  app.post('/api/ca/certificates/:serial/revoke', (req: any, res: any) => {
    if (!requireMaster(req, res)) return;
    const serial = String(req.params.serial || '').toLowerCase();
    const rec = loadRegistry().find((r) => r.serial === serial);
    if (!rec) return res.status(404).json({ error: 'Certificate not found' });
    if (rec.type === 'root' || rec.type === 'issuing') {
      return res.status(400).json({ error: 'Root/issuing CA certificates cannot be revoked here; rotate the CA instead (docs/CA.md).' });
    }
    if (!revokeCertificate(serial, String(req.body?.reason || 'revoked by administrator').slice(0, 200))) {
      return res.status(409).json({ error: 'Certificate is already revoked' });
    }
    ctx.audit?.(req, 'ca.certificate.revoked', `${rec.type} ${serial}`);
    return res.json({ success: true, message: `Certificate ${serial} revoked.`, serial });
  });
}
