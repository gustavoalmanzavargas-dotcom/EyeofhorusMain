// Console TLS (phase 23): the one-click installers generate a
// self-signed certificate at install time and point the app at it via
// EYEOFHORUS_TLS_CERT / EYEOFHORUS_TLS_KEY, so the console serves
// https://<lan-ip>:<port> out of the box (browser cert warning is
// expected for a self-signed cert). Operators may instead supply a
// CA-issued cert/key pair through the same variables. With neither
// variable set the app serves plain HTTP exactly as before (reverse
// proxy / Docker deployments). Setting only one, or pointing at an
// unreadable/mismatched pair, fails closed at startup -- never a
// silent downgrade to HTTP.
import fs from 'fs';
import { deploymentMode } from './proxy';
import crypto from 'crypto';
import tls from 'tls';
import { rootCaInfo } from './ca';
import { readFileCappedSync } from './security';

export interface TlsConfig {
  cert: Buffer;
  key: Buffer;
  certPath: string;
  keyPath: string;
  /** SHA-256 of the cert DER, colon-separated hex (browser fingerprint). */
  fingerprint256: string;
  /** Base64 SHA-256 of the SubjectPublicKeyInfo (curl/agent pin). */
  pinSha256: string;
  /** True when issuer == subject (installer-generated self-signed). */
  selfSigned: boolean;
  certPem: string;
}

let cached: { stamp: string; config: TlsConfig | null } | null = null;

function loadTlsConfigUncached(): TlsConfig | null {
  const certPath = (process.env.EYEOFHORUS_TLS_CERT || '').trim();
  const keyPath = (process.env.EYEOFHORUS_TLS_KEY || '').trim();
  if (!certPath && !keyPath) return null;
  if (!certPath || !keyPath) {
    throw new Error(
      'EYEOFHORUS_TLS_CERT and EYEOFHORUS_TLS_KEY must be set together ' +
      `(got cert=${certPath ? 'set' : 'unset'}, key=${keyPath ? 'set' : 'unset'}); ` +
      'refusing to start rather than silently serving plain HTTP.');
  }
  let cert: Buffer; let key: Buffer;
  try { cert = readFileCappedSync(certPath, 1024 * 1024); } catch (e: any) {
    throw new Error(`EYEOFHORUS_TLS_CERT is unreadable (${certPath}): ${e.message}`);
  }
  try { key = readFileCappedSync(keyPath, 1024 * 1024); } catch (e: any) {
    throw new Error(`EYEOFHORUS_TLS_KEY is unreadable (${keyPath}): ${e.message}`);
  }
  // Validate the pair now (parse + key matches cert) so a broken config
  // fails at startup with a clear message, not on the first request.
  try {
    tls.createSecureContext({ cert, key });
  } catch (e: any) {
    throw new Error(`TLS cert/key pair is invalid (${certPath} / ${keyPath}): ${e.message}`);
  }
  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(cert);
  } catch (e: any) {
    throw new Error(`EYEOFHORUS_TLS_CERT does not contain a parseable certificate (${certPath}): ${e.message}`);
  }
  const spki = x509.publicKey.export({ type: 'spki', format: 'der' });
  return {
    cert, key, certPath, keyPath,
    fingerprint256: x509.fingerprint256,
    pinSha256: crypto.createHash('sha256').update(spki).digest('base64'),
    selfSigned: x509.issuer === x509.subject,
    certPem: cert.toString('utf8'),
  };
}

/** TLS config from the environment, or null for plain HTTP. Throws on a
 *  half-configured or broken pair (fail closed). Cached by env+mtime so
 *  the agent deploy scripts can embed the current pin cheaply. */
export function loadTlsConfig(): TlsConfig | null {
  const certPath = (process.env.EYEOFHORUS_TLS_CERT || '').trim();
  const keyPath = (process.env.EYEOFHORUS_TLS_KEY || '').trim();
  let stamp = `${certPath}\n${keyPath}`;
  try {
    if (certPath) stamp += `\n${fs.statSync(certPath).mtimeMs}`;
    if (keyPath) stamp += `\n${fs.statSync(keyPath).mtimeMs}`;
  } catch { /* load below reports the real error */ }
  if (cached && cached.stamp === stamp) return cached.config;
  const config = loadTlsConfigUncached();
  cached = { stamp, config };
  return config;
}

/** Pin material for agent deploy scripts (phase 33): when the console
 *  cert is issued by the internal Cyverax Horus Shield CA, embed the ROOT CA
 *  certificate + root pin so agents verify the full chain
 *  (leaf -> issuing -> root) and the pinned root, with no manual
 *  trust step and no global TLS bypass. Legacy self-signed consoles
 *  keep the old leaf pin. Operator public-CA certs / HTTP: null
 *  (normal public verification applies). */
export function agentTlsPin(): {
  pinSha256: string; fingerprint256: string; certPem: string; caIssued: boolean;
  /** Phase 55: the LEAF (console server cert) pin/fingerprint. Bootstrap
   *  downloaders that hash the presented leaf (PowerShell callback,
   *  curl --pinnedpubkey) must use these, never the root values above:
   *  leaf != root on CA-issued consoles, which is exactly the TLS
   *  "underlying connection closed" enrollment failure. pinSha256 /
   *  fingerprint256 / certPem remain the ROOT material when caIssued
   *  (chain verification + agent config), leaf material otherwise. */
  leafPinSha256: string; leafFingerprint256: string;
} | null {
  // Public-hostname deployments (phase 26): behind a Cloudflare
  // Tunnel / reverse proxy with PUBLIC_BASE_URL=https://<public>,
  // agents reach the CA-issued public certificate, not this local
  // one -- embedding the local root/pin would make every public
  // enrollment fail verification. Suppress it so agents use normal
  // public CA verification (EYEOFHORUS_AGENT_PIN=always overrides
  // for a proxy that passes the console cert through).
  if (deploymentMode().agentTls === 'public-ca') return null;
  let config: TlsConfig | null = null;
  try { config = loadTlsConfig(); } catch { return null; }
  if (!config) return null;
  if (config.selfSigned) {
    const firstCert = config.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    return {
      pinSha256: config.pinSha256,
      fingerprint256: config.fingerprint256,
      certPem: firstCert ? `${firstCert[0]}\n` : config.certPem,
      caIssued: false,
      leafPinSha256: config.pinSha256,
      leafFingerprint256: config.fingerprint256,
    };
  }
  try {
    const leaf = new crypto.X509Certificate(config.certPem);
    if (!/CN=Cyverax Horus Shield Issuing CA/.test(leaf.issuer)) return null;
    const root = rootCaInfo();
    const leafSpki = leaf.publicKey.export({ type: 'spki', format: 'der' });
    return {
      pinSha256: root.pinSha256,
      fingerprint256: root.fingerprint256,
      certPem: root.certPem,
      caIssued: true,
      leafPinSha256: crypto.createHash('sha256').update(leafSpki).digest('base64'),
      leafFingerprint256: leaf.fingerprint256,
    };
  } catch { return null; }
}
