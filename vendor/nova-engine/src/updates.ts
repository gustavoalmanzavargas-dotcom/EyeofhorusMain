// Signed-update hooks + staged rollout. The engine verifies; the host app
// decides how to download/apply/restart. Manifests are Ed25519-signed by the
// vendor key (kept offline by Gustavo — never in any repo).
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

export interface UpdateManifest {
  app: string; version: string; url: string; sha256: string;
  releasedAt: string; rolloutPercent?: number; // 0–100 staged rollout
  signature: string; // base64 Ed25519 over canonicalManifestBytes()
}
export function canonicalManifestBytes(m: Omit<UpdateManifest, "signature">): Buffer {
  return Buffer.from(JSON.stringify({
    app: m.app, version: m.version, url: m.url, sha256: m.sha256,
    releasedAt: m.releasedAt, rolloutPercent: m.rolloutPercent ?? 100,
  }), "utf8");
}
export function verifyManifestSignature(m: UpdateManifest, publicKeyPem: string): boolean {
  try {
    return cryptoVerify(null, canonicalManifestBytes(m), createPublicKey(publicKeyPem), Buffer.from(m.signature, "base64"));
  } catch { return false; }
}
export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}
export function verifyArtifactHash(data: Buffer, expectedSha256: string): boolean {
  return sha256Hex(data).toLowerCase() === expectedSha256.toLowerCase();
}
/** Compare semver-ish versions: returns >0 if a>b, <0 if a<b, 0 if equal. */
export function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.-]/).map(x => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/).map(x => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d) return d;
  }
  return 0;
}
/** Deterministic staged-rollout bucket: same install id always lands the same. */
export function inRollout(installId: string, app: string, version: string, rolloutPercent: number): boolean {
  if (rolloutPercent >= 100) return true;
  if (rolloutPercent <= 0) return false;
  const h = createHash("sha256").update(`${app}:${version}:${installId}`).digest();
  const bucket = h.readUInt32BE(0) % 100;
  return bucket < rolloutPercent;
}
export interface UpdateDecision { update: boolean; reason: string; }
export function decideUpdate(opts: {
  currentVersion: string; manifest: UpdateManifest; publicKeyPem: string; installId: string;
}): UpdateDecision {
  const { manifest } = opts;
  if (!verifyManifestSignature(manifest, opts.publicKeyPem)) return { update: false, reason: "manifest signature invalid — refusing" };
  if (compareVersions(manifest.version, opts.currentVersion) <= 0) return { update: false, reason: `already at ${opts.currentVersion}` };
  if (!inRollout(opts.installId, manifest.app, manifest.version, manifest.rolloutPercent ?? 100))
    return { update: false, reason: `outside ${manifest.rolloutPercent}% rollout bucket for now` };
  return { update: true, reason: `${opts.currentVersion} -> ${manifest.version}, signature ok, in rollout` };
}
