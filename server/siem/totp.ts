// RFC 6238 TOTP (SHA-1, 30s step, 6 digits) for MFA enrollment/login.
import crypto from 'crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(text: string): Buffer {
  let bits = 0, value = 0; const out: number[] = [];
  for (const ch of String(text).toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
export const generateTotpSecret = () => base32Encode(crypto.randomBytes(20));
export function totpCode(secret: string, atMs = Date.now()): string {
  const counter = Math.floor(atMs / 30000);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1000000;
  return String(code).padStart(6, '0');
}
export function verifyTotp(secret: string, code: string): boolean {
  return totpCounter(secret, code) !== null;
}
/** Counter of the matching time step, for one-time-use (replay) checks. */
export function totpCounter(secret: string, code: string): number | null {
  const presented = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(presented) || !secret) return null;
  for (const drift of [-1, 0, 1]) {
    const at = Date.now() + drift * 30000;
    const expected = totpCode(secret, at);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(presented)))
      return Math.floor(at / 30000);
  }
  return null;
}
export const otpauthUrl = (secret: string, email: string) =>
  `otpauth://totp/Eyeofhorus:${encodeURIComponent(email)}?secret=${secret}&issuer=Cyverax Horus Shield&digits=6&period=30`;
