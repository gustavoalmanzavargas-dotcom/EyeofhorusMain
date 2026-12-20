// Shared IP address parsing/canonicalization (phase 9C: IPv6 depth).
//
// Before this module every server-side IP path was IPv4-only: IPv6 IOCs
// were rejected at import, IPv6 CIDRs could not be stored or matched,
// the perimeter blocklist export skipped IPv6 indicators as "invalid",
// and the instance blacklist/whitelist refused IPv6 addresses outright
// (even though the endpoint agent already blocks IPv6 via nft ip6 /
// netsh / pf). This module is the one place that parses both families:
//
//   * parseIp()      -> { family: 4|6, value: BigInt, canonical: string }
//   * parseIpCidr()  -> network range { family, bits, start, end, canonical }
//   * normalizeIp()  -> canonical string or null (storage/comparison form)
//   * normalizeCidr()-> canonical "network/bits" or null
//
// Canonical form: IPv4 dotted quad without leading zeros; IPv6 RFC 5952
// style (lowercase, longest zero run >= 2 compressed with "::", first
// run wins on ties). IPv4-mapped IPv6 (::ffff:a.b.c.d and the hex form
// ::ffff:xxxx:xxxx) unwraps to the IPv4 address, so a mapped source in
// telemetry matches the IPv4 IOC/blacklist entry an operator wrote, and
// vice versa. Zone ids (fe80::1%eth0) are refused: they are interface-
// local, not a routable indicator. No DNS, no guessing: anything that
// does not parse exactly returns null.

export interface ParsedIp { family: 4 | 6; value: bigint; canonical: string }
export interface ParsedCidr {
  family: 4 | 6; bits: number; start: bigint; end: bigint; canonical: string;
}

const V4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function parseIpv4(raw: string): ParsedIp | null {
  const m = V4_RE.exec(String(raw || '').trim());
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  if (octets.some((o) => o > 255)) return null;
  // Leading zeros are ambiguous (octal in some parsers); refuse them
  // rather than guess, except the literal "0".
  if (m.slice(1).some((o) => o.length > 1 && o.startsWith('0'))) return null;
  const value = octets.reduce((acc, o) => (acc << 8n) | BigInt(o), 0n);
  return { family: 4, value, canonical: octets.join('.') };
}

/** Parse an IPv6 address into 8 hextets, or null. Handles "::" (at most
 *  once) and a trailing embedded IPv4 quad. */
function parseIpv6Hextets(raw: string): number[] | null {
  const v = String(raw || '').trim().toLowerCase();
  if (!v.includes(':') || v.includes('%')) return null;
  const halves = v.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === '') return [];
    const parts = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p.includes('.')) {
        // Embedded IPv4 is only legal as the final 32 bits.
        if (i !== parts.length - 1) return null;
        const v4 = parseIpv4(p);
        if (!v4) return null;
        out.push(Number(v4.value >> 16n), Number(v4.value & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const left = parseSide(halves[0]);
  if (left === null) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parseSide(halves[1]);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  // "::" must compress at least one group of zeros.
  if (missing < 1) return null;
  return [...left, ...Array(missing).fill(0), ...right];
}

export function formatIpv6(hextets: number[]): string {
  // Longest run of >= 2 zero hextets -> "::" (first run wins ties).
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart < 0) { curStart = i; curLen = 1; } else curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else { curStart = -1; curLen = 0; }
  }
  const hex = hextets.map((h) => h.toString(16));
  if (bestLen < 2) return hex.join(':');
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

export function parseIpv6(raw: string): ParsedIp | null {
  const hextets = parseIpv6Hextets(raw);
  if (!hextets) return null;
  // IPv4-mapped ::ffff:a.b.c.d unwraps to IPv4 (see header).
  if (hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff) {
    const value = (BigInt(hextets[6]) << 16n) | BigInt(hextets[7]);
    const octets = [24, 16, 8, 0].map((s) => Number((value >> BigInt(s)) & 0xffn));
    return { family: 4, value, canonical: octets.join('.') };
  }
  const value = hextets.reduce((acc, h) => (acc << 16n) | BigInt(h), 0n);
  return { family: 6, value, canonical: formatIpv6(hextets) };
}

export function parseIp(raw: string): ParsedIp | null {
  const v = String(raw || '').trim();
  return v.includes(':') ? parseIpv6(v) : parseIpv4(v);
}

/** Canonical storage/comparison form, or null when not a valid IP. */
export function normalizeIp(raw: string): string | null {
  return parseIp(raw)?.canonical ?? null;
}

export function parseIpCidr(raw: string): ParsedCidr | null {
  const v = String(raw || '').trim();
  const slash = v.lastIndexOf('/');
  if (slash < 0) return null;
  const addrRaw = v.slice(0, slash);
  const bitsRaw = v.slice(slash + 1);
  if (!/^\d{1,3}$/.test(bitsRaw)) return null;
  let bits = Number(bitsRaw);
  // IPv4-mapped IPv6 CIDR (phase 16B): "::ffff:192.0.2.0/120" is the
  // mapped spelling of 192.0.2.0/24. parseIp() unwraps the address to
  // IPv4, so a v6 prefix length (>32) used to be rejected outright and
  // the range never matched anything. Prefix lengths >= 96 convert to
  // the IPv4 range (bits - 96); <= 32 keep the legacy interpretation
  // already-stored records were written under (mapped address, IPv4
  // prefix length). 33..95 would straddle the mapped boundary and
  // silently widen past the IPv4 space the operator named, so it is
  // refused (fail closed) rather than guessed.
  const hextets = addrRaw.includes(':') ? parseIpv6Hextets(addrRaw) : null;
  if (hextets && hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff) {
    if (bits >= 96) bits -= 96;
    else if (bits > 32) return null;
  }
  const addr = parseIp(addrRaw);
  if (!addr) return null;
  const total = addr.family === 4 ? 32 : 128;
  if (bits > total) return null;
  const hostBits = BigInt(total - bits);
  const start = hostBits === 0n ? addr.value : (addr.value >> hostBits) << hostBits;
  const end = hostBits === 0n ? addr.value : start | ((1n << hostBits) - 1n);
  let network: string;
  if (addr.family === 4) {
    network = [24, 16, 8, 0].map((s) => Number((start >> BigInt(s)) & 0xffn)).join('.');
  } else {
    const hextets = Array.from({ length: 8 }, (_, i) =>
      Number((start >> BigInt(112 - 16 * i)) & 0xffffn));
    network = formatIpv6(hextets);
  }
  return { family: addr.family, bits, start, end, canonical: `${network}/${bits}` };
}

export function normalizeCidr(raw: string): string | null {
  return parseIpCidr(raw)?.canonical ?? null;
}

/** Range for an IP (single host) or CIDR string, family-tagged so v4
 *  and v6 ranges never compare against each other. */
export function ipOrCidrRange(raw: string):
  { family: 4 | 6; start: bigint; end: bigint } | null {
  const cidr = parseIpCidr(raw);
  if (cidr) return { family: cidr.family, start: cidr.start, end: cidr.end };
  const ip = parseIp(raw);
  return ip ? { family: ip.family, start: ip.value, end: ip.value } : null;
}

/** An IPv4 range embedded in IPv6 space (::ffff:a.b.c.d), so a v6 range
 *  that covers the mapped block (e.g. ::/0) also covers the IPv4 and
 *  IPv4-mapped addresses parseIp() unwraps to family 4. The reverse
 *  never holds: a non-mapped IPv6 address is not inside any IPv4 range. */
const MAPPED_BASE = 0xffffn << 32n;
const asMapped = (r: { start: bigint; end: bigint }) =>
  ({ start: MAPPED_BASE | r.start, end: MAPPED_BASE | r.end });

export const rangesOverlap = (
  a: { family: number; start: bigint; end: bigint },
  b: { family: number; start: bigint; end: bigint },
) => {
  const [x, y] = a.family === b.family ? [a, b]
    : a.family === 4 ? [asMapped(a), b] : [a, asMapped(b)];
  return x.start <= y.end && y.start <= x.end;
};

export const ipInRange = (
  ip: ParsedIp, range: { family: number; start: bigint; end: bigint },
) => {
  if (ip.family === range.family)
    return ip.value >= range.start && ip.value <= range.end;
  if (ip.family === 4 && range.family === 6) {
    const mapped = MAPPED_BASE | ip.value;
    return mapped >= range.start && mapped <= range.end;
  }
  return false;
};
