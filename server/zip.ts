// Minimal ZIP writer (STORE method, no compression) for evidence exports.
// Deterministic structure, CRC-32 per entry; readable by unzip/Explorer.
// No external dependency and no fabricated content: callers pass real files.
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();
export function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
export interface ZipEntry { name: string; data: Buffer | string }

// Phase 40: hard caps, checked BEFORE any header is written. This writer
// emits classic ZIP (no ZIP64): entry count and name length are UInt16
// fields, sizes/offsets UInt32 -- past those, writeUInt* threw a raw
// RangeError mid-build (or, worse, a truncated field would corrupt the
// archive). The caps below sit far under the format limits and far
// above the evidence bundle's real shape (11 files); oversize is an
// honest, named refusal the caller can surface as 413.
export const ZIP_MAX_ENTRIES = 4096;
export const ZIP_MAX_NAME_BYTES = 1024;
export const ZIP_MAX_ENTRY_BYTES = 128 * 1024 * 1024;
export const ZIP_MAX_TOTAL_BYTES = 256 * 1024 * 1024;

export function buildZip(entries: ZipEntry[], when = new Date()): Buffer {
  if (entries.length > ZIP_MAX_ENTRIES)
    throw new Error(`ZIP entry count ${entries.length} exceeds the ${ZIP_MAX_ENTRIES}-entry limit.`);
  let totalBytes = 0;
  const dosTime = ((when.getHours() & 31) << 11) | ((when.getMinutes() & 63) << 5) |
    ((Math.floor(when.getSeconds() / 2)) & 31);
  const dosDate = (((Math.max(0, when.getFullYear() - 1980)) & 127) << 9) |
    (((when.getMonth() + 1) & 15) << 5) | (when.getDate() & 31);
  const locals: Buffer[] = []; const centrals: Buffer[] = []; let offset = 0;
  for (const e of entries) {
    // Phase 38: entry names can never escape the extraction directory
    // (../, absolute, drive-letter segments are dropped, not kept).
    const safeName = e.name.replace(/\\/g, '/').split('/')
      .filter((s) => s && s !== '.' && s !== '..' && !/^[a-zA-Z]:$/.test(s))
      .join('/') || 'file';
    const name = Buffer.from(safeName, 'utf8');
    if (name.length > ZIP_MAX_NAME_BYTES)
      throw new Error(`ZIP entry name exceeds the ${ZIP_MAX_NAME_BYTES}-byte limit.`);
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, 'utf8');
    if (data.length > ZIP_MAX_ENTRY_BYTES)
      throw new Error(`ZIP entry "${safeName}" exceeds the ${ZIP_MAX_ENTRY_BYTES}-byte per-entry limit.`);
    totalBytes += data.length;
    if (totalBytes > ZIP_MAX_TOTAL_BYTES)
      throw new Error(`ZIP contents exceed the ${ZIP_MAX_TOTAL_BYTES}-byte total limit.`);
    // Classic-ZIP UInt32 offsets: refuse before offset can overflow.
    if (offset + 30 + name.length + data.length > 0xffffffff)
      throw new Error('ZIP archive exceeds the classic ZIP 4 GiB offset limit (no ZIP64).');
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8); local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12); local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26); local.writeUInt16LE(0, 28);
    locals.push(local, name, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6); central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10); central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14); central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const centralSize = centrals.reduce((a, b) => a + b.length, 0);
  if (centralSize > 0xffffffff || offset > 0xffffffff)
    throw new Error('ZIP archive exceeds the classic ZIP 4 GiB offset limit (no ZIP64).');
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}
