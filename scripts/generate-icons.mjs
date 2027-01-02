#!/usr/bin/env node
// Phase 60: generate every Cyverax Horus Shield icon from the LOCKED B+C
// logo Gustavo approved 2026-12-30 (bold falcon-eye shield, cyan ->
// blue -> violet). The exact extracted master lives in
// assets/eyeofhorus-logo.png.b64 (512x512, transparent; base64
// text so it commits through the GitHub connector, which cannot
// push binaries). Do NOT redraw it: this script only decodes,
// downscales (premultiplied box filter) and composites it onto the
// dark tile / status dots. Outputs (gitignored, regenerated each
// build): favicon.ico, PWA icons, apple-touch-icon,
// public/eyeofhorus-logo.png (sidebar/login), Windows tray .ico,
// Linux hicolor .png, macOS menubar .png + .icns, and the exact
// SVG wrappers (favicon.svg, icons/*.svg, docs/assets/*.svg)
// embedding the same raster.
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const masterB64Path = path.join(root, 'assets', 'eyeofhorus-logo.png.b64');
{
  const self = fileURLToPath(import.meta.url);
  const expected = [
    'public/favicon.ico', 'public/eyeofhorus-logo.png',
    'public/icons/favicon-32.png', 'public/icons/icon-192.png',
    'public/icons/icon-512.png', 'public/icons/maskable-512.png',
    'public/icons/apple-touch-icon.png',
    ...['', '-protected', '-attention', '-offline'].flatMap((sfx) => [
      `agent/packaging/icons/eyeofhorus${sfx}.ico`,
      `agent/packaging/icons/eyeofhorus${sfx}.png`,
      `agent/packaging/icons/eyeofhorus${sfx}-64.png`,
      `agent/packaging/icons/eyeofhorus-menubar${sfx}.png`,
    ]),
    'agent/packaging/icons/eyeofhorus.icns',
  ].map((rel) => path.join(root, rel));
  const keyMtime = Math.max(fs.statSync(self).mtimeMs, fs.statSync(masterB64Path).mtimeMs);
  if (expected.every((f) => fs.existsSync(f) && fs.statSync(f).mtimeMs >= keyMtime)) {
    console.log('icons: up to date (locked B+C logo)');
    process.exit(0);
  }
}

// --- decode the master PNG (8-bit RGBA, non-interlaced) ---
function decodePng(buf) {
  let off = 8, width = 0, height = 0, bitDepth = 0, colorType = 0;
  const idat = [];
  while (off < buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('ascii', off + 4, off + 8);
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0); height = data.readUInt32BE(4);
      bitDepth = data[8]; colorType = data[9];
      if (data[12] !== 0) throw new Error('interlaced master logo unsupported');
    } else if (type === 'IDAT') idat.push(data);
    off += 12 + len;
  }
  if (bitDepth !== 8 || ![2, 6].includes(colorType))
    throw new Error(`unsupported master logo PNG: depth ${bitDepth} type ${colorType}`);
  const bpp = colorType === 6 ? 4 : 3;
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * bpp;
  const out = Buffer.alloc(width * height * 4);
  let prev = Buffer.alloc(stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const line = Buffer.from(raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1)));
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? line[x - bpp] : 0;
      const b = prev[x];
      const c = x >= bpp ? prev[x - bpp] : 0;
      let v = line[x];
      if (filter === 1) v += a;
      else if (filter === 2) v += b;
      else if (filter === 3) v += (a + b) >> 1;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
      } else if (filter !== 0) throw new Error(`bad PNG filter ${filter}`);
      line[x] = v & 0xff;
    }
    for (let x = 0; x < width; x++) {
      const si = x * bpp, di = (y * width + x) * 4;
      out[di] = line[si]; out[di + 1] = line[si + 1]; out[di + 2] = line[si + 2];
      out[di + 3] = bpp === 4 ? line[si + 3] : 255;
    }
    prev = line;
  }
  return { width, height, rgba: out };
}

const masterPng = Buffer.from(fs.readFileSync(masterB64Path, 'utf8').replace(/\s/g, ''), 'base64');
const master = decodePng(masterPng);
if (master.width !== master.height) throw new Error('master logo must be square');

// Premultiplied box downscale of the master into a size x size tile.
// opts: rounded dark tile, logo scale/offset (fractions), badge dot.
function render(size, { rounded = true, scale = 0.92, badge = null, tile = true } = {}) {
  const rgba = Buffer.alloc(size * size * 4);
  const logoPx = size * scale;
  const off = (size - logoPx) / 2;
  const srcPerDst = master.width / logoPx;
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      if (tile) {
        const x = (px + 0.5) / size * 100, y = (py + 0.5) / size * 100;
        let inside = true;
        if (rounded) {
          const rad = 22;
          const cx = Math.max(rad, Math.min(100 - rad, x));
          const cy = Math.max(rad, Math.min(100 - rad, y));
          inside = Math.hypot(x - cx, y - cy) <= rad;
        }
        if (inside) {
          const t = (x + y) / 200;
          r = 10 + (2 - 10) * t; g = 22 + (6 - 22) * t; b = 44 + (23 - 44) * t; a = 255;
        }
      }
      // Logo sample: average the master box under this pixel.
      const sx0 = (px - off) * srcPerDst, sy0 = (py - off) * srcPerDst;
      const sx1 = sx0 + srcPerDst, sy1 = sy0 + srcPerDst;
      if (sx1 > 0 && sy1 > 0 && sx0 < master.width && sy0 < master.height) {
        let lr = 0, lg = 0, lb = 0, la = 0, n = 0;
        const ix0 = Math.max(0, Math.floor(sx0)), ix1 = Math.min(master.width - 1, Math.ceil(sx1) - 1);
        const iy0 = Math.max(0, Math.floor(sy0)), iy1 = Math.min(master.height - 1, Math.ceil(sy1) - 1);
        for (let sy = iy0; sy <= iy1; sy++) {
          for (let sx = ix0; sx <= ix1; sx++) {
            const i = (sy * master.width + sx) * 4;
            const alpha = master.rgba[i + 3] / 255;
            lr += master.rgba[i] * alpha; lg += master.rgba[i + 1] * alpha;
            lb += master.rgba[i + 2] * alpha; la += alpha; n++;
          }
        }
        if (n > 0 && la > 0) {
          const alpha = la / n;
          const inv = 1 - alpha;
          r = lr / n + r * inv; g = lg / n + g * inv; b = lb / n + b * inv;
          a = alpha * 255 + a * inv;
        }
      }
      if (badge) {
        const x = (px + 0.5) / size * 100, y = (py + 0.5) / size * 100;
        const d = Math.hypot(x - 82, y - 82);
        if (d <= 13.5) { r = 248; g = 250; b = 252; a = 255; }
        if (d <= 10.5) { [r, g, b] = badge; a = 255; }
      }
      const i = (py * size + px) * 4;
      rgba[i] = Math.round(r); rgba[i + 1] = Math.round(g);
      rgba[i + 2] = Math.round(b); rgba[i + 3] = Math.round(a);
    }
  }
  return rgba;
}

// --- minimal PNG encoder (unchanged) ---
const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
function encodePng(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6;
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++)
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
const png = (size, opts) => encodePng(size, render(size, opts));

const anyIcon = { rounded: true, scale: 0.92 };
const maskable = { rounded: false, scale: 0.72 };
const apple = { rounded: false, scale: 0.92 };
const BADGES = {
  protected: [34, 197, 94],
  attention: [245, 158, 11],
  offline: [220, 38, 38],
};

const iconsDir = path.join(root, 'public', 'icons');
fs.mkdirSync(iconsDir, { recursive: true });
const outputs = [
  ['icons/favicon-32.png', png(32, anyIcon)],
  ['icons/icon-192.png', png(192, anyIcon)],
  ['icons/icon-512.png', png(512, anyIcon)],
  ['icons/maskable-512.png', png(512, maskable)],
  ['icons/apple-touch-icon.png', png(180, apple)],
  ['eyeofhorus-logo.png', masterPng],
];
for (const [rel, data] of outputs) {
  fs.writeFileSync(path.join(root, 'public', rel), data);
  console.log(`icons: public/${rel} (${data.length} bytes)`);
}

function ico(sizes, opts) {
  const pngs = sizes.map((size) => png(size, opts));
  const header = Buffer.alloc(6 + sizes.length * 16);
  header.writeUInt16LE(0, 0); header.writeUInt16LE(1, 2);
  header.writeUInt16LE(sizes.length, 4);
  let offset = header.length;
  sizes.forEach((size, i) => {
    const entry = 6 + i * 16;
    header[entry] = size >= 256 ? 0 : size;
    header[entry + 1] = size >= 256 ? 0 : size;
    header.writeUInt16LE(1, entry + 4);
    header.writeUInt16LE(32, entry + 6);
    header.writeUInt32LE(pngs[i].length, entry + 8);
    header.writeUInt32LE(offset, entry + 12);
    offset += pngs[i].length;
  });
  return Buffer.concat([header, ...pngs]);
}
const faviconIco = ico([16, 32, 48], anyIcon);
fs.writeFileSync(path.join(root, 'public', 'favicon.ico'), faviconIco);
console.log(`icons: public/favicon.ico (${faviconIco.length} bytes)`);

// Exact SVG wrappers embedding the locked raster (no redraw).
const dataUri = `data:image/png;base64,${masterPng.toString('base64')}`;
const logoSvg = (pad, bg) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="Cyverax Horus Shield">${bg ? `<rect width="512" height="512" rx="112" fill="#071528"/>` : ''}<image href="${dataUri}" x="${pad}" y="${pad}" width="${512 - pad * 2}" height="${512 - pad * 2}"/></svg>\n`;
fs.writeFileSync(path.join(root, 'public', 'favicon.svg'), logoSvg(20, true));
fs.writeFileSync(path.join(iconsDir, 'icon.svg'), logoSvg(20, true));
fs.writeFileSync(path.join(iconsDir, 'maskable.svg'), logoSvg(72, true));
const docsAssets = path.join(root, 'docs', 'assets');
fs.mkdirSync(docsAssets, { recursive: true });
fs.writeFileSync(path.join(docsAssets, 'eyeofhorus-logo.svg'), logoSvg(0, false));
// GitHub social preview (1280x640) as committed SVG; upload the PNG
// render in Settings -> Social preview (GitHub has no API for it).
const social = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" role="img" aria-label="Cyverax Horus Shield">
<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#0a1c38"/><stop offset="0.55" stop-color="#050d1d"/><stop offset="1" stop-color="#04101f"/>
</linearGradient><linearGradient id="line" x1="0" y1="0" x2="1" y2="0">
<stop offset="0" stop-color="#00e5ff"/><stop offset="0.55" stop-color="#007aff"/><stop offset="1" stop-color="#7c3aed"/>
</linearGradient></defs>
<rect width="1280" height="640" fill="url(#bg)"/>
<image href="${dataUri}" x="90" y="110" width="420" height="420"/>
<text x="570" y="290" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="56" font-weight="700" fill="#ffffff">Cyverax Horus Shield</text>
<text x="574" y="350" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="30" letter-spacing="6" fill="#7dd3fc">SOC · XDR · SIEM</text>
<rect x="574" y="385" width="420" height="4" rx="2" fill="url(#line)"/>
<text x="574" y="445" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif" font-size="27" fill="#cbd5e1">Cyverax security operations console</text>
</svg>\n`;
fs.writeFileSync(path.join(docsAssets, 'social-preview.svg'), social);
console.log('icons: exact SVG wrappers + docs/assets/social-preview.svg');

// Desktop Sentinel tray / menu-bar / launcher icons (same logo).
const trayDir = path.join(root, 'agent', 'packaging', 'icons');
fs.mkdirSync(trayDir, { recursive: true });
const traySizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
for (const [name, badge] of [['', null], ...Object.entries(BADGES)]) {
  const opts = badge ? { ...anyIcon, badge } : anyIcon;
  const suffix = name ? `-${name}` : '';
  const icoData = ico(traySizes, opts);
  fs.writeFileSync(path.join(trayDir, `eyeofhorus${suffix}.ico`), icoData);
  console.log(`icons: agent/packaging/icons/eyeofhorus${suffix}.ico (${icoData.length} bytes)`);
  for (const [file, size] of [
    [`eyeofhorus${suffix}.png`, 256],
    [`eyeofhorus${suffix}-64.png`, 64],
    [`eyeofhorus-menubar${suffix}.png`, 36],
  ]) {
    const data = png(size, opts);
    fs.writeFileSync(path.join(trayDir, file), data);
    console.log(`icons: agent/packaging/icons/${file} (${data.length} bytes)`);
  }
}
const icnsEntries = [['icp4', 16], ['icp5', 32], ['icp6', 64],
  ['ic07', 128], ['ic08', 256], ['ic09', 512]];
const icnsParts = icnsEntries.map(([type, size]) => {
  const data = png(size, anyIcon);
  const head = Buffer.alloc(8);
  head.write(type, 0, 'ascii');
  head.writeUInt32BE(data.length + 8, 4);
  return Buffer.concat([head, data]);
});
const icnsBody = Buffer.concat(icnsParts);
const icnsHead = Buffer.alloc(8);
icnsHead.write('icns', 0, 'ascii');
icnsHead.writeUInt32BE(icnsBody.length + 8, 4);
const icns = Buffer.concat([icnsHead, icnsBody]);
fs.writeFileSync(path.join(trayDir, 'eyeofhorus.icns'), icns);
console.log(`icons: agent/packaging/icons/eyeofhorus.icns (${icns.length} bytes)`);
