#!/usr/bin/env node
// Generate the PNG/ICO favicon + PWA icons from the Horus logo
// geometry (components/HorusLogo.tsx, dark variant) with zero
// dependencies -- a tiny supersampling rasterizer + PNG encoder --
// so every build (npm run build / dev) produces them from source
// and no binary blobs live in the repository. The SVG masters in
// public/ carry the same geometry for browsers that prefer vector.
//
// Outputs (gitignored, regenerated each build):
//   public/favicon.ico                 16/32/48 PNG-embedded ICO
//   public/icons/favicon-32.png
//   public/icons/icon-192.png          PWA "any"
//   public/icons/icon-512.png          PWA "any"
//   public/icons/maskable-512.png      PWA "maskable" (safe-zone pad)
//   public/icons/apple-touch-icon.png  180, full-bleed for iOS
//   agent/packaging/icons/eyeofhorus{,-protected,-attention,-offline}.ico
//                                      Windows tray (16..256, status dot)
//   agent/packaging/icons/eyeofhorus{,-protected,-attention,-offline}.png
//                                      256 logo / Linux hicolor + popover
//   agent/packaging/icons/eyeofhorus-menubar{,-protected,-attention,-offline}.png
//                                      36 (18pt @2x) macOS menu bar
//   agent/packaging/icons/eyeofhorus.icns  macOS app icon (PNG entries)
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
// Fast path: every packaging script calls this; skip the rasterizer
// when all outputs already exist and are newer than this script
// (the logo geometry lives in this file, so its mtime is the key).
{
  const self = fileURLToPath(import.meta.url);
  const expected = [
    'public/favicon.ico', 'public/icons/favicon-32.png',
    'public/icons/icon-192.png', 'public/icons/icon-512.png',
    'public/icons/maskable-512.png', 'public/icons/apple-touch-icon.png',
    ...['', '-protected', '-attention', '-offline'].flatMap((sfx) => [
      `agent/packaging/icons/eyeofhorus${sfx}.ico`,
      `agent/packaging/icons/eyeofhorus${sfx}.png`,
      `agent/packaging/icons/eyeofhorus${sfx}-64.png`,
      `agent/packaging/icons/eyeofhorus-menubar${sfx}.png`,
    ]),
    'agent/packaging/icons/eyeofhorus.icns',
  ].map((rel) => path.join(root, rel));
  const scriptMtime = fs.statSync(self).mtimeMs;
  if (expected.every((f) => fs.existsSync(f) && fs.statSync(f).mtimeMs >= scriptMtime)) {
    console.log('icons: up to date (skipped rasterizer)');
    process.exit(0);
  }
}
const iconsDir = path.join(root, 'public', 'icons');
fs.mkdirSync(iconsDir, { recursive: true });

// --- geometry (100x100 logo space, copied from HorusLogo.tsx) ---
const cubic = (p0, p1, p2, p3, n = 32) => {
  const pts = [];
  for (let i = 0; i <= n; i++) {
    const t = i / n, u = 1 - t;
    pts.push([
      u ** 3 * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t ** 3 * p3[0],
      u ** 3 * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t ** 3 * p3[1],
    ]);
  }
  return pts;
};
const quad = (p0, p1, p2, n = 28) => {
  const pts = [];
  for (let i = 0; i <= n; i++) {
    const t = i / n, u = 1 - t;
    pts.push([u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
              u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1]]);
  }
  return pts;
};
// Shield outline: M50,8 L84,21 C84,56 68,78 50,92 C32,78 16,56 16,21 Z
const shield = [
  [50, 8], [84, 21],
  ...cubic([84, 21], [84, 56], [68, 78], [50, 92]),
  ...cubic([50, 92], [32, 78], [16, 56], [16, 21]),
];
// Coarse shield outline for the fill test (the fine outline above
// is used for the stroke); visually identical at icon sizes.
const shieldFill = [
  [50, 8], [84, 21],
  ...cubic([84, 21], [84, 56], [68, 78], [50, 92], 14),
  ...cubic([50, 92], [32, 78], [16, 56], [16, 21], 14),
];
const strokes = [
  { pts: quad([28, 35], [50, 24], [72, 35]), width: 3.5, color: [34, 211, 238] },
  { pts: cubic([25, 48], [34, 36], [66, 36], [75, 48]), width: 3.5, color: [241, 245, 249] },
  { pts: cubic([25, 48], [34, 60], [66, 60], [75, 48]), width: 2.8, color: [100, 116, 139] },
];
const tail = [
  ...cubic([68, 51], [68, 62], [59, 67], [50, 67]),
  ...cubic([50, 67], [46, 67], [44, 64], [46, 61]),
  ...cubic([46, 61], [48, 58], [54, 60], [54, 53]),
];
const tailStroke = { pts: tail, width: 2.8, color: [34, 211, 238] };
const markerStroke = { pts: [[38, 52], [38, 66]], width: 2.8, color: [6, 182, 212] };
const shieldStroke = { pts: [...shield, shield[0]], width: 2.5, color: [51, 65, 85] };
for (const stroke of [...strokes, tailStroke, markerStroke, shieldStroke])
  stroke.box = bbox(stroke.pts, stroke.width / 2 + 0.1);

function dist2ToSegment(px, py, a, b) {
  const dx = b[0] - a[0], dy = b[1] - a[1];
  const len2 = dx * dx + dy * dy || 1;
  let t = ((px - a[0]) * dx + (py - a[1]) * dy) / len2;
  t = Math.max(0, Math.min(1, t));
  const x = a[0] + t * dx - px, y = a[1] + t * dy - py;
  return x * x + y * y;
}
function bbox(pts, pad) {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const [x, y] of pts) {
    if (x < minX) minX = x; if (x > maxX) maxX = x;
    if (y < minY) minY = y; if (y > maxY) maxY = y;
  }
  return [minX - pad, minY - pad, maxX + pad, maxY + pad];
}
function strokeHit(px, py, stroke) {
  const [minX, minY, maxX, maxY] = stroke.box;
  if (px < minX || px > maxX || py < minY || py > maxY) return false;
  const half = stroke.width / 2;
  return dist2ToPolyline(px, py, stroke.pts, half * half) <= half * half;
}
function dist2ToPolyline(px, py, pts, limit2) {
  let best = Infinity;
  for (let i = 0; i < pts.length - 1; i++) {
    const d = dist2ToSegment(px, py, pts[i], pts[i + 1]);
    if (d < best) {
      best = d;
      if (best <= limit2) break; // hit already decided
    }
  }
  return best;
}
function inPolygon(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const [xi, yi] = pts[i], [xj, yj] = pts[j];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi)
      inside = !inside;
  }
  return inside;
}
const lerp = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t));

/** Colour at a point in 100x100 canvas space; null = transparent. */
function sample(x, y, { rounded, scale, offset, badge }) {
  // Background tile.
  if (rounded) {
    const r = 20;
    const cx = Math.max(r, Math.min(100 - r, x));
    const cy = Math.max(r, Math.min(100 - r, y));
    if (Math.hypot(x - cx, y - cy) > r) return null;
  }
  let color = lerp([15, 23, 42], [2, 6, 23], (x + y) / 200);
  // Into logo space.
  const lx = (x - offset) / scale, ly = (y - offset) / scale;
  if (lx < 0 || lx > 100 || ly < 0 || ly > 100) return color;
  if (lx >= 14 && lx <= 86 && ly >= 6 && ly <= 94 && inPolygon(lx, ly, shieldFill))
    color = lerp([30, 41, 59], [11, 15, 25], Math.max(0, Math.min(1, (ly - 8) / 84)));
  if (strokeHit(lx, ly, shieldStroke)) color = shieldStroke.color;
  for (const s of strokes)
    if (strokeHit(lx, ly, s)) color = s.color;
  const iris = Math.hypot(lx - 50, ly - 48);
  if (iris <= 8.5) color = iris >= 7.25 ? [34, 211, 238] : [2, 6, 23];
  if (iris <= 4) color = [103, 232, 249];
  if (Math.hypot(lx - 51.5, ly - 46.5) <= 1.2) color = [255, 255, 255];
  if (strokeHit(lx, ly, tailStroke)) color = tailStroke.color;
  if (strokeHit(lx, ly, markerStroke)) color = markerStroke.color;
  if (Math.hypot(lx - 50, ly - 20) <= 2) color = [34, 211, 238];
  // Status dot (tray/menu-bar variants): white ring + coloured core in
  // the bottom-right corner, drawn in canvas space so it stays put at
  // every icon size. Green=protected, amber=attention, red=offline.
  if (badge) {
    const d = Math.hypot(x - 82, y - 82);
    if (d <= 13.5) color = [248, 250, 252];
    if (d <= 10.5) color = badge;
  }
  return color;
}

function render(size, opts) {
  const ss = size >= 256 ? 2 : 4; // supersampling factor
  const rgba = Buffer.alloc(size * size * 4);
  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const x = ((px + (sx + 0.5) / ss) / size) * 100;
          const y = ((py + (sy + 0.5) / ss) / size) * 100;
          const c = sample(x, y, opts);
          if (c) { r += c[0]; g += c[1]; b += c[2]; a += 255; }
        }
      }
      const n = ss * ss, i = (py * size + px) * 4;
      // Un-premultiply so transparent corners stay clean.
      const alpha = a / n;
      rgba[i] = alpha ? Math.round(r / n / (alpha / 255)) : 0;
      rgba[i + 1] = alpha ? Math.round(g / n / (alpha / 255)) : 0;
      rgba[i + 2] = alpha ? Math.round(b / n / (alpha / 255)) : 0;
      rgba[i + 3] = Math.round(alpha);
    }
  }
  return rgba;
}

// --- minimal PNG encoder ---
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
  ihdr[8] = 8; ihdr[9] = 6; // 8-bit RGBA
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

const anyIcon = { rounded: true, scale: 0.88, offset: 6 };
const maskable = { rounded: false, scale: 0.72, offset: 14 };
const apple = { rounded: false, scale: 0.88, offset: 6 };
const BADGES = {
  protected: [34, 197, 94],   // green
  attention: [245, 158, 11],  // amber
  offline: [220, 38, 38],     // red (agent unreachable)
};

const outputs = [
  ['icons/favicon-32.png', png(32, anyIcon)],
  ['icons/icon-192.png', png(192, anyIcon)],
  ['icons/icon-512.png', png(512, anyIcon)],
  ['icons/maskable-512.png', png(512, maskable)],
  ['icons/apple-touch-icon.png', png(180, apple)],
];
for (const [rel, data] of outputs) {
  fs.writeFileSync(path.join(root, 'public', rel), data);
  console.log(`icons: public/${rel} (${data.length} bytes)`);
}
// PNG-embedded ICO. Size byte 0 means 256 in the ICO directory.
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
    header.writeUInt16LE(1, entry + 4); // planes
    header.writeUInt16LE(32, entry + 6); // bpp
    header.writeUInt32LE(pngs[i].length, entry + 8);
    header.writeUInt32LE(offset, entry + 12);
    offset += pngs[i].length;
  });
  return Buffer.concat([header, ...pngs]);
}
const faviconIco = ico([16, 32, 48], anyIcon);
fs.writeFileSync(path.join(root, 'public', 'favicon.ico'), faviconIco);
console.log(`icons: public/favicon.ico (${faviconIco.length} bytes)`);

// --- Desktop endpoint tray / menu-bar / launcher icons -------------
// Same Horus logo, always visible in the Windows system tray (right
// status bar), macOS menu bar and Linux launcher/tray, with a status
// dot. Generated here so agent packaging + the console agent bundle
// ship real logo files without binary blobs in git.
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
// macOS .icns (PNG-compressed entries; no iconutil needed).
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
