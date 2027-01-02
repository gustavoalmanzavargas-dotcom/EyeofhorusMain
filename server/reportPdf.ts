// Real server-side PDF rendering for client value reports (Phase 10B).
//
// Zero-dependency PDF 1.4 writer: multi-page A4, word-wrapped text,
// headings/bullets parsed from the report's stored Markdown, a branding
// accent bar + organization header, page-number footer, document
// metadata, and FlateDecode-compressed content streams. It renders the
// exact stored report text -- no numbers are recomputed or invented at
// download time, so the PDF, Markdown, HTML, JSON and CSV of one report
// record always agree.
//
// Text encoding is WinAnsi (Helvetica core font): Latin-1 characters
// (including Spanish accents) render natively; characters outside
// WinAnsi are transliterated where a close ASCII form exists and
// otherwise replaced with '?', never silently dropped mid-word.

import zlib from 'zlib';

export interface ReportBranding {
  orgName: string;
  accentHex: string; // '#rrggbb'
  hidePoweredBy: boolean;
  source: string; // 'schedule' | 'request' | 'console' | 'default'
}

export const BRANDING_ACCENT_HEX: Record<string, string> = {
  indigo: '#4f46e5', amber: '#f59e0b', emerald: '#10b981', crimson: '#dc2626',
};

/** Validate an accent coming from a request/schedule/console config. */
export function normalizeAccentHex(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  if (BRANDING_ACCENT_HEX[s]) return BRANDING_ACCENT_HEX[s];
  if (/^#[0-9a-f]{6}$/.test(s)) return s;
  return null;
}

const TRANSLITERATE: Record<string, string> = {
  '—': '-', '–': '-', '·': '-', '•': '-', '…': '...',
  '“': '"', '”': '"', '‘': "'", '’': "'", '→': '->',
  '✓': 'yes', '✗': 'no', '⚠': '!', '\u00a0': ' ',
};

/** Encode a string as WinAnsi bytes for a PDF literal string. */
export function winAnsiBytes(s: string): Buffer {
  const out: number[] = [];
  for (const ch of String(s ?? '')) {
    const t = TRANSLITERATE[ch] ?? ch;
    for (const c of t) {
      const code = c.codePointAt(0) || 63;
      // WinAnsi printable range; 0x80-0x9F are mostly punctuation in
      // WinAnsi but control codes in Latin-1, so only accept >= 0xA0
      // above ASCII (covers á é í ó ú ñ ü ¡ ¿ and friends).
      out.push(code >= 32 && code <= 126 || code >= 160 && code <= 255 ? code : 63);
    }
  }
  return Buffer.from(out);
}

function pdfLiteral(s: string): string {
  // latin1 round-trip keeps byte values 1:1 in the output Buffer.
  return '(' + winAnsiBytes(s).toString('latin1')
    .replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)')
    .replace(/\r/g, '\\r').replace(/\n/g, '\\n') + ')';
}

// Rough Helvetica advance widths (units of em) for wrapping only;
// exact metrics are not needed for a text report.
function charWidthEm(c: string): number {
  if (c === ' ') return 0.278;
  if ('iljtf.,:;\'|!'.includes(c)) return 0.30;
  if ('mwMW'.includes(c)) return 0.85;
  if (c >= 'A' && c <= 'Z') return 0.67;
  if (c >= '0' && c <= '9') return 0.556;
  return 0.52;
}
export function wrapText(text: string, fontSize: number, maxWidthPt: number): string[] {
  const fits = (s: string) =>
    [...s].reduce((n, c) => n + charWidthEm(c), 0) * fontSize <= maxWidthPt;
  const lines: string[] = [];
  for (const para of String(text ?? '').split('\n')) {
    if (!para.trim()) { lines.push(''); continue; }
    let line = '';
    for (const word of para.split(/\s+/).filter(Boolean)) {
      const candidate = line ? `${line} ${word}` : word;
      if (fits(candidate)) { line = candidate; continue; }
      if (line) lines.push(line);
      if (fits(word)) { line = word; continue; }
      // Single word longer than the line: hard-split it.
      let rest = word;
      while (rest && !fits(rest)) {
        let cut = rest.length;
        while (cut > 1 && !fits(rest.slice(0, cut))) cut--;
        lines.push(rest.slice(0, cut));
        rest = rest.slice(cut);
      }
      line = rest;
    }
    if (line) lines.push(line);
  }
  return lines;
}

interface PdfLine { text: string; size: number; bold: boolean; gapBefore: number; indent: number; color?: [number, number, number] }

const PAGE_W = 595.28, PAGE_H = 841.89; // A4 pt
const MARGIN = 48;
const CONTENT_W = PAGE_W - MARGIN * 2;
const TOP = PAGE_H - 64;
const BOTTOM = 56;

function hexRgb(hex: string): [number, number, number] {
  const m = /^#([0-9a-f]{6})$/i.exec(hex || '');
  if (!m) return [0.31, 0.275, 0.898];
  const n = parseInt(m[1], 16);
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
}
const rgb = (c: [number, number, number]) => c.map((v) => v.toFixed(3)).join(' ');

/** Parse the stored report Markdown into styled, wrapped PDF lines. */
function markdownLines(markdown: string, accent: [number, number, number]): PdfLine[] {
  const lines: PdfLine[] = [];
  let firstHeading = true;
  for (const raw of String(markdown || '').split('\n')) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    if (line.startsWith('# ')) {
      for (const w of wrapText(line.slice(2), firstHeading ? 19 : 15, CONTENT_W))
        lines.push({ text: w, size: firstHeading ? 19 : 15, bold: true, gapBefore: firstHeading ? 0 : 14, indent: 0 });
      firstHeading = false;
    } else if (line.startsWith('## ')) {
      for (const w of wrapText(line.slice(3), 13, CONTENT_W))
        lines.push({ text: w, size: 13, bold: true, gapBefore: 16, indent: 0, color: accent });
    } else if (line.startsWith('### ')) {
      for (const w of wrapText(line.slice(4), 11, CONTENT_W))
        lines.push({ text: w, size: 11, bold: true, gapBefore: 10, indent: 0 });
    } else if (line.startsWith('- ')) {
      const wrapped = wrapText(line.slice(2), 10.5, CONTENT_W - 16);
      wrapped.forEach((w, i) => lines.push({
        text: i === 0 ? `-  ${w}` : `   ${w}`, size: 10.5, bold: false,
        gapBefore: i === 0 ? 3 : 1, indent: 6,
      }));
    } else {
      for (const w of wrapText(line, 10.5, CONTENT_W))
        lines.push({ text: w, size: 10.5, bold: false, gapBefore: 3, indent: 0 });
    }
  }
  return lines;
}

/**
 * Render a stored report record to a real PDF. Uses the branding
 * snapshot stored on the record when present; the caller may pass
 * current console branding for legacy records generated before
 * branding snapshots existed.
 */
export function renderReportPdf(record: any, branding: ReportBranding): Buffer {
  const accent = hexRgb(branding.accentHex);
  const orgName = (branding.orgName || '').trim();
  const lines = markdownLines(record?.markdown || '', accent);

  // Paginate.
  const pages: PdfLine[][] = [[]];
  let y = TOP;
  for (const line of lines) {
    const need = line.gapBefore + line.size * 1.35;
    if (y - need < BOTTOM && pages[pages.length - 1].length) {
      pages.push([]); y = TOP;
    }
    pages[pages.length - 1].push(line);
    y -= need;
  }
  if (!pages[0].length) pages[0].push({ text: 'No report content stored.', size: 10.5, bold: false, gapBefore: 0, indent: 0 });

  const pageStreams = pages.map((pageLines, pageIdx) => {
    const ops: string[] = [];
    // Branding accent bar + organization header on every page.
    ops.push(`${rgb(accent)} rg 0 ${PAGE_H - 10} ${PAGE_W} 10 re f`);
    if (orgName) {
      ops.push(`BT /F2 10 Tf ${rgb(accent)} rg ${MARGIN} ${PAGE_H - 34} Td ${pdfLiteral(orgName)} Tj ET`);
    }
    let cy = TOP;
    for (const line of pageLines) {
      cy -= line.gapBefore + line.size;
      const color = line.color || [0.06, 0.09, 0.16] as [number, number, number];
      ops.push(`BT /${line.bold ? 'F2' : 'F1'} ${line.size} Tf ${rgb(color)} rg ${MARGIN + line.indent} ${cy.toFixed(1)} Td ${pdfLiteral(line.text)} Tj ET`);
      cy -= line.size * 0.35;
    }
    // Footer: page number + powered-by unless branding hides it.
    const footerLeft = branding.hidePoweredBy ? '' : 'Generated by Cyverax Horus Shield';
    const footerRight = `Page ${pageIdx + 1} of ${pages.length}`;
    ops.push(`BT /F1 8.5 Tf 0.42 0.45 0.50 rg ${MARGIN} 36 Td ${pdfLiteral(footerLeft)} Tj ET`);
    const rightWidth = [...footerRight].reduce((n, c) => n + charWidthEm(c), 0) * 8.5;
    ops.push(`BT /F1 8.5 Tf 0.42 0.45 0.50 rg ${(PAGE_W - MARGIN - rightWidth).toFixed(1)} 36 Td ${pdfLiteral(footerRight)} Tj ET`);
    return zlib.deflateSync(Buffer.from(ops.join('\n'), 'latin1'));
  });

  // Assemble objects: 1 catalog, 2 pages, 3/4 fonts, 5 info,
  // then per page: page object + content stream.
  const title = `Security Value Report - ${record?.client || record?.instanceId || 'client'}`;
  const objects: Buffer[] = [];
  const pageObjNums = pages.map((_, i) => 6 + i * 2);
  objects.push(Buffer.from(`<< /Type /Catalog /Pages 2 0 R >>`));
  objects.push(Buffer.from(`<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(' ')}] /Count ${pages.length} >>`));
  objects.push(Buffer.from(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`));
  objects.push(Buffer.from(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>`));
  objects.push(Buffer.from(
    `<< /Title ${pdfLiteral(title)} /Author ${pdfLiteral(orgName || 'Cyverax Horus Shield')} ` +
    `/Creator (Cyverax Horus Shield) /Producer (Cyverax Horus Shield report renderer) ` +
    `/CreationDate (D:${String(record?.generatedAt || new Date().toISOString()).replace(/[^0-9]/g, '').slice(0, 14)}Z) >>`, 'latin1'));
  pages.forEach((_, i) => {
    objects.push(Buffer.from(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] ` +
      `/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${pageObjNums[i] + 1} 0 R >>`));
    const stream = pageStreams[i];
    objects.push(Buffer.concat([
      Buffer.from(`<< /Length ${stream.length} /Filter /FlateDecode >>\nstream\n`),
      stream,
      Buffer.from(`\nendstream`),
    ]));
  });

  const chunks: Buffer[] = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
  const offsets: number[] = [];
  let pos = chunks[0].length;
  objects.forEach((body, i) => {
    offsets.push(pos);
    const obj = Buffer.concat([Buffer.from(`${i + 1} 0 obj\n`), body, Buffer.from(`\nendobj\n`)]);
    chunks.push(obj); pos += obj.length;
  });
  const xrefAt = pos;
  const xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n` +
    offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  chunks.push(Buffer.from(xref, 'latin1'));
  return Buffer.concat(chunks);
}
