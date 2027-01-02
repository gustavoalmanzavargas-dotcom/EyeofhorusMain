// Loopback probe of the Cyverax Horus Shield console for setup.ps1 /
// eyeofhorusctl.ps1 (phase 23 HTTPS). Usage:
//   node console-get.js <port> <http|https> <pin-or-empty> <cert-file> <path>
// Prints the response body and exits 0 only on HTTP 200.
// Over HTTPS with a pin, the peer cert is verified against the pin
// (base64 SHA-256 of the SubjectPublicKeyInfo) before the request is
// sent -- never a blind verification bypass. Without a pin, the cert
// file is used as the CA when readable.
'use strict';
const fs = require('fs');
const http = require('http');
const https = require('https');
const tls = require('tls');
const crypto = require('crypto');

const [port, scheme, pin, certFile, path] = process.argv.slice(2);

// Phase 42: capped descriptor read for the CA cert file (1 MiB; real
// certs are ~2 KiB) instead of buffering a substituted/huge file whole.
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

function finish(status, text) {
  if (status === 200) { process.stdout.write(text); process.exit(0); }
  process.exit(1);
}
function plainGet(lib, opts) {
  const req = lib.get(
    { host: '127.0.0.1', port: Number(port), path, ...opts, timeout: 5000 },
    (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => finish(res.statusCode, body));
    });
  req.on('error', () => process.exit(1));
  req.on('timeout', () => { req.destroy(); process.exit(1); });
}

if (scheme !== 'https') {
  plainGet(http, {});
} else if (pin) {
  const socket = tls.connect({
    host: '127.0.0.1', port: Number(port),
    rejectUnauthorized: false, timeout: 5000,
  });
  socket.once('error', () => process.exit(1));
  socket.once('timeout', () => { socket.destroy(); process.exit(1); });
  socket.once('secureConnect', () => {
    try {
      const cert = new crypto.X509Certificate(socket.getPeerCertificate(true).raw);
      const spki = cert.publicKey.export({ type: 'spki', format: 'der' });
      const actual = crypto.createHash('sha256').update(spki).digest('base64');
      if (actual !== pin) { socket.destroy(); process.exit(1); }
    } catch { socket.destroy(); process.exit(1); }
    const chunks = [];
    socket.on('data', (c) => chunks.push(c));
    socket.once('end', () => {
      const buf = Buffer.concat(chunks);
      const split = buf.indexOf('\r\n\r\n');
      if (split < 0) process.exit(1);
      const head = buf.subarray(0, split).toString('latin1');
      const status = Number((head.match(/^HTTP\/\d\.\d (\d{3})/) || [])[1]);
      let body = buf.subarray(split + 4);
      if (/^transfer-encoding:.*chunked/im.test(head)) {
        const parts = []; let off = 0;
        for (;;) {
          const eol = body.indexOf('\r\n', off);
          if (eol < 0) process.exit(1);
          const size = parseInt(body.subarray(off, eol).toString('latin1'), 16);
          if (!size) break;
          parts.push(body.subarray(eol + 2, eol + 2 + size));
          off = eol + 2 + size + 2;
        }
        body = Buffer.concat(parts);
      }
      finish(status, body.toString('utf8'));
    });
    socket.write(`GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
  });
} else {
  const opts = {};
  try { opts.ca = readFileCappedSync(certFile, 1024 * 1024); }
  catch { opts.rejectUnauthorized = false; } // loopback probe only
  plainGet(https, opts);
}
