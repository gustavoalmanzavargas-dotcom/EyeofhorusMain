// Ensure the "eyeofhorus" application database exists in the bundled
// PostgreSQL cluster (initdb only creates postgres/template databases).
// Usage: node ensure-db.js <config-file> <app-dir>
// Uses the app's own pg driver; retries while PostgreSQL starts.
'use strict';
const fs = require('fs');
const path = require('path');

const configFile = process.argv[2];
const appDir = process.argv[3];
// Phase 42: capped descriptor read for the config file (1 MiB).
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
const cfg = readFileCappedSync(configFile, 1024 * 1024).toString('utf8');
const url = (cfg.match(/^DATABASE_URL=(.+)$/m) || [])[1];
if (!url) {
  console.error('DATABASE_URL missing from config');
  process.exit(1);
}
const admin = new URL(url.trim());
admin.pathname = '/postgres';
const { Client } = require(path.join(appDir, 'node_modules', 'pg'));

(async () => {
  for (let i = 0; i < 30; i++) {
    const client = new Client({ connectionString: admin.toString() });
    try {
      await client.connect();
      const r = await client.query(
        'SELECT 1 FROM pg_database WHERE datname = $1', ['eyeofhorus']);
      if (!r.rows.length) {
        await client.query('CREATE DATABASE eyeofhorus OWNER eyeofhorus');
        console.log('Created database eyeofhorus');
      } else {
        console.log('Database eyeofhorus already exists');
      }
      await client.end();
      return;
    } catch (e) {
      try { await client.end(); } catch { /* already closed */ }
      if (i === 29) {
        console.error('Could not create database:', e.message);
        process.exit(1);
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
})();
