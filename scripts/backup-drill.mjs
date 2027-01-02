#!/usr/bin/env node
// Cyverax Horus Shield backup/restore drill (workstream E: backup drills).
//
// Proves, against a RUNNING throwaway instance, that Tier 3 backup +
// restore actually round-trips operator data -- not just that a file was
// written:
//   phase 1 (default): create a marker case -> run backup -> restore-test
//     (decrypt/hash/counts) -> delete the marker -> restore the backup
//     (confirm: "RESTORE") -> print the restart instruction.
//   phase 2 (--verify <markerTitle>): after restarting the server on the
//     restored database, log in and assert the marker case is back.
//
// Usage:
//   BASE_URL=http://127.0.0.1:3000 ADMIN_EMAIL=... ADMIN_PASSWORD=... \
//     node scripts/backup-drill.mjs
//   # restart the server (restore replaces the DB; in-memory state must reload)
//   BASE_URL=... ADMIN_EMAIL=... ADMIN_PASSWORD=... \
//     node scripts/backup-drill.mjs --verify "backup-drill-...."
//
// WARNING: restore replaces the whole database. Throwaway instances only.
// Exit code non-zero on any failed assertion.

const BASE = (process.env.BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const EMAIL = process.env.ADMIN_EMAIL || '';
const PASSWORD = process.env.ADMIN_PASSWORD || '';
const verifyIdx = process.argv.indexOf('--verify');
const VERIFY_TITLE = verifyIdx >= 0 ? process.argv[verifyIdx + 1] : null;
if (!EMAIL || !PASSWORD) { console.error('ADMIN_EMAIL and ADMIN_PASSWORD are required.'); process.exit(2); }

let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` -- ${detail}` : ''}`);
  if (!ok) failures += 1;
};

async function req(method, path, token, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* ignore */ }
  return { status: res.status, json };
}

async function login() {
  const r = await req('POST', '/api/auth/login', null, { email: EMAIL, password: PASSWORD });
  if (r.status !== 200 || !r.json?.token) throw new Error(`login failed HTTP ${r.status}`);
  return r.json.token;
}

async function main() {
  const token = await login();

  if (VERIFY_TITLE) {
    const cases = await req('GET', '/api/cases', token);
    const found = Array.isArray(cases.json) && cases.json.some((c) => c.title === VERIFY_TITLE);
    check('marker case present after restore + restart', found, VERIFY_TITLE);
    const dash = await req('GET', '/api/dashboard', token);
    check('dashboard answers after restore', dash.status === 200);
    process.exit(failures ? 1 : 0);
  }

  const title = `backup-drill-${new Date().toISOString()}`;
  const created = await req('POST', '/api/cases', token, {
    title, description: 'Marker created by scripts/backup-drill.mjs', severity: 'Low', status: 'Open',
  });
  check('marker case created', created.status === 201 || created.status === 200, `HTTP ${created.status}`);
  const caseId = created.json?.id;

  const status = await req('GET', '/api/backup/status', token);
  check('backup status answers', status.status === 200,
    `keySource=${status.json?.keySource} backups=${status.json?.backupCount}`);

  const run = await req('POST', '/api/backup/run', token, {});
  check('backup run complete', run.status === 201 && run.json?.status === 'complete',
    `${run.json?.fileName} ${run.json?.sizeBytes} bytes counts=${JSON.stringify(run.json?.counts)}`);
  const backupId = run.json?.id;
  if (!backupId) process.exit(1);

  const test = await req('POST', `/api/backup/backups/${backupId}/restore-test`, token, {});
  check('restore-test (decrypt + hash + counts)', test.status === 200 && test.json?.ok === true,
    test.json?.detail || `HTTP ${test.status}`);

  if (caseId) {
    const del = await req('DELETE', `/api/cases/${caseId}`, token);
    check('marker case deleted pre-restore', del.status === 200, `HTTP ${del.status}`);
  }
  const noConfirm = await req('POST', `/api/backup/backups/${backupId}/restore`, token, {});
  check('restore without confirmation refused', noConfirm.status === 400, `HTTP ${noConfirm.status}`);

  const restore = await req('POST', `/api/backup/backups/${backupId}/restore`, token, { confirm: 'RESTORE' });
  check('restore executed', restore.status === 200 && restore.json?.success === true,
    `counts=${JSON.stringify(restore.json?.counts)} restartRequired=${restore.json?.restartRequired}`);

  console.log(`\nPhase 1 done. Restart the server, then verify with:\n` +
    `  node scripts/backup-drill.mjs --verify "${title}"`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error('backup drill failed:', e.message); process.exit(2); });
