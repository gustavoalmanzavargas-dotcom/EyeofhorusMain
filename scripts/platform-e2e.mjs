#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 6 platform E2E: billing/Stripe (mock Stripe API + signed webhook),
// dunning, invoice PDF, master->child federation (two real servers),
// audit CEF/syslog export + TCP forwarding (UDP send is EPERM in sandbox), compliance evidence ZIP +
// CMMC/PCI depth, HA status, pentest safe-check depth.
// Run: npm run build && node scripts/platform-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const MASTER = 3461, CHILD = 3462, STRIPE = 3463, UDP = 3464;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

// --- Mock Stripe API ---------------------------------------------------------
const stripeCalls = [];
const stripeSrv = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    stripeCalls.push({ path: req.url, auth: req.headers.authorization,
      idem: req.headers['idempotency-key'], body });
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/v1/customers') res.end(JSON.stringify({ id: 'cus_mock1' }));
    else if (req.url === '/v1/invoiceitems') res.end(JSON.stringify({ id: 'ii_mock1' }));
    else if (req.url === '/v1/invoices') res.end(JSON.stringify({ id: 'in_mock1', status: 'draft' }));
    else if (req.url.endsWith('/finalize') || req.url.endsWith('/send'))
      res.end(JSON.stringify({ id: 'in_mock1', status: 'open',
        hosted_invoice_url: 'https://invoice.stripe.test/i/mock1' }));
    else { res.statusCode = 404; res.end(JSON.stringify({ error: { message: 'not found' } })); }
  });
});
await new Promise((r) => stripeSrv.listen(STRIPE, '127.0.0.1', r));

// --- TCP syslog collector (sandbox blocks outbound UDP with EPERM) ---------
const udpLines = [];
const udpSrv = http.createServer();
const net = await import('net');
const tcpSrv = net.createServer((sock) => {
  sock.on('data', (d) => udpLines.push(d.toString()));
});
await new Promise((r) => tcpSrv.listen(UDP, '127.0.0.1', r));

// --- Two real Cyverax Horus Shield servers ---------------------------------------------
function boot(port, extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `eoh-p6-${port}-`));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(port),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'p6-e2e-jwt-secret-0123456789abcdef', SYSLOG_PORT: String(port + 1000),
    ...extraEnv };
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
const master = boot(MASTER, {
  STRIPE_SECRET_KEY: 'sk_test_mockkey', STRIPE_WEBHOOK_SECRET: 'whsec_mocksecret',
  STRIPE_API_BASE: `http://127.0.0.1:${STRIPE}`,
});
const child = boot(CHILD, {});

async function req(port, method, p, token, body, headers = {}) {
  const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
async function waitReady(port) {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`http://127.0.0.1:${port}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
try {
  check('master ready', await waitReady(MASTER), master.log().slice(-400));
  check('child ready', await waitReady(CHILD), child.log().slice(-400));
  const mTok = (await req(MASTER, 'POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  const cTok = (await req(CHILD, 'POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin logins', !!mTok && !!cTok);

  // Billing: honest not_configured on child, stripe_configured on master.
  const childBilling = await req(CHILD, 'GET', '/api/billing/status', cTok);
  check('child billing not_configured (no keys)',
    childBilling.json.paymentProcessing === 'not_configured', JSON.stringify(childBilling.json));
  const masterBilling = await req(MASTER, 'GET', '/api/billing/status', mTok);
  check('master billing stripe test mode',
    masterBilling.json.paymentProcessing === 'stripe_configured' &&
    masterBilling.json.stripeMode === 'test' && masterBilling.json.webhookConfigured);
  check('invoice without suite 409',
    (await req(CHILD, 'POST', '/api/billing/invoices', cTok, {})).status === 409);
  check('evidence zip before scan 409',
    (await req(CHILD, 'GET', '/api/compliance/evidence.zip', cTok)).status === 409);

  await req(MASTER, 'PUT', '/api/suites/license', mTok,
    { suiteId: 'enterprise', tenantName: 'Acme Test Co' });
  const inv = await req(MASTER, 'POST', '/api/billing/invoices', mTok,
    { period: '2026-12', customerEmail: 'billing@acme.test' });
  check('invoice generated from usage (enterprise $4500)',
    inv.status === 201 && inv.json.totalUsd === 4500 && inv.json.status === 'draft' &&
    /^CYV-202612-/.test(inv.json.number), JSON.stringify(inv.json).slice(0, 300));
  check('duplicate period 409',
    (await req(MASTER, 'POST', '/api/billing/invoices', mTok, { period: '2026-12' })).status === 409);
  const fin = await req(MASTER, 'POST', `/api/billing/invoices/${inv.json.id}/finalize`, mTok, {});
  check('finalize -> open with due date', fin.json.status === 'open' && !!fin.json.dueAt);
  const pdf = await fetch(`http://127.0.0.1:${MASTER}/api/billing/invoices/${inv.json.id}/pdf`,
    { headers: { Authorization: `Bearer ${mTok}` } });
  const pdfBuf = Buffer.from(await pdf.arrayBuffer());
  check('invoice PDF is a real PDF with total',
    pdfBuf.subarray(0, 5).toString() === '%PDF-' &&
    pdfBuf.toString().includes('Total due: $4500.00'), pdfBuf.subarray(0, 80).toString());

  // Stripe sync against mock.
  const sync = await req(MASTER, 'POST', `/api/billing/invoices/${inv.json.id}/stripe-sync`, mTok, {});
  check('stripe sync stores hosted url',
    sync.status === 200 && sync.json.stripe?.invoiceId === 'in_mock1' &&
    sync.json.stripe.hostedInvoiceUrl.includes('invoice.stripe.test'),
    JSON.stringify(sync.json).slice(0, 300));
  check('mock stripe saw customer+item+invoice+finalize+send with auth+idempotency',
    ['/v1/customers', '/v1/invoiceitems', '/v1/invoices'].every((p) =>
      stripeCalls.some((c) => c.path === p)) &&
    stripeCalls.some((c) => c.path.endsWith('/finalize')) &&
    stripeCalls.some((c) => c.path.endsWith('/send')) &&
    stripeCalls.every((c) => c.auth === 'Bearer sk_test_mockkey' && c.idem),
    JSON.stringify(stripeCalls.map((c) => c.path)));
  check('stripe item amount in cents',
    stripeCalls.find((c) => c.path === '/v1/invoiceitems')?.body.includes('amount=450000'));

  // Webhook: bad signature, then signed invoice.paid, then duplicate.
  const event = JSON.stringify({ id: 'evt_mock1', type: 'invoice.paid',
    data: { object: { id: 'in_mock1', status: 'paid',
      metadata: { eyeofhorus_invoice_id: inv.json.id } } } });
  const badHook = await req(MASTER, 'POST', '/api/billing/stripe/webhook', null, event,
    { 'Stripe-Signature': `t=${Math.floor(Date.now() / 1000)},v1=deadbeef` });
  check('webhook bad signature 400', badHook.status === 400);
  const t = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac('sha256', 'whsec_mocksecret').update(`${t}.${event}`).digest('hex');
  const goodHook = await req(MASTER, 'POST', '/api/billing/stripe/webhook', null, event,
    { 'Stripe-Signature': `t=${t},v1=${sig}` });
  check('webhook signed accepted + matched', goodHook.status === 200 && goodHook.json.matched === true,
    JSON.stringify(goodHook.json));
  const dupHook = await req(MASTER, 'POST', '/api/billing/stripe/webhook', null, event,
    { 'Stripe-Signature': `t=${t},v1=${sig}` });
  check('webhook duplicate idempotent', dupHook.json.duplicate === true);
  const invoices1 = await req(MASTER, 'GET', '/api/billing/invoices', mTok);
  check('invoice reconciled to paid via webhook',
    invoices1.json.find((i) => i.id === inv.json.id)?.status === 'paid');

  // Dunning: backdated invoice 40 days past due.
  const old = await req(MASTER, 'POST', '/api/billing/invoices', mTok,
    { period: '2026-10', dueAt: new Date(Date.now() - 40 * 86400000).toISOString() });
  await req(MASTER, 'POST', `/api/billing/invoices/${old.json.id}/finalize`, mTok, {});
  const oldView = (await req(MASTER, 'GET', '/api/billing/invoices', mTok)).json
    .find((i) => i.id === old.json.id);
  check('overdue invoice past_due + suspensionRecommended',
    oldView.status === 'past_due' && oldView.suspensionRecommended === true &&
    oldView.overdueDays >= 39, JSON.stringify(oldView).slice(0, 200));
  const dunning = await req(MASTER, 'POST', '/api/billing/dunning/run', mTok, {});
  const stages = dunning.json.actions.filter((a) => a.invoiceId === old.json.id).map((a) => a.stage);
  check('dunning records all stages to 30d',
    stages.includes('reminder-3d') && stages.includes('grace-ended-14d') &&
    stages.includes('suspension-recommended-30d'), stages.join(','));
  const dunning2 = await req(MASTER, 'POST', '/api/billing/dunning/run', mTok, {});
  check('dunning second run records nothing new',
    dunning2.json.actions.filter((a) => a.invoiceId === old.json.id).length === 0);
  const paidOld = await req(MASTER, 'POST', `/api/billing/invoices/${old.json.id}/mark-paid`, mTok,
    { method: 'wire', reference: 'WIRE-1' });
  check('mark-paid manual', paidOld.json.status === 'paid' && paidOld.json.paymentReference === 'WIRE-1');

  // Federation: child identity, unauth summary, register, dashboard.
  const secret = 'federation-shared-secret-0123456789';
  check('summary without identity/signature 401',
    (await req(CHILD, 'GET', '/api/federation/summary', null)).status === 401);
  const ident = await req(CHILD, 'PUT', '/api/federation/identity', cTok,
    { childId: 'child-1', secret });
  check('child identity set (hash only)', ident.status === 200 && !JSON.stringify(ident.json).includes(secret));
  check('short secret refused',
    (await req(CHILD, 'PUT', '/api/federation/identity', cTok,
      { childId: 'child-1', secret: 'short' })).status === 400);
  check('https required without explicit opt-in',
    (await req(MASTER, 'POST', '/api/federation/children', mTok,
      { name: 'Child', childId: 'child-1', baseUrl: `http://127.0.0.1:${CHILD}`, secret })).status === 400);
  const reg = await req(MASTER, 'POST', '/api/federation/children', mTok,
    { name: 'Child One', childId: 'child-1', baseUrl: `http://127.0.0.1:${CHILD}`,
      secret, allowInsecureHttp: true });
  check('child registered + first poll ok',
    reg.status === 201 && reg.json.poll.ok === true &&
    reg.json.poll.summary.suite.status === 'unconfigured',
    JSON.stringify(reg.json).slice(0, 400));
  check('child secret never returned',
    !JSON.stringify(reg.json).includes(secret) && !JSON.stringify(reg.json).includes('secretEnc'));
  const dash = await req(MASTER, 'GET', '/api/federation/dashboard', mTok);
  check('dashboard aggregates master+child, not partial',
    dash.json.totals.instancesReporting === 2 && dash.json.totals.partial === false &&
    dash.json.totals.monthlyTotalUsd === 4500, JSON.stringify(dash.json.totals));
  // Phase 16C: registering the same peer twice would double-count totals.
  const dupPeer = await req(MASTER, 'POST', '/api/federation/children', mTok,
    { name: 'Bad Child', childId: 'child-2', baseUrl: `http://127.0.0.1:${CHILD}`,
      secret: 'wrong-secret-wrong-secret-012345', allowInsecureHttp: true });
  check('duplicate peer registration refused (no double-count)',
    dupPeer.status === 409 && dupPeer.json.conflict === 'duplicate_peer',
    JSON.stringify(dupPeer.json).slice(0, 300));
  // Wrong secret (via PATCH) -> peer answers but rejects auth: degraded
  // (reachable, not syncing), not unreachable; totals partial.
  const wrongSecret = await req(MASTER, 'PATCH',
    `/api/federation/children/${reg.json.child.id}`, mTok,
    { secret: 'wrong-secret-wrong-secret-012345' });
  check('wrong-secret poll fails honestly as auth_rejected',
    wrongSecret.json.poll.ok === false &&
    wrongSecret.json.poll.conflicts[0]?.type === 'auth_rejected',
    JSON.stringify(wrongSecret.json).slice(0, 300));
  const dash2 = await req(MASTER, 'GET', '/api/federation/dashboard', mTok);
  check('dashboard partial with degraded wrong-secret child',
    dash2.json.totals.partial === true && dash2.json.totals.childrenDegraded === 1 &&
    dash2.json.totals.childrenUnreachable === 0,
    JSON.stringify(dash2.json.totals));
  const fixedSecret = await req(MASTER, 'PATCH',
    `/api/federation/children/${reg.json.child.id}`, mTok, { secret });
  check('PATCH correct secret recovers child to healthy',
    fixedSecret.json.poll.ok === true &&
    fixedSecret.json.child.health.effectiveState === 'healthy');

  // Audit export + forwarding.
  const cef = await req(MASTER, 'GET', '/api/audit-log/export?format=cef&limit=50', mTok);
  check('audit CEF export', cef.status === 200 && cef.text.includes('CEF:0|Cyverax|Cyverax Horus Shield|'));
  const syslog = await req(MASTER, 'GET', '/api/audit-log/export?format=syslog&limit=50', mTok);
  check('audit RFC5424 export', /<\d+>1 \S+ \S+ eyeofhorus/.test(syslog.text));
  check('audit export unauth 401',
    (await req(MASTER, 'GET', '/api/audit-log/export?format=cef', null)).status === 401);
  await req(MASTER, 'PUT', '/api/audit-log/forwarding', mTok,
    { enabled: true, host: '127.0.0.1', port: UDP, protocol: 'tcp', format: 'cef' });
  const fwdTest = await req(MASTER, 'POST', '/api/audit-log/forwarding/test', mTok, {});
  await new Promise((r) => setTimeout(r, 400));
  check('forwarding test reaches TCP collector',
    fwdTest.json.success === true && udpLines.some((l) => l.includes('audit.forwarding.test')),
    JSON.stringify(fwdTest.json).slice(0,200)+' lines='+udpLines.join(' | ').slice(0, 200));
  const before = udpLines.length;
  await req(MASTER, 'POST', '/api/instances', mTok, { name: 'Forward Probe Instance' });
  await new Promise((r) => setTimeout(r, 600));
  check('real audit entry forwarded', udpLines.length > before &&
    udpLines.some((l) => l.includes('CEF:0|')), udpLines.slice(before).join(' | ').slice(0, 200));

  // Compliance depth + evidence ZIP.
  const scan = await req(MASTER, 'POST', '/api/compliance/scan', mTok,
    { frameworks: ['cmmc', 'pci-dss'] });
  check('compliance scan cmmc+pci', scan.status === 201, JSON.stringify(scan.json).slice(0, 200));
  const cmmc = await req(MASTER, 'GET', '/api/compliance/frameworks/cmmc/depth', mTok);
  check('CMMC depth: domains + POAM + honest score note',
    cmmc.json.families.length > 3 && Array.isArray(cmmc.json.poam) &&
    cmmc.json.mappedControlScore.note.includes('NOT an official SPRS'),
    JSON.stringify(cmmc.json.families?.map((f) => f.family)));
  const pci = await req(MASTER, 'GET', '/api/compliance/frameworks/pci-dss/depth', mTok);
  check('PCI depth: requirement rollup',
    pci.json.families.some((f) => f.family.startsWith('Requirement ')),
    JSON.stringify(pci.json.families?.map((f) => f.family)));
  const zipRes = await fetch(`http://127.0.0.1:${MASTER}/api/compliance/evidence.zip`,
    { headers: { Authorization: `Bearer ${mTok}` } });
  const zipBuf = Buffer.from(await zipRes.arrayBuffer());
  check('evidence ZIP with manifest + scan + gap register',
    zipBuf.subarray(0, 2).toString() === 'PK' &&
    zipBuf.toString('latin1').includes('manifest.json') &&
    zipBuf.toString('latin1').includes('gap-register.csv') &&
    zipBuf.toString('latin1').includes('sha256'), `bytes=${zipBuf.length}`);

  // HA status.
  const ha = await req(MASTER, 'GET', '/api/platform/ha-status', mTok);
  check('HA status honest (no replica)',
    ha.json.replica.configured === false && ha.json.guidance.length >= 4);
  check('HA readiness verdict not_ready, no automatic failover claimed',
    ha.json.readiness.verdict === 'not_ready' &&
    ha.json.readiness.automaticFailover === false &&
    ha.json.readiness.blockers.length >= 1,
    JSON.stringify(ha.json.readiness).slice(0, 300));
  const haProbe = await req(MASTER, 'GET', '/api/platform/ha-status?probe=1', mTok);
  check('HA probe without replica honest error', haProbe.json.probe.ok === false);

  // Pentest safe-check depth against own console (authorized scope).
  const scope = await req(MASTER, 'POST', '/api/pentest/scopes', mTok,
    { name: 'self', targets: ['127.0.0.1'], ports: [MASTER] });
  check('pentest scope created', scope.status === 201 || scope.status === 200,
    JSON.stringify(scope.json).slice(0, 200));
  const scopeId = scope.json.id;
  await req(MASTER, 'POST', `/api/pentest/scopes/${scopeId}/authorize`, mTok,
    { acknowledged: true, acknowledgedBy: 'admin@example.com',
      statement: 'I authorize safe checks against my own console for this test.',
      expiresAt: new Date(Date.now() + 86400000).toISOString() });
  const run = await req(MASTER, 'POST', `/api/pentest/scopes/${scopeId}/run`, mTok, {});
  const checksList = run.json.run?.checks || run.json.checks || [];
  check('pentest run completes with http-get depth check',
    run.status < 300 && JSON.stringify(run.json).includes('http-get'),
    JSON.stringify(run.json).slice(0, 400));
} finally {
  master.srv.kill('SIGTERM'); child.srv.kill('SIGTERM');
  stripeSrv.close(); tcpSrv.close();
}
console.log(`\nplatform-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
