#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// LDAP/LDAPS bind-login end-to-end test against a local mock directory
// server speaking the real LDAPv3 wire protocol (BER simple bind +
// subtree search, filter evaluation) over TLS with a locally generated
// certificate the app verifies via LDAP_TLS_CA_FILE. This is a protocol
// fixture, not a real Active Directory/OpenLDAP -- a live directory
// still needs operator credentials to verify against.
// Run: npm run build && node scripts/ldap-e2e.mjs   (needs openssl)
import { spawn, execFileSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import tls from 'tls';

const APP_PORT = 3431, LDAPS_PORT = 3432, LDAP_PORT = 3433;
const BASE = `http://127.0.0.1:${APP_PORT}`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

// --- Minimal BER (fixture side) -------------------------------------------
function berLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const b = []; let n = len;
  while (n > 0) { b.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag, content) => Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
const octet = (s) => tlv(0x04, Buffer.from(s, 'utf8'));
function berInt(n) {
  const b = []; let v = n;
  do { b.unshift(v & 0xff); v >>= 8; } while (v > 0);
  if (b[0] & 0x80) b.unshift(0);
  return tlv(0x02, Buffer.from(b));
}
const enumerated = (n) => { const b = berInt(n); b[0] = 0x0a; return b; };

function parseTlv(buf, offset) {
  if (buf.length - offset < 2) return null;
  const tag = buf[offset];
  let pos = offset + 1;
  const first = buf[pos++];
  let length;
  if (first < 0x80) length = first;
  else {
    const nb = first & 0x7f;
    if (buf.length - pos < nb) return null;
    length = 0;
    for (let i = 0; i < nb; i++) length = (length << 8) | buf[pos++];
  }
  if (buf.length - pos < length) return null;
  const content = buf.subarray(pos, pos + length);
  let children = null;
  if (tag & 0x20) {
    children = [];
    let inner = 0;
    while (inner < content.length) {
      const child = parseTlv(content, inner);
      if (!child) throw new Error('truncated');
      children.push(child);
      inner += child.total;
    }
  }
  return { tag, content, children, total: pos - offset + length };
}
const intVal = (node) => { let v = 0; for (const b of node.content) v = (v << 8) | b; return v; };
const strVal = (node) => node.content.toString('utf8');

// --- Mock directory ---------------------------------------------------------
const PEOPLE = 'ou=people,dc=example,dc=com';
const GROUPS = 'ou=groups,dc=example,dc=com';
const entries = [
  { dn: `uid=alice,${PEOPLE}`, password: 'alice-pass', attrs: {
    uid: ['alice'], mail: ['alice@example.com'], displayname: ['Alice Admin'], cn: ['Alice Admin'],
    samaccountname: ['alice'], userprincipalname: ['alice@example.com'] } },
  { dn: `uid=bob,${PEOPLE}`, password: 'bob-pass', attrs: {
    uid: ['bob'], mail: ['bob@example.com'], displayname: ['Bob Operator'], cn: ['Bob Operator'],
    samaccountname: ['bob'], userprincipalname: ['bob@example.com'],
    memberof: [`CN=Horus Operators,${GROUPS}`] } },
  { dn: `uid=carol,${PEOPLE}`, password: 'carol-pass', attrs: {
    uid: ['carol'], mail: ['carol@example.com'], displayname: ['Carol New'], cn: ['Carol New'] } },
  { dn: `uid=erin,${PEOPLE}`, password: 'erin-pass', attrs: {
    uid: ['erin'], mail: ['erin@example.com'], displayname: ['Erin Viewer'], cn: ['Erin Viewer'],
    memberof: [`CN=horus-viewers,${GROUPS}`] } },
  { dn: `cn=Horus Admins,${GROUPS}`, attrs: { cn: ['Horus Admins'], member: [`uid=alice,${PEOPLE}`] } },
  { dn: `cn=Horus Operators,${GROUPS}`, attrs: { cn: ['Horus Operators'], member: [`uid=bob,${PEOPLE}`] } },
];
const serviceAccount = { dn: 'cn=svc,dc=example,dc=com', password: 'svc-secret' };
const stats = { binds: 0, emptyBinds: 0, searches: 0, tlsConnections: 0, plainConnections: 0 };

function filterMatches(node, entry) {
  const vals = (attr) => entry.attrs[attr.toLowerCase()] || [];
  switch (node.tag) {
    case 0xa0: return node.children.every((c) => filterMatches(c, entry));
    case 0xa1: return node.children.some((c) => filterMatches(c, entry));
    case 0xa2: return !filterMatches(node.children[0], entry);
    case 0x87: return vals(strVal(node)).length > 0;
    case 0xa3: case 0xa8: {
      const attr = strVal(node.children[0]);
      const want = strVal(node.children[1]).toLowerCase();
      return vals(attr).some((v) => v.toLowerCase() === want);
    }
    case 0xa4: {
      const attr = strVal(node.children[0]);
      const subs = node.children[1].children;
      return vals(attr).some((v) => {
        const hay = v.toLowerCase();
        return subs.every((s) => hay.includes(strVal(s).toLowerCase()));
      });
    }
    case 0xa5: return vals(strVal(node.children[0])).some((v) => v >= strVal(node.children[1]));
    case 0xa6: return vals(strVal(node.children[0])).some((v) => v <= strVal(node.children[1]));
    default: return false;
  }
}

function ldapResult(tag, code) {
  return tlv(tag, Buffer.concat([enumerated(code), octet(''), octet(code === 49 ? 'Invalid credentials' : '')]));
}
function handleConnection(socket) {
  let buffer = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      let msg;
      try { msg = parseTlv(buffer, 0); } catch { socket.destroy(); return; }
      if (!msg) break;
      buffer = buffer.subarray(msg.total);
      const id = intVal(msg.children[0]);
      const op = msg.children[1];
      const reply = (opBuf) => socket.write(tlv(0x30, Buffer.concat([berInt(id), opBuf])));
      if (op.tag === 0x60) { // BindRequest
        stats.binds++;
        const dn = strVal(op.children[1]);
        const password = strVal(op.children[2]);
        if (!password) {
          // Emulate the unauthenticated-bind trap: real servers often
          // accept this. The app must never send it.
          stats.emptyBinds++;
          reply(ldapResult(0x61, 0));
          continue;
        }
        const ok = (dn.toLowerCase() === serviceAccount.dn && password === serviceAccount.password) ||
          entries.some((e) => e.dn.toLowerCase() === dn.toLowerCase() && e.password === password);
        reply(ldapResult(0x61, ok ? 0 : 49));
      } else if (op.tag === 0x63) { // SearchRequest
        stats.searches++;
        const baseDn = strVal(op.children[0]).toLowerCase();
        const sizeLimit = intVal(op.children[3]);
        const filter = op.children[6];
        const wanted = op.children[7].children.map(strVal).map((s) => s.toLowerCase());
        const found = entries.filter((e) =>
          (e.dn.toLowerCase() === baseDn || e.dn.toLowerCase().endsWith(',' + baseDn)) &&
          filterMatches(filter, e));
        const limited = sizeLimit > 0 ? found.slice(0, sizeLimit) : found;
        for (const entry of limited) {
          const attrNodes = Object.entries(entry.attrs)
            .filter(([name]) => !wanted.length || wanted.includes('*') || wanted.includes(name))
            .map(([name, values]) => tlv(0x30, Buffer.concat([
              octet(name), tlv(0x31, Buffer.concat(values.map(octet))),
            ])));
          reply(tlv(0x64, Buffer.concat([octet(entry.dn), tlv(0x30, Buffer.concat(attrNodes))])));
        }
        reply(ldapResult(0x65, sizeLimit > 0 && found.length > sizeLimit ? 4 : 0));
      } else if (op.tag === 0x42) { // Unbind
        socket.end();
      }
    }
  });
  socket.on('error', () => undefined);
}

// --- Certificates -----------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-ldap-'));
function makeCert(name) {
  const key = path.join(tmp, `${name}-key.pem`);
  const cert = path.join(tmp, `${name}-cert.pem`);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], { stdio: 'ignore' });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert), certPath: cert };
}
const serverCert = makeCert('server');
const wrongCa = makeCert('wrong-ca');

const ldapsServer = tls.createServer({ key: serverCert.key, cert: serverCert.cert }, (s) => {
  stats.tlsConnections++;
  handleConnection(s);
});
const ldapServer = net.createServer((s) => {
  stats.plainConnections++;
  handleConnection(s);
});
await new Promise((r) => ldapsServer.listen(LDAPS_PORT, '127.0.0.1', r));
await new Promise((r) => ldapServer.listen(LDAP_PORT, '127.0.0.1', r));

// --- App under test ---------------------------------------------------------
function bootApp(extraEnv) {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    // Phase 24: auth bucket persists across the reboots below on the
    // same DB; this test is about LDAP, not the rate limiter.
    RATE_LIMIT_AUTH_MAX: '1000', RATE_LIMIT_LOGIN_FAIL_MAX: '1000',
    JWT_SECRET: 'ldap-e2e-fixed-secret-0123456789abcdef', ...extraEnv,
  };
  // Remove inherited LDAP_* so each phase is explicit.
  for (const k of Object.keys(env)) if (k.startsWith('LDAP_') && !(k in extraEnv)) delete env[k];
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
async function stop(app) {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
}
const ldapLogin = (username, password) => fetch(`${BASE}/api/auth/ldap/login`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username, password }),
});
const LDAPS_ENV = {
  LDAP_URL: `ldaps://127.0.0.1:${LDAPS_PORT}`,
  LDAP_BASE_DN: 'dc=example,dc=com',
  LDAP_BIND_DN: serviceAccount.dn,
  LDAP_BIND_PASSWORD: serviceAccount.password,
  LDAP_TLS_CA_FILE: serverCert.certPath,
  LDAP_PROVIDER_NAME: 'Mock Directory',
  LDAP_GROUP_BASE_DN: GROUPS,
  LDAP_ADMIN_GROUPS: 'Horus Admins',
  LDAP_GROUP_ROLE_MAP: JSON.stringify({ 'horus-viewers': 'viewer' }),
};

// Phase 1: LDAPS search-then-bind, JIT on, group->role mapping.
let app = bootApp({ ...LDAPS_ENV, LDAP_JIT_PROVISIONING: 'true' });
try {
  check('app boots (ldaps, JIT on)', await waitReady(), app.log().slice(-500));
  const status = await (await fetch(`${BASE}/api/auth/ldap/status`)).json();
  check('status configured + provider + secure transport',
    status.configured === true && status.providerName === 'Mock Directory' &&
    status.secureTransport === true && status.plaintextWarning === false, JSON.stringify(status));

  const aliceRes = await ldapLogin('alice', 'alice-pass');
  const alice = await aliceRes.json();
  check('alice binds via LDAPS, JIT admin via group search',
    aliceRes.ok && alice.user?.email === 'alice@example.com' && alice.user?.role === 'admin' && !!alice.token,
    JSON.stringify(alice));
  const me = await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${alice.token}` } });
  check('LDAP session token works on /api/auth/me', me.ok && (await me.json()).user?.role === 'admin');

  const bob = await (await ldapLogin('bob@example.com', 'bob-pass')).json();
  check('bob binds by email, operator (no admin group)',
    bob.user?.email === 'bob@example.com' && bob.user?.role === 'operator', JSON.stringify(bob));
  const erin = await (await ldapLogin('erin', 'erin-pass')).json();
  check('erin maps to viewer via LDAP_GROUP_ROLE_MAP', erin.user?.role === 'viewer', JSON.stringify(erin));

  const wrong = await ldapLogin('alice', 'wrong-pass');
  check('wrong password refused 401 generic', wrong.status === 401);
  const unknown = await ldapLogin('mallory', 'whatever');
  check('unknown user refused 401 generic', unknown.status === 401);
  const emptyBefore = stats.emptyBinds;
  const empty = await ldapLogin('alice', '');
  check('empty password refused 400, never sent as bind',
    empty.status === 400 && stats.emptyBinds === emptyBefore, `emptyBinds=${stats.emptyBinds}`);
  const injection = await ldapLogin('*)(uid=*', 'alice-pass');
  check('filter injection username refused', injection.status === 401, String(injection.status));
  const injection2 = await ldapLogin('alice)(|(uid=bob', 'bob-pass');
  check('filter breakout username refused', injection2.status === 401, String(injection2.status));

  const auditRes = await fetch(`${BASE}/api/audit-log`, { headers: { Authorization: `Bearer ${alice.token}` } });
  const audit = await auditRes.json();
  const actions = Array.isArray(audit) ? audit.map((a) => a.action) : [];
  check('audit has ldap login + failure + jit entries',
    actions.includes('auth.ldap.login') && actions.includes('auth.ldap.login-failed') &&
    actions.includes('auth.ldap.jit-provisioned'), actions.slice(0, 10).join(','));
  check('TLS connections were used', stats.tlsConnections > 0, JSON.stringify(stats));

  // Rate limiting: 21 rapid failures for one username -> 429.
  let lastStatus = 0;
  for (let i = 0; i < 21; i++) lastStatus = (await ldapLogin('ratelimit-target', 'nope')).status;
  check('rate limit kicks in (429)', lastStatus === 429, String(lastStatus));
} finally { await stop(app); }

// Phase 2: JIT off (default) -- existing accounts still work, new refused.
app = bootApp({ ...LDAPS_ENV });
try {
  check('app boots (ldaps, JIT off)', await waitReady(), app.log().slice(-300));
  const carol = await ldapLogin('carol', 'carol-pass');
  check('valid directory user without local account refused when JIT off', carol.status === 403, String(carol.status));
  const alice = await (await ldapLogin('alice', 'alice-pass')).json();
  check('existing JIT account still signs in, keeps admin', alice.user?.role === 'admin', JSON.stringify(alice));
} finally { await stop(app); }

// Phase 3: direct-bind DN template (no service account).
app = bootApp({
  LDAP_URL: `ldaps://127.0.0.1:${LDAPS_PORT}`,
  LDAP_BASE_DN: 'dc=example,dc=com',
  LDAP_USER_DN_TEMPLATE: `uid={username},${PEOPLE}`,
  LDAP_TLS_CA_FILE: serverCert.certPath,
});
try {
  check('app boots (direct bind)', await waitReady(), app.log().slice(-300));
  const bobRes = await ldapLogin('bob', 'bob-pass');
  const bob = await bobRes.json();
  check('direct-bind login works + self-search email', bobRes.ok && bob.user?.email === 'bob@example.com',
    JSON.stringify(bob));
  const wrong = await ldapLogin('bob', 'alice-pass');
  check('direct-bind wrong password refused', wrong.status === 401);
  const dnInjection = await ldapLogin('bob,ou=people', 'bob-pass');
  check('DN injection username refused', dnInjection.status === 401, String(dnInjection.status));
} finally { await stop(app); }

// Phase 4: TLS verification -- wrong CA must fail, no session.
app = bootApp({ ...LDAPS_ENV, LDAP_TLS_CA_FILE: wrongCa.certPath });
try {
  check('app boots (wrong CA)', await waitReady(), app.log().slice(-300));
  const res = await ldapLogin('alice', 'alice-pass');
  const body = await res.json().catch(() => ({}));
  check('unverifiable directory certificate refused (502, no token)',
    res.status === 502 && !body.token, `${res.status} ${JSON.stringify(body)}`);
} finally { await stop(app); }

// Phase 5: plaintext ldap:// refused unless explicitly allowed.
app = bootApp({
  LDAP_URL: `ldap://127.0.0.1:${LDAP_PORT}`,
  LDAP_BASE_DN: 'dc=example,dc=com',
  LDAP_BIND_DN: serviceAccount.dn, LDAP_BIND_PASSWORD: serviceAccount.password,
});
try {
  check('app boots (plaintext not allowed)', await waitReady(), app.log().slice(-300));
  const status = await (await fetch(`${BASE}/api/auth/ldap/status`)).json();
  check('plaintext ldap:// not configured by default', status.configured === false, JSON.stringify(status));
  const res = await ldapLogin('alice', 'alice-pass');
  check('plaintext login 501 (no silent fallback)', res.status === 501, String(res.status));
} finally { await stop(app); }

app = bootApp({
  LDAP_URL: `ldap://127.0.0.1:${LDAP_PORT}`,
  LDAP_BASE_DN: 'dc=example,dc=com',
  LDAP_BIND_DN: serviceAccount.dn, LDAP_BIND_PASSWORD: serviceAccount.password,
  LDAP_ALLOW_PLAINTEXT: 'true',
});
try {
  check('app boots (plaintext explicitly allowed)', await waitReady(), app.log().slice(-300));
  const status = await (await fetch(`${BASE}/api/auth/ldap/status`)).json();
  check('plaintext status carries warning',
    status.configured === true && status.secureTransport === false && status.plaintextWarning === true,
    JSON.stringify(status));
  check('plaintext warning logged', /LDAP_ALLOW_PLAINTEXT/.test(app.log()), app.log().slice(-300));
  const alice = await (await ldapLogin('alice', 'alice-pass')).json();
  check('plaintext login works only when explicitly allowed', alice.user?.email === 'alice@example.com',
    JSON.stringify(alice));
} finally { await stop(app); }

// Phase 6: unconfigured -- honest status, password login unaffected.
app = bootApp({});
try {
  check('app boots without LDAP', await waitReady());
  const status = await (await fetch(`${BASE}/api/auth/ldap/status`)).json();
  check('status unconfigured', status.configured === false, JSON.stringify(status));
  const res = await ldapLogin('alice', 'alice-pass');
  check('login 501 when unconfigured', res.status === 501);
  const login = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'AdminPass123!' }),
  });
  check('password login still works', login.ok);
} finally {
  await stop(app);
  ldapsServer.close();
  ldapServer.close();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
