#!/usr/bin/env node
// Phase 64 (functional only, no CI/audits): Deploy New Security
// Agent modal typing must not close it (inline onClose identity
// re-ran the focus effect per keystroke and focused the close
// button, so Space/Enter closed it); Dashboard compact Global
// Threat Map must render (it inherited the full map's persisted
// closed/collapsed state, so its canvas never drew) and plot real
// IOCs; full Threat Map in the approved Apple HIG glass design,
// dark/light, B+C logo + complete sidebar unchanged.
// Run: npm run build && node scripts/phase64-modal-threatmap-e2e.mjs
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- static ---
const ui = read('components/UI.tsx');
check('modal: onClose in ref, open effect deps [isOpen] only',
  ui.includes('onCloseRef') && ui.includes('}, [isOpen]);') &&
  !ui.includes('}, [isOpen, onClose]);'));
check('modal: first field focused on open, backdrop press+release both required',
  ui.includes("querySelector<HTMLElement>") && ui.includes('backdropPress') &&
  ui.includes('e.target === e.currentTarget'));
const map = read('components/WorldAttackMap.tsx');
check('compact map ignores persisted closed/collapsed (blank-card root cause)',
  map.includes('if (compact) return false;') &&
  (map.match(/if \(!compact && \(isClosed \|\| isCollapsed\)\) return;/g) || []).length === 2);
check('compact map plots real IOCs: geoOnly merge + silent refresh + visible markers',
  map.includes("geoOnly: 'true'") && map.includes('loadRealAttackData({}, true)') &&
  map.includes('compact ? 3.2 : 2.6') && map.includes("'#1c2c47'") && map.includes("'#d7e5f4'"));
check('compact empty state is a bottom banner, landmass stays visible',
  map.includes('absolute inset-x-3 bottom-3') &&
  map.includes('No threat feed data yet — sync the verified feeds. Nothing is simulated.'));
check('full Threat Map: approved glass, clear title, segmented severity, no shouty old header',
  map.includes("t('Global Threat Map')") && map.includes('eoh-glass-soft') &&
  map.includes('eoh-segmented') && map.includes("aria-pressed={filterSeverity === filter}") &&
  !map.includes('GLOBAL CYBER THREAT INTERCEPT MAP') &&
  !map.includes('GLOBAL THREAT INTERCEPT MAP (MINIMIZED)') &&
  !map.includes('THREAT IOC INSPECTOR') && !map.includes('rounded-3xl'));
check('full map keeps every control (filters, feed health, stream, countries, inspector, sync)',
  ['Apply filters', 'Feed health', 'Feed IOC Stream', 'Top IOC Origin Countries',
   'Threat IOC details', 'Sync verified feeds', 'Observed in our telemetry only']
    .every((x) => map.includes(x)));
const sidebar = read('components/Sidebar.tsx');
check('complete sidebar + B+C logo unchanged, Threat Map item present',
  sidebar.includes("text: 'Threat Map', viewId: 'threatMap'") &&
  ['Dashboard', 'SOC', 'SIEM', 'Incidents', 'Cases', 'Hunt', 'Automation',
   'Exposure', 'Assets', 'Endpoints / Sentinel', 'Clients', 'Intelligence',
   'Compliance', 'Integrations', 'Oracle', 'Reports', 'Billing', 'Users',
   'Settings', 'Help'].every((x) => sidebar.includes(`text: '${x}'`)) &&
  read('components/HorusLogo.tsx').includes('/eyeofhorus-logo.png?v=0.64.0-bc'));
check('version 0.64.0 everywhere current',
  JSON.parse(read('package.json')).version === '0.64.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.64.0' &&
  read('index.html').includes('v=0.64.0-bc') &&
  read('App.tsx').includes('version="0.64.0"') &&
  read('public/sw.js').includes('0.64.0') &&
  read('public/manifest.webmanifest').includes('v=0.64.0-bc'));

// --- DOM: typing in the modal (the reported bug), real React + jsdom ---
{
  const { JSDOM } = await import('jsdom');
  const esbuild = await import('esbuild');
  const dom = new JSDOM('<!doctype html><body><div id="root"></div></body>',
    { url: 'http://localhost/', pretendToBeVisual: true });
  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  Object.defineProperty(globalThis, 'navigator',
    { value: dom.window.navigator, configurable: true });
  globalThis.HTMLElement = dom.window.HTMLElement;
  globalThis.Element = dom.window.Element;
  globalThis.Node = dom.window.Node;
  globalThis.KeyboardEvent = dom.window.KeyboardEvent;
  globalThis.MouseEvent = dom.window.MouseEvent;
  globalThis.PointerEvent = dom.window.MouseEvent;
  globalThis.localStorage = dom.window.localStorage;
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  const entry = `
    import React, { useState } from 'react';
    import { createRoot } from 'react-dom/client';
    import { Modal } from ${JSON.stringify(path.join(root, 'components/UI.tsx'))};
    window.__closed = 0;
    const App = () => {
      const [open, setOpen] = useState(true);
      const [name, setName] = useState('');
      // Inline onClose: new identity every render, exactly like
      // AgentsView -> AgentCreationModal -> Modal while typing.
      return React.createElement(Modal,
        { isOpen: open, onClose: () => { window.__closed++; setOpen(false); },
          title: 'Deploy New Security Agent' },
        React.createElement('form', null,
          React.createElement('input', { name: 'agentName', value: name,
            onChange: (e) => setName(e.target.value) })));
    };
    createRoot(document.getElementById('root')).render(React.createElement(App));
  `;
  const built = await esbuild.build({
    stdin: { contents: entry, resolveDir: root, loader: 'tsx' },
    bundle: true, write: false, format: 'cjs', platform: 'browser',
    jsx: 'automatic', logLevel: 'silent',
    define: { 'process.env.NODE_ENV': '"production"' },
  });
  const act = (await import('react')).act;
  await act(async () => { eval(built.outputFiles[0].text); });
  await act(async () => { await sleep(50); });
  const input = document.querySelector('input[name="agentName"]');
  check('modal opens with the agent-name field focused (not the close button)',
    !!input && document.activeElement === input,
    document.activeElement?.tagName + '/' + document.activeElement?.getAttribute?.('aria-label'));
  // Type a name with spaces, one keystroke per render.
  for (const ch of 'prod k8s 01') {
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(
        dom.window.HTMLInputElement.prototype, 'value').set;
      setter.call(input, input.value + ch);
      input.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
      input.dispatchEvent(new dom.window.KeyboardEvent('keydown',
        { key: ch, bubbles: true }));
    });
  }
  check('typing (incl. spaces) keeps modal open, focus in field, value intact',
    dom.window.__closed === 0 && !!document.querySelector('[role="dialog"]') &&
    document.activeElement === input && input.value === 'prod k8s 01',
    `closed=${dom.window.__closed} value=${input.value} focus=${document.activeElement?.tagName}`);
  // Drag-select out of the input, release on backdrop: must not close.
  const backdrop = document.querySelector('[role="dialog"]').parentElement;
  await act(async () => {
    input.dispatchEvent(new dom.window.MouseEvent('pointerdown', { bubbles: true }));
    backdrop.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
  });
  check('press inside + release on backdrop does not close',
    dom.window.__closed === 0 && !!document.querySelector('[role="dialog"]'));
  // Real backdrop press+release closes.
  await act(async () => {
    backdrop.dispatchEvent(new dom.window.MouseEvent('pointerdown', { bubbles: true }));
    backdrop.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
  });
  check('backdrop press+release closes once', dom.window.__closed === 1);
}

// --- live server ---
const PORT = 3468, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p64-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5704', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase64-test-secret-0123456789abcdef',
  THREAT_FEED_AUTO_REFRESH: 'false', EPSS_DISABLED: 'true' };
delete env.SMTP_HOST;
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, json, text };
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-300));
  const home = await (await fetch(BASE + '/')).text();
  check('shell carries 0.64.0 icon bust', home.includes('v=0.64.0-bc'));
  const asset = home.match(/assets\/[^"]+\.js/)?.[0];
  const bundle = asset ? await (await fetch(`${BASE}/${asset}`)).text() : '';
  check('served bundle: modal + map fixes, no old shouty map header',
    bundle.includes('Deploy New Security Agent') &&
    bundle.includes('Global Threat Map') &&
    bundle.includes('Threat IOC details') &&
    bundle.includes('horus_threat_map_closed') &&
    !bundle.includes('GLOBAL CYBER THREAT INTERCEPT MAP'));
  const login = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = login.json?.token;
  check('admin login', !!admin, login.text.slice(0, 200));

  // Deploy-agent backend the modal submits to.
  const created = await req('POST', '/api/agents', admin,
    { name: 'prod k8s 01', os: 'Linux (Ubuntu / RHEL / Debian)' });
  // No license/trial on a fresh console: enrollment is honestly
  // refused (no free tier) and the modal now shows that message
  // inline instead of failing silently.
  check('agent register (modal submit path) honest license refusal, shown in modal',
    created.status >= 400 && /license/i.test(created.json?.error || '') &&
    read('components/views/AgentsView.tsx').includes('setDeployError') &&
    read('components/views/AgentsView.tsx').includes('role="alert"'),
    created.text.slice(0, 200));

  // Threat map data path: honest empty, then a stored IOC listed
  // (never plotted without real coordinates), geoOnly validated.
  const empty = await req('GET', '/api/threats/realtime-attacks?limit=250', admin);
  check('map data: honest empty with provenance, nothing simulated',
    empty.status === 200 && empty.json.total === 0 &&
    empty.json.dataProvenance?.realDataOnly === true, empty.text.slice(0, 200));
  await req('POST', '/api/threat-feed/iocs', admin,
    { type: 'ip', value: '198.51.100.23', severity: 'CRITICAL', threatType: 'Botnet C2' });
  const page = await req('GET', '/api/threats/realtime-attacks?limit=250', admin);
  const ioc = page.json?.attacks?.find((a) => a.sourceIp === '198.51.100.23');
  check('stored IOC listed, unplotted without coordinates (no invented location)',
    !!ioc && ioc.sourceLat === null && ioc.plotted === false, page.text.slice(0, 200));
  const geo = await req('GET', '/api/threats/realtime-attacks?limit=250&geoOnly=true', admin);
  check('geoOnly page (compact merge source) returns only plotted IOCs',
    geo.status === 200 && (geo.json.attacks || []).every((a) => a.sourceLat != null),
    geo.text.slice(0, 200));
  const stats = await req('GET', '/api/threats/stats', admin);
  check('threat stats feed health present for map header',
    stats.status === 200 && !!stats.json.feedHealth, stats.text.slice(0, 200));
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase64: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
