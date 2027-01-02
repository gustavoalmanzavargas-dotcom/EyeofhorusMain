#!/usr/bin/env node
// Desktop tray / menu-bar / launcher verification (v0.32.1):
//  - Horus logo icons generated for every state (ICO multi-size incl.
//    256, PNG, ICNS) with the correct status-dot colour baked in
//  - Windows tray uses the logo .ico (not the generic shield), shows
//    Protected/Attention/Offline, popover + Scan/Open/View wired to
//    the real loopback API, autostart, single instance
//  - macOS menu-bar + Linux tray/launcher carry the Horus logo
//  - packaging + console Deploy Agent ship the icons
//  - live agent /api/status serves state/alerts/lastHeartbeatAt from
//    real telemetry (fake console enroll+heartbeat, no fake status)
// HONEST LIMIT: Windows/macOS/Linux tray GUIs are not run here (no
// real Windows/Mac/desktop session in the sandbox); the agent API,
// icon bytes and wiring are verified.
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import zlib from 'zlib';
import { spawn, spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const check = (name, ok, extra = '') => {
  if (ok) { pass++; console.log(`  ok ${name}`); }
  else { fail++; console.log(`  FAIL ${name} ${extra}`); }
};
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

// --- icons ------------------------------------------------------------
console.log('icons:');
const gen = spawnSync('node', ['scripts/generate-icons.mjs'], { cwd: root, encoding: 'utf8' });
check('generate-icons runs', gen.status === 0, gen.stderr);
const iconDir = path.join(root, 'agent/packaging/icons');
function pngPixel(buf, fx, fy) {
  // Our encoder writes filter-0 rows; decode IDAT and sample.
  let off = 8, idat = [];
  const width = buf.readUInt32BE(16), height = buf.readUInt32BE(20);
  while (off < buf.length) {
    const len = buf.readUInt32BE(off), type = buf.toString('ascii', off + 4, off + 8);
    if (type === 'IDAT') idat.push(buf.subarray(off + 8, off + 8 + len));
    off += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const x = Math.floor(fx * width), y = Math.floor(fy * height);
  const i = y * (width * 4 + 1) + 1 + x * 4;
  return { width, height, rgba: [raw[i], raw[i + 1], raw[i + 2], raw[i + 3]] };
}
const DOT = { protected: [34, 197, 94], attention: [245, 158, 11], offline: [220, 38, 38] };
for (const [state, rgb] of Object.entries(DOT)) {
  const ico = fs.readFileSync(path.join(iconDir, `eyeofhorus-${state}.ico`));
  const count = ico.readUInt16LE(4);
  const sizes = [];
  let pngOk = true;
  for (let i = 0; i < count; i++) {
    const e = 6 + i * 16;
    sizes.push(ico[e] === 0 ? 256 : ico[e]);
    const dataOff = ico.readUInt32LE(e + 12);
    if (ico.readUInt32BE(dataOff) !== 0x89504e47) pngOk = false;
  }
  check(`${state}.ico multi-size 16..256 PNG-embedded`,
    count === 9 && sizes.includes(16) && sizes.includes(32) && sizes.includes(256) && pngOk,
    sizes.join(','));
  const png = fs.readFileSync(path.join(iconDir, `eyeofhorus-${state}.png`));
  const px = pngPixel(png, 0.82, 0.82);
  check(`${state}.png 256 with ${state} status dot`,
    px.width === 256 && px.rgba[0] === rgb[0] && px.rgba[1] === rgb[1] && px.rgba[2] === rgb[2],
    JSON.stringify(px));
  const menu = fs.readFileSync(path.join(iconDir, `eyeofhorus-menubar-${state}.png`));
  check(`${state} menu-bar png 36`, pngPixel(menu, 0.5, 0.5).width === 36);
}
const icns = fs.readFileSync(path.join(iconDir, 'eyeofhorus.icns'));
check('eyeofhorus.icns valid container',
  icns.toString('ascii', 0, 4) === 'icns' && icns.readUInt32BE(4) === icns.length);

// --- Windows tray ------------------------------------------------------
console.log('windows tray:');
const ps1 = read('agent/packaging/eyeofhorus-tray.ps1');
for (const [name, needle] of [
  ['logo ico per state', 'eyeofhorus-$state.ico'],
  ['always visible', '$notify.Visible = $true'],
  ['Protected/Attention/Offline', '"Protected"'],
  ['attention label', '"Attention"'],
  ['offline label', '"Offline"'],
  ['popover logo header', 'CYVERAX HORUS SHIELD'],
  ['device + heartbeat + scan + version',
    'Last heartbeat:'],
  ['scan now real API', '/api/scan'],
  ['open console', 'Open console'],
  ['view alerts', 'View alerts'],
  ['honest disabled states', '$alertsBtn.Enabled'],
  ['autostart HKCU self-heal', 'CurrentVersion\\Run'],
  ['single instance mutex', 'EyeOfHorusAgentTray'],
  ['tooltip real state', 'Cyverax Horus Shield - $label'],
  ['no stop/uninstall menu', 'agent keeps running'],
]) check(name, ps1.includes(needle));
check('generic shield only as missing-file fallback',
  ps1.indexOf('SystemIcons]::Shield') > ps1.indexOf('eyeofhorus-$state.ico'));
const nsi = read('agent/packaging/eyeofhorus-agent.nsi');
check('NSIS ships icons + logo installer icon + autostart + tray launch',
  nsi.includes('eyeofhorus-protected.ico') && nsi.includes('Icon "${STAGE_DIR}') &&
  nsi.includes('CurrentVersion\\Run') && nsi.includes('CreateShortCut'));

// --- macOS + Linux ------------------------------------------------------
console.log('macos/linux:');
const menubar = read('agent/packaging/eyeofhorus-menubar.js');
check('mac menu-bar logo + states + actions',
  menubar.includes('eyeofhorus-menubar-') && menubar.includes('NSStatusBar') &&
  menubar.includes('Scan now') && menubar.includes('View alerts'));
const traySh = read('agent/packaging/eyeofhorus-tray.sh');
check('mac tray.sh launches menu-bar, notifier fallback',
  traySh.includes('eyeofhorus-menubar.js') && traySh.includes('display notification'));
const trayPy = read('agent/packaging/eyeofhorus-tray.py');
check('linux tray logo + states + actions',
  trayPy.includes('eyeofhorus-{state}-64.png') && trayPy.includes('Scan now') &&
  trayPy.includes('AppIndicator'));
check('linux launcher uses Horus icon (not security-high)',
  read('agent/packaging/eyeofhorus-agent-status.desktop').includes('Icon=eyeofhorus') &&
  !read('agent/packaging/eyeofhorus-agent-status.desktop').includes('security-high'));
check('linux tray autostart entry',
  read('agent/packaging/eyeofhorus-agent-tray.desktop').includes('eyeofhorus-tray.py'));

// --- packaging + deploy wiring -------------------------------------------
console.log('packaging/deploy:');
for (const f of ['build-windows-exe.sh', 'build-macos-pkg.sh',
                 'build-linux-tarball.sh', 'build-linux-deb.sh']) {
  const s = read(`agent/packaging/${f}`);
  check(`${f} generates + ships icons`,
    s.includes('generate-icons.mjs') && s.includes('icons/eyeofhorus'));
}
const channel = read('server/agentChannel.ts');
check('console bundle serves icons binary + deploy downloads them',
  channel.includes('packaging/icons/') && channel.includes('image/png') &&
  channel.includes('eyeofhorus-protected.ico') &&
  channel.includes('eyeofhorus-menubar.js') && channel.includes('eyeofhorus-tray.py'));
check('protect-bundle keeps tray/menubar/icons in console bundle',
  read('scripts/protect-bundle.mjs').includes("f !== 'icons'"));

// --- live agent status API ------------------------------------------------
console.log('live agent /api/status:');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-tray-test-'));
const consoleServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url === '/api/agents/enroll') return res.end(JSON.stringify({ agentId: 'tray-test-agent' }));
    return res.end(JSON.stringify({ commands: [] }));
  });
});
await new Promise((r) => consoleServer.listen(0, '127.0.0.1', r));
const consolePort = consoleServer.address().port;
const statusPort = 18917;
const cfgPath = path.join(tmp, 'config.json');
fs.writeFileSync(cfgPath, JSON.stringify({
  server: `http://127.0.0.1:${consolePort}`, key: 'eoh_reg_test',
  stateDir: path.join(tmp, 'state'), statusPort, watchdog: false,
  heartbeatSec: 5, scanPaths: [tmp], fimPaths: [],
  signatureIntervalHours: 9999, scanIntervalHours: 9999,
}));
const agent = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
  { cwd: root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, EOH_WATCHDOG: 'off' } });
let agentLog = '';
agent.stdout.on('data', (d) => { agentLog += d; });
agent.stderr.on('data', (d) => { agentLog += d; });
let status = null;
for (let i = 0; i < 60 && !status?.lastHeartbeatAt; i++) {
  try {
    const r = await fetch(`http://127.0.0.1:${statusPort}/api/status`);
    if (r.ok) status = await r.json();
  } catch { /* agent still starting */ }
  if (!status?.lastHeartbeatAt) await new Promise((r) => setTimeout(r, 1000));
}
check('status API reachable with real hostname/version',
  !!status && status.hostname === os.hostname() && !!status.version,
  agentLog.slice(-400));
check('state is protected|attention from real telemetry',
  ['protected', 'attention'].includes(status?.state), status?.state);
check('alerts array derived from real state (stale sigs in sandbox)',
  Array.isArray(status?.alerts) && status.alerts.length > 0 &&
  status.alerts.every((a) => a.level && a.message),
  JSON.stringify(status?.alerts));
check('attention when alerts present', status?.state === 'attention');
check('lastHeartbeatAt recorded after real heartbeat',
  !!status?.lastHeartbeatAt && !Number.isNaN(Date.parse(status.lastHeartbeatAt)));
check('consoleUrl + enrolled for popover buttons',
  status?.consoleUrl === `http://127.0.0.1:${consolePort}` && status?.enrolled === true);
const scanRes = await fetch(`http://127.0.0.1:${statusPort}/api/scan`, { method: 'POST', headers: { 'X-Eyeofhorus-Status': '1' } });
check('POST /api/scan accepted (Scan now)', scanRes.status === 202);
agent.kill('SIGKILL'); // tamper lock refuses SIGTERM by design
consoleServer.close();
fs.rmSync(tmp, { recursive: true, force: true });

console.log(`\ndesktop-tray: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
