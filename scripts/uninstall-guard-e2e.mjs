// Regression: uninstall-helper must never recursively delete a shared
// directory (incident: manual run with agent in a shared HOME tree).
// Dedicated EyeofHorus dirs are removed wholesale; shared dirs keep
// every non-agent entry, only known agent-owned entries are removed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const agent = path.join(repo, 'agent', 'eyeofhorus-agent.mjs');
let pass = 0, fail = 0;
const check = (name, ok, extra = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${extra ? ` (${extra})` : ''}`);
  ok ? pass++ : fail++;
};

function runHelper(cfg, home) {
  const cfgPath = path.join(home, 'helper-config.json');
  fs.writeFileSync(cfgPath, JSON.stringify(cfg));
  const r = spawnSync(process.execPath, [agent, 'uninstall-helper', '--config', cfgPath],
    { encoding: 'utf8', timeout: 120000, env: { ...process.env, HOME: home } });
  return `${r.stdout || ''}\n${r.stderr || ''}`;
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-uninstall-guard-'));
try {
  // 1) Shared HOME: agent file + config + state sit beside user files.
  const shared = path.join(tmp, 'shared-home');
  fs.mkdirSync(path.join(shared, 'state'), { recursive: true });
  fs.mkdirSync(path.join(shared, 'Documents'), { recursive: true });
  fs.writeFileSync(path.join(shared, 'Documents', 'precious.txt'), 'keep me');
  fs.writeFileSync(path.join(shared, 'eyeofhorus-agent.mjs'), '// agent');
  fs.writeFileSync(path.join(shared, 'config.json'), '{}');
  fs.writeFileSync(path.join(shared, 'state', 'watchdog.json'), '{}');
  const out1 = runHelper({
    server: 'http://127.0.0.1:9', installDir: shared,
    configPath: path.join(shared, 'config.json'),
    stateDir: path.join(shared, 'state'), watchdog: false,
  }, shared);
  check('shared HOME survives uninstall-helper', fs.existsSync(shared));
  check('user file survives', fs.readFileSync(path.join(shared, 'Documents', 'precious.txt'), 'utf8') === 'keep me');
  check('agent file removed from shared HOME', !fs.existsSync(path.join(shared, 'eyeofhorus-agent.mjs')));
  check('agent state removed from shared HOME', !fs.existsSync(path.join(shared, 'state')));
  check('refusal is reported, not silent', /refused recursive removal/.test(out1), out1.slice(-300));

  // 2) Dedicated installer layout: removed wholesale.
  const dedicated = path.join(tmp, 'eyeofhorus-agent');
  const cfgDir = path.join(tmp, 'etc-eyeofhorus-agent');
  fs.mkdirSync(path.join(cfgDir, 'state'), { recursive: true });
  fs.mkdirSync(dedicated, { recursive: true });
  fs.writeFileSync(path.join(dedicated, 'eyeofhorus-agent.mjs'), '// agent');
  fs.writeFileSync(path.join(cfgDir, 'config.json'), '{}');
  runHelper({
    server: 'http://127.0.0.1:9', installDir: dedicated,
    configPath: path.join(cfgDir, 'config.json'),
    stateDir: path.join(cfgDir, 'state'), watchdog: false,
  }, tmp);
  check('dedicated install dir removed wholesale', !fs.existsSync(dedicated));
  check('dedicated config dir removed wholesale', !fs.existsSync(cfgDir));

  // 3) System/home ancestors refused even if named in config.
  const out3 = runHelper({
    server: 'http://127.0.0.1:9', installDir: '/',
    configPath: path.join(tmp, 'config.json'),
    stateDir: path.join(tmp, 'state'), watchdog: false,
  }, tmp);
  check('filesystem root refused', /refused recursive removal of \//.test(out3), out3.slice(-300));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`uninstall-guard: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
