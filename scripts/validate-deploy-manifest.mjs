#!/usr/bin/env node
// Validate the NovaCloud deploy manifest + compose stack without Docker:
// manifest JSON shape, required services/env, compose references every
// required env var, and no secret-looking literal values are committed.
import fs from 'fs';
import path from 'path';

const root = process.cwd();
const manifestPath = path.join(root, 'deploy/novacloud/manifest.json');
const composePath = path.join(root, 'deploy/novacloud/docker-compose.yml');
const failures = [];
const check = (ok, label) => { console.log(`${ok ? 'ok' : 'FAIL'} - ${label}`); if (!ok) failures.push(label); };

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
check(manifest.name === 'eyeofhorus-on-novacloud', 'manifest name');
check(manifest.company === 'Cyverax Solutions' && manifest.stack === 'Cyverax Nova',
  'Cyverax Solutions / Cyverax Nova naming');
const serviceNames = (manifest.services || []).map((s) => s.name);
check(serviceNames.includes('eyeofhorus') && serviceNames.includes('postgres'),
  'manifest services include eyeofhorus + postgres');
for (const env of ['JWT_SECRET', 'ADMIN_EMAIL', 'ADMIN_PASSWORD', 'POSTGRES_PASSWORD']) {
  check(manifest.requiredEnv?.includes(env), `manifest requiredEnv includes ${env}`);
}
check(manifest.backup?.target === 'lightnas-s3', 'manifest backup target is LightNas S3');

const compose = fs.readFileSync(composePath, 'utf8');
check(/^\s{2}eyeofhorus:/m.test(compose) && /^\s{2}postgres:/m.test(compose),
  'compose defines eyeofhorus + postgres services');
check(compose.includes('postgres:16-alpine'), 'compose pins PostgreSQL image');
check(compose.includes('/api/ready'), 'compose healthchecks the app readiness probe');
check(compose.includes('127.0.0.1:5432:5432'), 'compose keeps PostgreSQL on localhost');
for (const env of manifest.requiredEnv) {
  if (env === 'DATABASE_URL') continue; // composed inside the stack
  check(compose.includes(`\${${env}`), `compose sources ${env} from the environment`);
}
// No literal secret values: every *_PASSWORD/*_SECRET/*_KEY assignment must
// be an environment reference, never a committed value.
for (const line of compose.split('\n')) {
  const m = /^\s*([A-Z_]*(?:PASSWORD|SECRET|_KEY)):\s*(.+)$/.exec(line);
  if (m) check(m[2].includes('${'), `compose ${m[1]} is env-sourced, not a literal`);
}
if (failures.length) {
  console.error(`\n${failures.length} manifest check(s) failed.`);
  process.exit(1);
}
console.log('\nNovaCloud deploy manifest + compose stack: VALID');
