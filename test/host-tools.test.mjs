// Host tools: ./install.sh doctor (scripts/doctor.mjs) and the systemd user unit of ./install.sh service.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { diagnose } from '../scripts/doctor.mjs';

const run = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'b'.repeat(40);
const noPrograms = () => ''; // no adb, no systemctl, no openssl

async function folder(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-doctor-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('doctor flags readable .env and data/, masking off, an open shell and idle sign-out off', async (t) => {
  const root = await folder(t);
  await writeFile(path.join(root, '.env'), 'x');
  await chmod(path.join(root, '.env'), 0o644);
  await mkdir(path.join(root, 'data'), { mode: 0o755 });
  await chmod(path.join(root, 'data'), 0o755);
  const env = { HOME: root, SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_MASK_USERS: 'false', SIEMXR_SHELL: '1', SIEMXR_IDLE_MINUTES: '0' };
  const results = await diagnose({ root, env, offline: true, run: noPrograms });
  const by = (item) => results.find((result) => result.item === item);
  assert.equal(by('.env').level, 'fail');
  assert.equal(by('.env').fix, 'chmod 600 .env');
  assert.equal(by('data/').level, 'fail');
  assert.equal(by('masking').level, 'warn');
  assert.equal(by('hunt shell').level, 'warn');
  assert.equal(by('idle sign-out').level, 'warn');
  assert.equal(by('adb').level, 'warn');
  assert.ok(!JSON.stringify(results).includes(ADMIN), 'the admin token is never printed');
});

test('doctor passes a tidy installation and reports a bad setting with its message', async (t) => {
  const root = await folder(t);
  await writeFile(path.join(root, '.env'), 'x', { mode: 0o600 });
  await mkdir(path.join(root, 'data'), { mode: 0o700 });
  const good = await diagnose({ root, env: { HOME: root, SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0' }, offline: true, run: noPrograms });
  assert.deepEqual(good.filter((result) => result.level === 'fail'), []);
  assert.equal(good.find((result) => result.item === 'settings').detail, 'profile v1, synthetic data allowed');

  const bad = await diagnose({ root, env: { HOME: root, SIEMXR_ADMIN_TOKEN: 'short' }, offline: true, run: noPrograms });
  assert.match(bad.find((result) => result.item === 'settings').detail, /at least 32 characters/);
});

test('install.sh service --print writes a unit that needs no secret', async () => {
  const { stdout } = await run('bash', [path.join(ROOT, 'install.sh'), 'service', '--print'], { cwd: ROOT });
  assert.match(stdout, /^\[Unit\]/);
  assert.match(stdout, new RegExp(`WorkingDirectory=${ROOT.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\n`));
  assert.match(stdout, /ExecStart=\S*node --env-file-if-exists=\.env services\/gateway\/src\/server\.mjs/);
  assert.match(stdout, /UMask=0077/);
  assert.match(stdout, /WantedBy=default\.target/);
  assert.doesNotMatch(stdout, /PASSWORD|TOKEN|API_KEY|LoadCredential/);
});

test('install.sh parses and lists its commands', async () => {
  await run('bash', ['-n', path.join(ROOT, 'install.sh')]);
  const { stdout } = await run('bash', [path.join(ROOT, 'install.sh'), 'help'], { cwd: ROOT });
  for (const command of ['quest', 'start', 'stop', 'status', 'doctor', 'service']) assert.match(stdout, new RegExp(`install\\.sh ${command}`));
});
