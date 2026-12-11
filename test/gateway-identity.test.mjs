// SEC-PROC-011: Stop must verify that the process belongs to this gateway installation.
// Tests use temporary directories and short-lived Node.js processes.

import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { ROOT, createLifecycle, gatewayIdentity, isGatewayCommand } from '../services/control/lifecycle.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';

const ADMIN = 'k'.repeat(40);
const freePort = () => new Promise((resolve) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

// A pid file outlives its process and the system reuses numbers: stop() must signal only a process
// confirmed to be this folder's gateway, and otherwise refuse and keep gateway.pid and gateway.lock.
const SERVER = path.join(ROOT, 'services/gateway/src/server.mjs');

test('gateway identity: the control app and install.sh command lines, nothing else', () => {
  assert.equal(isGatewayCommand(['/usr/bin/node', SERVER], '/'), true, 'control app: absolute path');
  assert.equal(isGatewayCommand(['node', '--env-file=.env', 'services/gateway/src/server.mjs'], ROOT), true, 'install.sh: relative to ROOT');
  assert.equal(isGatewayCommand(['node', 'services/gateway/src/server.mjs'], '/elsewhere/siem-xr'), false, 'another checkout');
  assert.equal(isGatewayCommand(['vim', SERVER], ROOT), false, 'not node');
  assert.equal(isGatewayCommand(['node', '-e', 'setTimeout(() => {}, 1e6)'], ROOT), false);
  assert.equal(isGatewayCommand([], ROOT), false);
});

test('gateway identity from /proc: yes, no, and unknown when it cannot be read', async (t) => {
  const proc = await mkdtemp(path.join(os.tmpdir(), 'siemxr-proc-'));
  t.after(() => rm(proc, { recursive: true, force: true }));
  const fake = (pid, args, cwd) => { mkdirSync(path.join(proc, pid)); writeFileSync(path.join(proc, pid, 'cmdline'), `${args.join('\0')}\0`); symlinkSync(cwd, path.join(proc, pid, 'cwd')); };
  fake('101', ['/usr/bin/node', SERVER], '/');
  fake('102', ['/usr/bin/sleep', '600'], '/');
  assert.equal(gatewayIdentity(101, { platform: 'linux', proc }), 'yes');
  assert.equal(gatewayIdentity(102, { platform: 'linux', proc }), 'no');
  assert.equal(gatewayIdentity(103, { platform: 'linux', proc }), 'unknown', 'no such entry');
  assert.equal(gatewayIdentity(101, { platform: 'darwin', proc }), 'unknown', 'no /proc check elsewhere');
});

/** A temporary data folder whose gateway.pid and gateway.lock name `pids`, and a lifecycle for it. */
async function staleFiles(t, pids, options = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-control-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH, SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: String(await freePort()), SIEMXR_DATA_DIR: path.join(dir, 'data'), SIEMXR_CREDENTIALS_DIR: path.join(dir, 'c'), SIEMXR_SETTINGS_FILE: path.join(dir, 's.env') };
  const lifecycle = createLifecycle(loadConfig(env), { env, service: () => false, ...options });
  mkdirSync(lifecycle.files.dataDir, { recursive: true, mode: 0o700 });
  writeFileSync(lifecycle.files.pidFile, `${pids.pid}\n`);
  writeFileSync(lifecycle.files.lockFile, `${pids.lock ?? pids.pid}\n`);
  return lifecycle;
}

/** A live process that is not the gateway (a reused number), ended after the test. */
function bystander(t) {
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'], { stdio: 'ignore' });
  t.after(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } });
  return child;
}
const isAlive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

test('stop refuses a pid file whose number now belongs to another process, and keeps the files', { skip: process.platform !== 'linux' && 'needs /proc' }, async (t) => {
  const other = bystander(t);
  const lifecycle = await staleFiles(t, { pid: other.pid }); // the real /proc check, no stand-in
  await assert.rejects(lifecycle.stop({ waitMs: 500 }), /not the SIEM XR gateway[\s\S]*left as they are/);
  assert.ok(isAlive(other.pid), 'the other process was not signalled');
  assert.ok(existsSync(lifecycle.files.pidFile) && existsSync(lifecycle.files.lockFile), 'gateway.pid and gateway.lock kept');
});

test('stop refuses when the process cannot be confirmed, and keeps the files', async (t) => {
  const other = bystander(t);
  const lifecycle = await staleFiles(t, { pid: other.pid }, { identify: () => 'unknown' });
  await assert.rejects(lifecycle.stop({ waitMs: 500 }), /could not be confirmed/);
  assert.ok(isAlive(other.pid));
  assert.ok(existsSync(lifecycle.files.pidFile) && existsSync(lifecycle.files.lockFile));
});

test('stop signals the confirmed gateway only: a reused pid file number is left alone', async (t) => {
  const reused = bystander(t), gateway = bystander(t);
  const exited = new Promise((resolve) => gateway.once('exit', (code, signal) => resolve(signal)));
  // gateway.pid holds a reused number; gateway.lock names the gateway (it writes the lock itself).
  const lifecycle = await staleFiles(t, { pid: reused.pid, lock: gateway.pid }, { identify: (pid) => (pid === gateway.pid ? 'yes' : 'no') });
  const result = await lifecycle.stop({ waitMs: 5000 });
  assert.deepEqual(result, { stopped: true, pid: gateway.pid });
  assert.equal(await exited, 'SIGTERM');
  assert.ok(isAlive(reused.pid), 'the reused number was not signalled');
});
