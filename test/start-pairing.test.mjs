// The gateway prints a pairing code when it starts in a terminal (2026-12-08), never when its output
// goes to a file or a pipe (./install.sh start, systemd): log files must not hold pairing codes.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { openState } from '../services/gateway/src/state.mjs';
import { printStartPairing } from '../services/gateway/src/server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'c'.repeat(40);
const SERVER = path.join(ROOT, 'services/gateway/src/server.mjs');

test('config: start code on by default, off with SIEMXR_START_PAIRING=false or without pairing codes', () => {
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN }).startPairing, true);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_START_PAIRING: 'false' }).startPairing, false);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_CODE_PAIRING: 'false' }).startPairing, false);
});

test('printStartPairing: an ordinary one-time code, audited, printed in two groups', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-startpair-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const store = await openState(dataDir);
  const lines = [];
  const { code } = await printStartPairing(store, { print: (line) => lines.push(line) });
  assert.match(code, /^\d{8}$/);
  assert.match(lines[0], new RegExp(`${code.slice(0, 4)} ${code.slice(4)}$`));
  assert.match(lines[1], /works once/);
  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"pairing_created"/);
  assert.ok(!audit.includes(code), 'the audit log never holds the code');
});

function runGateway(dataDir, { tty }) {
  // An empty credential store: the real one would win over SIEMXR_ADMIN_TOKEN (secrets.mjs).
  const env = { ...process.env, SIEMXR_CREDENTIALS_DIR: path.join(dataDir, 'no-credential-store'), SIEMXR_SETTINGS_FILE: path.join(dataDir, 'no-settings.env'), SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HOST: '127.0.0.1' };
  const command = tty ? ['script', ['-qfec', `${process.execPath} ${SERVER}`, '/dev/null']] : [process.execPath, [SERVER]];
  const child = spawn(command[0], command[1], { env, cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (chunk) => { out += chunk; });
  child.stderr.on('data', (chunk) => { out += chunk; });
  const waitFor = (pattern, ms = 8000) => new Promise((resolve, reject) => {
    const started = Date.now();
    const tick = () => (pattern.test(out) ? resolve(out) : Date.now() - started > ms ? reject(new Error(`timed out; output:\n${out}`)) : setTimeout(tick, 50));
    tick();
  });
  const stop = () => new Promise((resolve) => { child.once('exit', resolve); child.kill('SIGTERM'); });
  return { waitFor, stop, output: () => out, child };
}

test('piped output (log file, systemd): no pairing code is printed', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-startpair-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const gateway = runGateway(dataDir, { tty: false });
  t.after(gateway.stop);
  await gateway.waitFor(/Secrets: /);
  await new Promise((resolve) => setTimeout(resolve, 800)); // the code would follow the Secrets line
  const out = gateway.output();
  assert.doesNotMatch(out, /Pairing code/);
  assert.doesNotMatch(out, /\b\d{4} \d{4}\b/);
});

const hasScript = (() => { try { execFileSync('script', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();

test('started in a terminal: a code is printed, it pairs, and p gives a new one', { skip: process.platform !== 'linux' || !hasScript }, async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-startpair-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const gateway = runGateway(dataDir, { tty: true });
  t.after(gateway.stop);
  const out = await gateway.waitFor(/Type p and Enter/);
  const port = out.match(/on http:\/\/127\.0\.0\.1:(\d+)/)[1];
  const first = out.match(/Pairing code for a headset[^:]*: (\d{4}) (\d{4})/);
  assert.ok(first, out);
  const response = await fetch(`http://127.0.0.1:${port}/api/pair`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code: first[1] + first[2] }),
  });
  assert.equal(response.status, 201, 'the printed code pairs a headset');
  gateway.child.stdin.write('p\n');
  await gateway.waitFor(/Pairing code for a headset[\s\S]*Pairing code for a headset/);
});

test('startCodes keeps at most 3 terminal codes valid and cancels the oldest (G30)', async () => {
  const { startCodes } = await import('../services/gateway/src/server.mjs');
  const made = [];
  const cancelled = [];
  const store = {
    async createPairing() { const code = String(10_000_000 + made.length); made.push(code); return { code, expiresAt: new Date(Date.now() + 600_000).toISOString() }; },
    async cancelPairing(code) { cancelled.push(code); return true; },
  };
  const lines = [];
  const next = startCodes(store, { print: (line) => lines.push(line) });
  for (let i = 0; i < 5; i += 1) await next();
  assert.deepEqual(cancelled, [made[0], made[1]]);
  assert.equal(lines.filter((line) => /oldest unused code was cancelled/.test(line)).length, 2);
  assert.ok(lines.every((line) => !/oldest/.test(line) || !made.some((code) => line.includes(code))), 'the cancel notice never repeats a code');
});
