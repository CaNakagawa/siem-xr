// A gateway bound to one LAN address (2026-12-08 fixes): the admin API stays reachable on a
// loopback-only listener, two gateways cannot share one data folder, and an IP address used as
// the TLS server name is checked without being sent as SNI (Node DEP0123).

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig, needsAdminListener } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { request } from '../packages/connectors/lib/http.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'b'.repeat(40);
const LAN = '127.0.0.2'; // not in the loopback list the gateway uses, but routable on any Linux test host

function hasOpenssl() {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; } catch { return false; }
}

async function selfSigned(dir, ip) {
  const cert = path.join(dir, 'gateway.crt');
  const key = path.join(dir, 'gateway.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=SIEM XR test',
    '-addext', `subjectAltName=IP:${ip}`, '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { cert, key };
}

const quiet = { warn() {}, error() {} };
const fixtures = () => [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })];

test('needsAdminListener: only a specific non-loopback address', () => {
  for (const host of ['127.0.0.1', '::1', 'localhost', '0.0.0.0', '::', '']) assert.equal(needsAdminListener(host), false, host);
  for (const host of ['10.0.0.20', '10.0.0.7', '127.0.0.2', 'gateway.lan']) assert.equal(needsAdminListener(host), true, host);
});

test('LAN-bound gateway: admin API on loopback only, nothing else there; IP server name verified without SNI', { skip: process.platform !== 'linux' || !hasOpenssl() }, async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-lan-'));
  const dataDir = path.join(dir, 'data');
  const { cert, key } = await selfSigned(dir, LAN);
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_HOST: LAN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_TLS_CERT: cert, SIEMXR_TLS_KEY: key });
  const gateway = await createGateway(config, { connectors: fixtures(), log: quiet });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dir, { recursive: true, force: true }); });

  const loop = `http://127.0.0.1:${port}`;
  const devices = await fetch(`${loop}/api/admin/devices`, { headers: { authorization: `Bearer ${ADMIN}` } });
  assert.equal(devices.status, 200, 'admin answers on the loopback listener');
  const pairing = await fetch(`${loop}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest3' }) });
  assert.equal(pairing.status, 201, 'a pairing code can be created');
  assert.equal((await fetch(`${loop}/api/admin/devices`)).status, 401, 'the admin token is still required');
  assert.equal((await fetch(`${loop}/api/health`)).status, 200);
  for (const pathname of ['/', '/api/alerts', '/api/pair', '/index.html']) {
    assert.equal((await fetch(`${loop}${pathname}`)).status, 404, `${pathname} is not served on the loopback listener`);
  }

  const warnings = [];
  const onWarning = (warning) => warnings.push(warning.code);
  process.on('warning', onWarning);
  t.after(() => process.off('warning', onWarning));
  const ca = await readFile(cert);
  const health = await request(`https://${LAN}:${port}/api/health`, { ca, servername: LAN });
  assert.equal(JSON.parse(health.body).ok, true, 'the LAN listener answers over verified TLS');
  await assert.rejects(request(`https://${LAN}:${port}/api/health`, { ca, servername: '127.0.0.9' }), /IP: 127\.0\.0\.9 is not in the cert's list|ERR_TLS_CERT_ALTNAME_INVALID/);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(!warnings.includes('DEP0123'), 'no IP address sent as the TLS server name');
});

test('data folder lock: a second gateway is refused, a stale lock is taken over, stop releases it', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-lock-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir });
  const lock = path.join(dataDir, 'gateway.lock');

  await writeFile(lock, `${process.ppid}\n`); // a live process that is not this one
  await assert.rejects(createGateway(config, { connectors: fixtures(), log: quiet }), /another gateway \(process \d+\) already uses/);

  await writeFile(lock, '999999999\n'); // no such process: a lock left behind by a crash
  const gateway = await createGateway(config, { connectors: fixtures(), log: quiet });
  await gateway.start();
  assert.equal((await readFile(lock, 'utf8')).trim(), String(process.pid));
  assert.equal((await stat(lock)).mode & 0o077, 0, 'the lock file is owner-only');
  await gateway.stop();
  await assert.rejects(stat(lock), { code: 'ENOENT' }, 'stop removes the lock');
});
