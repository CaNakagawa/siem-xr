// Phase 1 acceptance checks (docs/SECURITY.md): the V1 profile, credential leaks, no
// third-party requests, alert-text masking, idle sign-out and the shared pairing limit.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { buildConnectors, createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { SECRET_NAMES } from '../services/gateway/src/secrets.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { maskAlert, maskText } from '../packages/schema/index.mjs';
import { createGuide, GUIDE_STEPS } from '../apps/xr/src/firstrun.js';
import { BUTTONS, menuRows } from '../apps/xr/src/scene/menu.js';

const run = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'a'.repeat(40);
// A marker value per secret: long, unique, and easy to search for.
const marker = (name) => `LEAKCHECK_${name}_${'x'.repeat(12)}`;
const MARKERS = Object.fromEntries(SECRET_NAMES.map((name) => [name, name === 'SIEMXR_ADMIN_TOKEN' ? `${marker(name)}${'a'.repeat(8)}` : marker(name)]));
const quiet = () => { const lines = []; const put = (...args) => lines.push(args.join(' ')); return { lines, log: { info: put, warn: put, error: put } }; };

async function gatewayWith(t, env, { connectors, log = quiet().log } = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-phase1-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const gateway = await createGateway(config, { connectors: connectors || [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const admin = (method, pathname, body) => fetch(`${base}${pathname}`, {
    method, headers: { authorization: `Bearer ${config.adminToken}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body && JSON.stringify(body),
  });
  const pair = async (extra = {}) => {
    const { code } = await (await admin('POST', '/api/admin/pairings', { name: 'quest3', ...extra })).json();
    const response = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
    assert.equal(response.status, 201);
    return response.headers.get('set-cookie').split(';')[0];
  };
  return { gateway, config, base, admin, pair, dataDir };
}

// ---- V1 profile ------------------------------------------------------------------------------

test('V1 is the default profile: no AI provider, no reputation service, voice off', async (t) => {
  const env = { SIEMXR_ADMIN_TOKEN: ADMIN, ANTHROPIC_API_KEY: 'k', SIEMXR_ABUSEIPDB_KEY: 'k', SIEMXR_VIRUSTOTAL_KEY: 'k' };
  const v1 = loadConfig(env);
  assert.equal(v1.profile, 'v1');
  assert.deepEqual(v1.ai, {});
  assert.equal(v1.hunt.abuseipdbKey, '');
  assert.equal(v1.hunt.virustotalKey, '');
  assert.deepEqual(v1.profileOff, ['AI assistant', 'external reputation']);
  const lab = loadConfig({ ...env, SIEMXR_PROFILE: 'lab' });
  assert.equal(lab.ai.ANTHROPIC_API_KEY, 'k');
  assert.equal(lab.hunt.abuseipdbKey, 'k');
  assert.throws(() => loadConfig({ ...env, SIEMXR_PROFILE: 'cloud' }), /SIEMXR_PROFILE must be v1 or lab/);

  const { base, pair } = await gatewayWith(t, { SIEMXR_AI_CUSTOM_URL: 'http://127.0.0.1:9/v1', SIEMXR_AI_CUSTOM_KEY: 'k', SIEMXR_AI_CUSTOM_MODEL: 'm' });
  const cookie = await pair();
  const me = await (await fetch(`${base}/api/me`, { headers: { cookie } })).json();
  assert.deepEqual(me.features, { profile: 'v1', ai: false, voice: false, desktop: false, shell: false, reputation: false, lead: false, training: true, playbooks: true });
  assert.equal(me.idleMinutes, 30);
  assert.equal((await (await fetch(`${base}/api/ai`, { headers: { cookie } })).json()).enabled, false);
});

test('the palm menu shows only what the headset may use, in a basic and an advanced page', () => {
  const actions = (rows) => rows.flat().map(([action]) => action);
  const v1 = { ai: false, voice: false, desktop: false, shell: false };
  const basic = actions(menuRows('basic', v1));
  const advanced = actions(menuRows('advanced', v1));
  for (const hidden of ['ai', 'voice:toggle', 'desktop', 'shell', 'keyboard', 'guide:skip']) assert.ok(!basic.includes(hidden) && !advanced.includes(hidden), hidden);
  assert.ok(basic.includes('hunt') && basic.includes('cases') && basic.includes('undo'));
  assert.equal(basic.at(-1), 'menu:advanced');
  assert.equal(advanced.at(-1), 'menu:basic');
  assert.ok(menuRows('basic', v1).every((row) => row.length <= 3));
  // Granted remote desktop brings the keyboard with it; the guide adds its skip button.
  const granted = actions(menuRows('basic', { ...v1, desktop: true, guide: true }));
  assert.ok(granted.includes('desktop') && granted.includes('keyboard') && granted.includes('guide:skip') && !granted.includes('shell'));
  // An older gateway sends no features: every button except the guide's, as before.
  assert.equal(actions([...menuRows('basic'), ...menuRows('advanced')]).filter((action) => action && !action.startsWith('menu:')).length, BUTTONS.filter(([action, , , , feature]) => action && feature !== 'guide').length);
  // Exit room: on both pages, only inside the immersive session, last so it is easy to find.
  assert.ok(!basic.includes('xr:exit') && !advanced.includes('xr:exit'), 'not offered outside immersion');
  for (const page of ['basic', 'advanced']) assert.equal(actions(menuRows(page, v1, { immersive: true })).at(-1), 'xr:exit', page);
});

test('first-run guide: three steps in order, once per device, skippable', () => {
  const store = new Map();
  const storage = { getItem: (key) => store.get(key) ?? null, setItem: (key, value) => store.set(key, value) };
  const shown = [];
  let finished = null;
  const guide = createGuide({ storage, show: (text) => shown.push(text), done: (skipped) => { finished = skipped; } });
  assert.equal(guide.start(), true);
  assert.equal(guide.notify('hunt'), false); // out of order: still waiting for a selection
  assert.equal(guide.notify('select'), true);
  assert.equal(guide.notify('hunt'), true);
  assert.equal(guide.notify('status'), true);
  assert.equal(guide.active, false);
  assert.equal(finished, false);
  assert.equal(shown.length, GUIDE_STEPS.length + 1);
  assert.equal(createGuide({ storage, show() {} }).start(), false); // not again on this device

  const fresh = createGuide({ storage: null, show() {}, done: (skipped) => { finished = skipped; } });
  fresh.start();
  fresh.skip();
  assert.equal(fresh.active, false);
  assert.equal(finished, true);
});

// ---- Credential leaks ------------------------------------------------------------------------

test('no credential reaches the headset, the stream, the audit, the state or the log', async (t) => {
  const { lines, log } = quiet();
  const env = {
    ...MARKERS,
    SIEMXR_PROFILE: 'lab', // every feature on, so every secret is in use
    SIEMXR_SHELL: '1',
    SIEMXR_REAL_DATA_ONLY: 'false',
    // Unreachable sources: the connection errors travel to the headset in /api/sources.
    SPLUNK_URL: 'https://127.0.0.1:9', SPLUNK_USERNAME: 'reader',
    ELASTIC_URL: 'https://127.0.0.1:9', WAZUH_URL: 'https://127.0.0.1:9', WAZUH_USERNAME: 'reader',
    EDR_LAB_URL: 'https://127.0.0.1:9',
    SIEMXR_AI_CUSTOM_URL: 'http://127.0.0.1:9/v1', SIEMXR_AI_CUSTOM_MODEL: 'm',
  };
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, ...env });
  const { base, pair, dataDir, admin } = await gatewayWith(t, env, { connectors: buildConnectors(config), log });
  const cookie = await pair({ desktop: true, shell: true, role: 'lead' });
  const headers = { cookie, 'x-siemxr-request': '1', 'content-type': 'application/json' };
  const bodies = [];
  const keep = async (response) => { bodies.push(await response.text()); return response; };

  for (const pathname of ['/api/health', '/api/me', '/api/alerts', '/api/graph', '/api/sources', '/api/hunt', '/api/ai', '/api/layout', '/api/presence', '/api/cases', '/api/desktop', '/api/shell']) {
    await keep(await fetch(`${base}${pathname}`, { headers }));
  }
  await keep(await admin('GET', '/api/admin/devices'));
  // A hunt against the unreachable sources, an AI question, a case and its report.
  const { standard } = JSON.parse(bodies[5]);
  await keep(await fetch(`${base}/api/hunt`, { method: 'POST', headers, body: JSON.stringify({ id: standard[0].id }) }));
  await keep(await fetch(`${base}/api/hunt/pivots?type=ip&value=203.0.113.7`, { headers }));
  await keep(await fetch(`${base}/api/hunt`, { method: 'POST', headers, body: JSON.stringify({ id: 'ip-reputation', type: 'ip', value: '203.0.113.7' }) }));
  await keep(await fetch(`${base}/api/ai`, { method: 'POST', headers, body: JSON.stringify({ provider: 'custom', question: 'hello' }) }));
  await keep(await fetch(`${base}/api/cases`, { method: 'POST', headers, body: JSON.stringify({ title: 'leak check' }) }));
  const caseId = JSON.parse(bodies.at(-1)).case.id;
  await keep(await fetch(`${base}/api/cases/${caseId}/report`, { headers }));
  await keep(await fetch(`${base}/api/cases/${caseId}/report`, { method: 'POST', headers, body: '{}' }));

  // The first chunk of the live stream.
  const stream = await fetch(`${base}/api/stream`, { headers });
  const reader = stream.body.getReader();
  bodies.push(new TextDecoder().decode((await reader.read()).value));
  await reader.cancel();

  const files = [];
  const walk = async (dir) => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full); else files.push(await readFile(full, 'utf8'));
    }
  };
  await walk(dataDir);
  assert.ok(files.length >= 2, 'the audit and the state were written');

  const everything = [...bodies, ...files, ...lines].join('\n');
  for (const [name, value] of Object.entries(MARKERS)) assert.ok(!everything.includes(value), `${name} leaked`);
  assert.ok(!everything.includes('LEAKCHECK_'), 'no marker fragment either');
});

test('the installer carries no .env, no data/ and no secret value', { skip: process.platform === 'win32' }, async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-pkg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(path.join(dir, 'scripts'));
  await cp(path.join(ROOT, 'scripts/package.sh'), path.join(dir, 'scripts/package.sh'));
  await writeFile(path.join(dir, 'LICENSE'), 'test licence\n');
  await writeFile(path.join(dir, 'README.md'), '# test\n');
  await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'siem-xr', version: '0.0.0-test' }));
  await writeFile(path.join(dir, '.env'), Object.entries(MARKERS).map(([name, value]) => `${name}=${value}`).join('\n'));
  await writeFile(path.join(dir, '.env.example'), 'SIEMXR_PORT=8780\n');
  await mkdir(path.join(dir, 'data'));
  await writeFile(path.join(dir, 'data/state.json'), JSON.stringify(MARKERS));
  await run('bash', ['scripts/package.sh'], { cwd: dir, env: { ...process.env, GIT_CEILING_DIRECTORIES: os.tmpdir() } });
  const installer = await readFile(path.join(dir, 'dist/siem-xr-0.0.0-test-installer.sh'), 'utf8');
  const archive = Buffer.from(installer.split('__SIEMXR_ARCHIVE_BELOW__\n')[1], 'base64');
  await writeFile(path.join(dir, 'archive.tgz'), archive);
  const { stdout: list } = await run('tar', ['-tzf', path.join(dir, 'archive.tgz')]);
  assert.ok(!/(^|\/)\.env$/m.test(list) && !/(^|\/)data\//m.test(list), list);
  const { stdout: content } = await run('tar', ['-xzOf', path.join(dir, 'archive.tgz')], { maxBuffer: 64 * 1024 * 1024 });
  assert.ok(!(installer + content).includes('LEAKCHECK_'));
});

// ---- No third-party requests -----------------------------------------------------------------

test('V1: the gateway sends requests only to the SIEMs it was given', async (t) => {
  // Every outgoing request goes through packages/connectors/lib/http.mjs, which uses node:https
  // and node:http. Record the hosts asked for, and refuse the connection.
  const http = await import('node:http');
  const https = await import('node:https');
  const { syncBuiltinESMExports } = await import('node:module');
  const hosts = [];
  const originals = { http: http.default.request, https: https.default.request };
  const record = (original) => function patched(...args) {
    const target = args.find((arg) => typeof arg === 'string' || arg instanceof URL || (arg && typeof arg === 'object' && (arg.hostname || arg.host)));
    const host = typeof target === 'string' || target instanceof URL ? new URL(target).hostname : (target.hostname || target.host || '').replace(/:\d+$/, '');
    hosts.push(host);
    return original.apply(this, args);
  };
  http.default.request = record(originals.http);
  https.default.request = record(originals.https);
  syncBuiltinESMExports();
  t.after(() => { http.default.request = originals.http; https.default.request = originals.https; syncBuiltinESMExports(); });

  const siem = new Set(['splunk.invalid', 'elastic.invalid', 'wazuh.invalid']);
  const env = {
    SIEMXR_REAL_DATA_ONLY: 'false',
    SPLUNK_URL: 'https://splunk.invalid:8089', SPLUNK_TOKEN: 't',
    ELASTIC_URL: 'https://elastic.invalid:9200', ELASTIC_API_KEY: 'k',
    WAZUH_URL: 'https://wazuh.invalid:9200', WAZUH_USERNAME: 'u', WAZUH_PASSWORD: 'p',
    // Keys for every third-party service: the V1 profile must ignore them all.
    ANTHROPIC_API_KEY: 'k', OPENAI_API_KEY: 'k', DEEPSEEK_API_KEY: 'k', SIEMXR_ABUSEIPDB_KEY: 'k', SIEMXR_VIRUSTOTAL_KEY: 'k',
  };
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, ...env });
  const { base, pair } = await gatewayWith(t, env, { connectors: buildConnectors(config) });
  const cookie = await pair();
  const headers = { cookie, 'x-siemxr-request': '1', 'content-type': 'application/json' };
  const { standard } = await (await fetch(`${base}/api/hunt`, { headers })).json();
  for (const search of standard.slice(0, 4)) await fetch(`${base}/api/hunt`, { method: 'POST', headers, body: JSON.stringify({ id: search.id }) });
  const pivots = await (await fetch(`${base}/api/hunt/pivots?type=ip&value=203.0.113.7`, { headers })).json();
  for (const pivot of (pivots.pivots || pivots.hunts || []).slice(0, 12)) await fetch(`${base}/api/hunt`, { method: 'POST', headers, body: JSON.stringify({ id: pivot.id, type: 'ip', value: '203.0.113.7' }) });
  await fetch(`${base}/api/ai`, { method: 'POST', headers, body: JSON.stringify({ provider: 'anthropic', question: 'hello' }) });

  const outside = hosts.filter((host) => !siem.has(host) && host !== '127.0.0.1' && host !== 'localhost');
  assert.ok(hosts.some((host) => siem.has(host)), 'the SIEMs were asked');
  assert.deepEqual([...new Set(outside)], []);
});

// ---- Masking, idle sign-out, pairing limit ---------------------------------------------------

test('user names are masked in alert titles and descriptions too', async (t) => {
  const alert = { title: 'Failed logon for CORP\\ana.silva', description: 'ana.silva failed 5 times; banana.silva is someone else.', entities: [{ type: 'user', value: 'CORP\\ana.silva' }, { type: 'host', value: 'ws1' }] };
  const masked = maskAlert(alert, 'salt');
  assert.ok(!masked.title.includes('ana.silva') && masked.title.startsWith('Failed logon for CORP\\an***#'));
  assert.match(masked.description, /^an\*\*\*#[0-9a-f]{4} failed 5 times; banana\.silva is someone else\.$/);
  assert.equal(maskText('no users here', [], 's'), 'no users here');
  assert.equal(maskText(null, ['ana'], 's'), null);

  const { base, pair } = await gatewayWith(t, {});
  const cookie = await pair();
  const { alerts } = await (await fetch(`${base}/api/alerts?limit=1000`, { headers: { cookie } })).json();
  for (const item of alerts) {
    for (const user of item.entities.filter((entity) => entity.type === 'user')) assert.match(user.value, /\*\*\*#/);
  }
  const raw = JSON.parse(await readFile(path.join(ROOT, 'fixtures/alerts.json'), 'utf8'));
  const names = (raw.alerts || raw).flatMap((item) => (item.entities || []).filter((entity) => entity.type === 'user').map((entity) => String(entity.value).replace(/^.*\\/, '')));
  const text = alerts.map((item) => `${item.title} ${item.description || ''}`).join('\n');
  for (const name of new Set(names)) if (name.length >= 3) assert.ok(!new RegExp(`(?<![\\w.@-])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w@-])`, 'i').test(text), name);
});

test('a session ends after SIEMXR_IDLE_MINUTES without a request', async (t) => {
  const { base, pair, gateway, dataDir } = await gatewayWith(t, { SIEMXR_IDLE_MINUTES: '1' });
  const cookie = await pair();
  assert.equal((await fetch(`${base}/api/me`, { headers: { cookie } })).status, 200);
  // Two minutes later, without a request in between.
  const realNow = Date.now;
  Date.now = () => realNow() + 2 * 60_000;
  t.after(() => { Date.now = realNow; });
  const response = await fetch(`${base}/api/me`, { headers: { cookie } });
  assert.equal(response.status, 401);
  assert.match((await response.json()).message, /1 minutes without the headset/);
  Date.now = realNow;
  assert.equal((await fetch(`${base}/api/me`, { headers: { cookie } })).status, 401, 'the session is gone, not only paused');
  assert.equal(gateway.store.state.sessions.length, 0);
  assert.match(await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8'), /"session_idle"/);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_IDLE_MINUTES: '-1' }), /SIEMXR_IDLE_MINUTES/);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_IDLE_MINUTES: '0' }).idleMinutes, 0);
});

test('pairing pauses for every address after 30 wrong codes in 10 minutes', async (t) => {
  const { base } = await gatewayWith(t, {});
  const { request } = await import('node:http');
  const { port } = new URL(base);
  // Linux answers on the whole 127.0.0.0/8 range: each localAddress is a different client address.
  const attempt = (from) => new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path: '/api/pair', method: 'POST', localAddress: from, headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' } }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end('{"code":"00000000"}');
  });
  const statuses = [];
  for (const last of [2, 3, 4]) for (let i = 0; i < 10; i += 1) statuses.push(await attempt(`127.0.0.${last}`));
  assert.ok(statuses.every((status) => status === 401), 'ten wrong codes from each of three addresses are refused one by one');
  assert.equal(await attempt('127.0.0.5'), 429, 'a fresh address is paused too');
});

test('feature gate: refuses what the gateway did not allow, and keeps older gateways working', async () => {
  const { createFeatureGate, GATED_ACTIONS } = await import('../apps/xr/src/features.js');
  const seen = [];
  const menu = { setFeatures: (value) => seen.push(value) };
  const guide = { active: false };
  const toolbar = { desktop: { hidden: false }, shell: { hidden: false } };
  const gate = createFeatureGate({ fetchMe: async () => ({ features: { ai: false, voice: false, desktop: true, shell: false } }), menu, guide, toolbar });
  assert.equal(gate.allows('ai'), true, 'before /api/me answers nothing is refused');
  await gate.load();
  assert.deepEqual(Object.keys(GATED_ACTIONS), ['ai', 'voice:toggle', 'desktop', 'shell']);
  assert.equal(gate.allows('ai'), false);
  assert.equal(gate.allows('voice:toggle'), false);
  assert.equal(gate.allows('desktop'), true);
  assert.equal(gate.allows('hunt'), true);
  assert.equal(toolbar.desktop.hidden, false);
  assert.equal(toolbar.shell.hidden, true);
  guide.active = true;
  gate.apply();
  assert.equal(seen.at(-1).guide, true);

  const old = createFeatureGate({ fetchMe: async () => ({ device: {} }), menu, guide: { active: false } });
  assert.equal(await old.load(), null);
  assert.equal(old.allows('ai'), true);
  const offline = createFeatureGate({ fetchMe: async () => { throw new Error('offline'); }, menu, guide: { active: false } });
  assert.equal(await offline.load(), null);
});
