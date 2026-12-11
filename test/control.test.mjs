// Desktop control app (services/control): lifecycle, the local page's access rules, settings,
// write-only credentials, the reputation acknowledgement and the source test.
// Uses a fake systemd-creds, a temporary data folder and a free loopback port; never the owner's.

import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createControlServer } from '../services/control/server.mjs';
import { createCredentials } from '../services/control/credentials.mjs';
import { createLifecycle } from '../services/control/lifecycle.mjs';
import { probe } from '../services/control/probe.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { readSettings } from '../services/gateway/src/settings.mjs';

const ADMIN = 'k'.repeat(40);
// systemd-creds stand-in: "encrypts" by reversing base64, enough to check the round trip.
const fakeCreds = (args, input) => {
  if (args[0] === 'encrypt') { writeFileSync(args[3], Buffer.from(input).toString('base64').split('').reverse().join(''), { mode: 0o600 }); return Buffer.alloc(0); }
  if (args[0] === 'decrypt') return Buffer.from(readFileSync(args[2], 'utf8').split('').reverse().join(''), 'base64');
  throw new Error('unexpected');
};
const freePort = () => new Promise((resolve) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

async function setup(t, extra = {}, more = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-control-'));
  const env = {
    PATH: process.env.PATH, HOME: dir, SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_HOST: '127.0.0.1', SIEMXR_PORT: String(await freePort()),
    SIEMXR_DATA_DIR: path.join(dir, 'data'), SIEMXR_CREDENTIALS_DIR: path.join(dir, 'creds'), SIEMXR_SETTINGS_FILE: path.join(dir, 'conf', 'settings.env'),
    ...extra, // no SIEM source: the gateway runs on its 3 example alerts
  };
  const options = { baseEnv: env, lifecycleOptions: { service: () => false }, credentialsOptions: { run: fakeCreds }, ownerOptions: { lookup: () => null }, ...more };
  const control = createControlServer(options);
  const { port, url } = await control.listen(0);
  t.after(async () => { try { await control.lifecycle.stop(); } catch { /* not running */ } await control.close(); await rm(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  let cookie = '';
  const call = (method, pathname, body, headers = {}) => fetch(`${base}${pathname}`, {
    method, headers: { 'x-siemxr-control': '1', ...(cookie ? { cookie } : {}), ...(body ? { 'content-type': 'application/json' } : {}), ...headers }, body: body && JSON.stringify(body),
  });
  const login = async () => {
    const response = await call('POST', '/api/session', { launch: new URL(url).hash.split('=')[1] });
    assert.equal(response.status, 200);
    cookie = response.headers.get('set-cookie').split(';')[0];
    assert.match(response.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  };
  return { dir, env, control, base, url, call, login, port, setCookie: (value) => { cookie = value; } };
}

test('the launch link works once; the API needs the cookie, the header and the exact Host', async (t) => {
  const { url, call, login, base } = await setup(t);
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/#launch=[\w-]{40,}$/, 'the token is in the fragment, never in a request line');
  assert.equal((await call('GET', '/api/state')).status, 401);
  await login();
  assert.equal((await call('POST', '/api/session', { launch: new URL(url).hash.split('=')[1] })).status, 401, 'one use');
  assert.equal((await call('GET', '/api/state')).status, 200);
  assert.equal((await call('GET', '/api/state', null, { 'x-siemxr-control': '' })).status, 403);
  assert.equal((await call('GET', '/api/state', null, { origin: 'http://evil.test' })).status, 403);
  // DNS rebinding: a page on another name that resolves to 127.0.0.1 sends its own Host.
  const rebound = await new Promise((resolve) => {
    import('node:http').then(({ request }) => {
      const r = request(`${base}/api/state`, { headers: { host: 'attacker.test:80', 'x-siemxr-control': '1' } }, (res) => { res.resume(); resolve(res.statusCode); });
      r.end();
    });
  });
  assert.equal(rebound, 403);
  const page = await fetch(`${base}/`);
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'; script-src 'self'/);
  assert.equal(page.headers.get('cache-control'), 'no-store');
});

test('settings: saved owner-only, secrets refused, the whole result checked before writing', async (t) => {
  const { env, call, login } = await setup(t);
  await login();
  const ok = await call('PUT', '/api/settings', { values: { WAZUH_URL: 'https://wazuh.lab.test:9200', WAZUH_USERNAME: 'siemxr' } });
  assert.equal(ok.status, 200, await ok.clone().text());
  assert.deepEqual(readSettings(env.SIEMXR_SETTINGS_FILE), { WAZUH_URL: 'https://wazuh.lab.test:9200', WAZUH_USERNAME: 'siemxr' });
  assert.equal((await call('PUT', '/api/settings', { values: { WAZUH_PASSWORD: 'x' } })).status, 400);
  const bad = await call('PUT', '/api/settings', { values: { SPLUNK_URL: 'http://splunk.lab.test:8089' } });
  assert.equal(bad.status, 400, 'plain HTTP to a non-loopback host is refused by the gateway rules');
  assert.equal(readSettings(env.SIEMXR_SETTINGS_FILE).SPLUNK_URL, undefined, 'nothing written on refusal');
  const state = await (await call('GET', '/api/state')).json();
  assert.equal(state.settings.wazuh.WAZUH_URL, 'https://wazuh.lab.test:9200');
  assert.equal(state.secrets.WAZUH_PASSWORD, 'none');
});

test('credentials are write-only: stored encrypted, reported as set, never returned', async (t) => {
  const { env, call, login } = await setup(t);
  await login();
  const secret = 'S3cret-value-for-test-only';
  assert.equal((await call('PUT', '/api/secrets/ELASTIC_API_KEY', { value: secret })).status, 200);
  const stateText = await (await call('GET', '/api/state')).text();
  assert.ok(!stateText.includes(secret), 'the state never carries the value');
  assert.equal(JSON.parse(stateText).secrets.ELASTIC_API_KEY, 'store');
  const file = path.join(env.SIEMXR_CREDENTIALS_DIR, 'ELASTIC_API_KEY.cred');
  assert.ok(existsSync(file) && !readFileSync(file, 'utf8').includes(secret));
  assert.equal((await call('PUT', '/api/secrets/NODE_OPTIONS', { value: 'x' })).status, 400, 'only gateway secret names');
  assert.equal((await call('PUT', '/api/secrets/ELASTIC_API_KEY', { value: 'a\nb' })).status, 400);
  assert.equal((await call('GET', '/api/secrets/ELASTIC_API_KEY')).status, 404, 'there is no read route');
  assert.equal((await (await call('DELETE', '/api/secrets/ELASTIC_API_KEY')).json()).removed, true);
  assert.equal(createCredentials(env, { run: fakeCreds }).status(['ELASTIC_API_KEY']).ELASTIC_API_KEY, 'none');
});

test('turning a reputation provider on needs the acknowledgement of what is sent', async (t) => {
  const { env, call, login } = await setup(t);
  await login();
  const refused = await call('PUT', '/api/settings', { values: { SIEMXR_REPUTATION: 'virustotal' } });
  assert.equal(refused.status, 400);
  assert.match((await refused.json()).message, /VirusTotal receives/);
  assert.equal((await call('PUT', '/api/settings', { values: { SIEMXR_REPUTATION: 'virustotal' }, acknowledgeReputation: true })).status, 200);
  assert.equal(readSettings(env.SIEMXR_SETTINGS_FILE).SIEMXR_REPUTATION, 'virustotal');
  assert.equal((await call('PUT', '/api/settings', { values: { SIEMXR_REPUTATION: '' } })).status, 200, 'turning off needs no acknowledgement');
  assert.equal((await call('PUT', '/api/settings', { values: { SIEMXR_REPUTATION: 'shodan' }, acknowledgeReputation: true })).status, 400);
});

test('lifecycle: start, status with sources, stop; the log never holds a pairing code', async (t) => {
  const { env, call, login, control } = await setup(t);
  await login();
  const started = await (await call('POST', '/api/gateway/start')).json();
  assert.equal(started.started, true, JSON.stringify(started));
  const state = await (await call('GET', '/api/state')).json();
  assert.equal(state.gateway.running, true);
  assert.equal(state.gateway.version, state.gateway.installedVersion);
  assert.ok(state.sources.some((source) => source.name === 'examples' && ['receiving', 'connected_no_recent_data'].includes(source.state)), JSON.stringify(state.sources));
  assert.equal((await (await call('POST', '/api/gateway/start')).json()).reason, 'already running');
  const pairing = await call('POST', '/api/pairing', { name: 'quest3', analyst: 'Ana Lima' });
  assert.equal(pairing.status, 200);
  const made = await pairing.json();
  assert.match(made.code, /^\d{8}$/);
  assert.equal(made.analyst, 'Ana Lima');
  assert.ok(Date.parse(made.expiresAt) > Date.now());
  assert.equal((await call('POST', '/api/pairing', { name: 'bad/name' })).status, 400);
  const stopped = await (await call('POST', '/api/gateway/stop')).json();
  assert.equal(stopped.stopped, true);
  assert.equal((await control.lifecycle.status()).running, false);
  assert.equal((await call('POST', '/api/pairing', {})).status, 409, 'no code while the gateway is stopped');
  const log = readFileSync(path.join(env.SIEMXR_DATA_DIR, 'gateway.log'), 'utf8');
  assert.ok(!/\b\d{3}[- ]?\d{3}\b.*code|pairing code:/i.test(log), 'no pairing code in the log');
  assert.ok(!log.includes(made.code), 'the page\'s code is not in the gateway log');
});

test('a gateway that fails at start reports the reason from its log', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-control-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH, SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: String(await freePort()), SIEMXR_DATA_DIR: path.join(dir, 'data'), SIEMXR_CREDENTIALS_DIR: path.join(dir, 'c'), SIEMXR_SETTINGS_FILE: path.join(dir, 's.env') };
  const config = loadConfig(env);
  // The child gets a setting the gateway refuses, so it exits during start.
  const lifecycle = createLifecycle(config, { env: { ...env, SIEMXR_LOOKBACK_MINUTES: '1' }, service: () => false });
  t.after(() => lifecycle.stop().catch(() => {}));
  await assert.rejects(lifecycle.start({ waitMs: 10000 }), /stopped at start[\s\S]*SIEMXR_LOOKBACK_MINUTES/);
});

test('the source test runs only that source and returns no alert content', async () => {
  const none = await probe({ source: 'elastic' }, { baseEnv: { SIEMXR_CREDENTIALS_DIR: '/nonexistent', SIEMXR_SETTINGS_FILE: '/nonexistent/s.env' } });
  assert.equal(none.state, 'not_configured');
  const refused = await probe({ source: 'elastic', settings: { ELASTIC_URL: 'https://127.0.0.1:1' }, secrets: { ELASTIC_API_KEY: 'k' } }, { baseEnv: { SIEMXR_CREDENTIALS_DIR: '/nonexistent', SIEMXR_SETTINGS_FILE: '/nonexistent/s.env' } });
  assert.equal(refused.state, 'error');
  assert.equal(refused.errorClass, 'unreachable');
  assert.ok(refused.hint);
  const kept = await probe({ source: 'elastic', settings: { ELASTIC_URL: '', ELASTIC_INDEX: '' }, secrets: { ELASTIC_API_KEY: '' } }, { baseEnv: { ELASTIC_URL: 'https://127.0.0.1:1', ELASTIC_API_KEY: 'k', SIEMXR_CREDENTIALS_DIR: '/nonexistent', SIEMXR_SETTINGS_FILE: '/nonexistent/s.env' } });
  assert.equal(kept.errorClass, 'unreachable', 'empty fields keep the address in use (from .env), as Save does');
  await assert.rejects(probe({ source: 'elastic', secrets: { SPLUNK_TOKEN: 'x' } }), /does not belong/);
  await assert.rejects(probe({ source: 'elastic', settings: { SPLUNK_URL: 'https://x' } }), /does not belong/);
});

test('a running gateway older than the app shows "connected", not a false "no recent data"', async (t) => {
  const http = await import('node:http');
  const old = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(req.url === '/api/health' ? { ok: true, version: '0.9.7' } : { devices: [], sources: [{ name: 'wazuh', ok: true, count: 500, lastRun: new Date().toISOString(), lastError: null }, { name: 'elastic', ok: false, count: 0, lastError: 'connect ECONNREFUSED 127.0.0.1:9200' }] }));
  });
  await new Promise((resolve) => old.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => old.close(resolve)));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_HOST: '127.0.0.1', SIEMXR_PORT: String(old.address().port) });
  const [wazuh, elastic] = await createLifecycle(config, { service: () => false }).sources();
  assert.equal(wazuh.state, 'connected');
  assert.match(wazuh.hint, /restart/);
  assert.equal(elastic.state, 'error');
  assert.equal(elastic.errorClass, 'unreachable', 'its error text is classified by the app');
  assert.match(elastic.hint, /did not answer/);
});

test('the source test keeps the gateway\'s real-data rules (no override)', async () => {
  const text = readFileSync(new URL('../services/control/probe.mjs', import.meta.url), 'utf8');
  assert.ok(!/SIEMXR_REAL_DATA_ONLY:\s*'false'/.test(text), 'real-data-only changes what Splunk and Elastic read');
});

test('the session cookie is named after the port: two control pages keep their own sessions', async (t) => {
  const one = await setup(t);
  const two = await setup(t);
  await one.login();
  const response = await two.call('POST', '/api/session', { launch: new URL(two.url).hash.split('=')[1] });
  const cookieTwo = response.headers.get('set-cookie').split(';')[0];
  assert.ok(cookieTwo.startsWith(`siemxr_control_${two.port}=`), cookieTwo);
  // The browser sends both cookies to both ports (cookies ignore the port): each page still finds its own.
  assert.equal((await one.call('GET', '/api/state')).status, 200, 'the second login did not end the first');
  two.setCookie(`${cookieTwo}; siemxr_control_${one.port}=wrong`);
  assert.equal((await two.call('GET', '/api/state')).status, 200);
  two.setCookie(`siemxr_control_${one.port}=${cookieTwo.split('=')[1]}`);
  assert.equal((await two.call('GET', '/api/state')).status, 401, 'a session from another port does not count');
});

test('the same account opens the page directly; another account needs the launch link', async (t) => {
  const mine = await setup(t, {}, { ownerOptions: { platform: 'linux', uid: 1000, lookup: () => 1000 } });
  const direct = await mine.call('POST', '/api/session', {});
  assert.equal(direct.status, 200);
  assert.match(direct.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  assert.equal((await mine.call('POST', '/api/session', {}, { 'x-siemxr-control': '' })).status, 403, 'a web page cannot open a session');
  assert.equal((await mine.call('POST', '/api/session', {}, { origin: 'http://evil.test' })).status, 403);
  const other = await setup(t, {}, { ownerOptions: { platform: 'linux', uid: 1000, lookup: () => 1001 } });
  const refused = await other.call('POST', '/api/session', {});
  assert.equal(refused.status, 401);
  assert.equal((await refused.json()).error, 'not_owner');
  await other.login(); // the one-time link still works
});

test('the real socket table finds this test process as the owner (Linux)', { skip: process.platform !== 'linux' }, async (t) => {
  const { call } = await setup(t, {}, { ownerOptions: {} });
  assert.equal((await call('POST', '/api/session', {})).status, 200);
});

test('peerUid reads the client end of the loopback connection from /proc/net/tcp', async () => {
  const { peerUid, sameAccount } = await import('../services/control/owner.mjs');
  const table = [
    '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode',
    '   0: 0100007F:2256 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1',
    '   1: 0100007F:2256 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 2 1',
    '   2: 0100007F:C350 0100007F:2256 01 00000000:00000000 00:00000000 00000000  1001        0 3 1',
  ].join('\n');
  assert.equal(peerUid(50000, 8790, { read: () => table }), 1001, 'the client end (port 50000 → 8790)');
  assert.equal(peerUid(50001, 8790, { read: () => table }), null);
  assert.equal(peerUid(50000, 8790, { read: () => { throw new Error('no /proc'); } }), null);
  const req = { socket: { remoteAddress: '127.0.0.1', remotePort: 50000 } };
  assert.equal(sameAccount(req, 8790, { platform: 'linux', uid: 1001, lookup: (a, b) => peerUid(a, b, { read: () => table }) }), true);
  assert.equal(sameAccount(req, 8790, { platform: 'linux', uid: 1000, lookup: (a, b) => peerUid(a, b, { read: () => table }) }), false);
  assert.equal(sameAccount(req, 8790, { platform: 'darwin', uid: 1001, lookup: () => 1001 }), false, 'Linux only');
});

test('the page never uses window.confirm (embedded browsers answer Cancel) and has the pairing button', () => {
  const app = readFileSync(new URL('../services/control/ui/app.js', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../services/control/ui/index.html', import.meta.url), 'utf8');
  const code = app.replace(/^\s*\/\/.*$/gm, '');
  assert.ok(!/\bconfirm\(|\bprompt\(|\balert\((?!s\))/.test(code), 'no native dialogs');
  assert.equal((app.match(/await ask\(/g) || []).length, 5, 'all five questions use the page dialog');
  assert.match(html, /<dialog id="ask"/);
  assert.match(html, /id="pair-make"/);
  assert.match(app, /'\/api\/pairing'/);
});

test('content settings: own folders only, index patterns, repository address checked before saving', async (t) => {
  const { dir, env, call, login } = await setup(t);
  await login();
  const save = async (values) => { const response = await call('PUT', '/api/settings', { values }); return { status: response.status, data: await response.json() }; };
  const own = path.join(dir, 'my-hunts');
  mkdirSync(own, { mode: 0o700 });
  assert.match((await save({ SIEMXR_HUNTS_DIR: 'relative/hunts' })).data.message, /absolute path/);
  assert.match((await save({ SIEMXR_HUNTS_DIR: path.join(dir, 'missing') })).data.message, /does not exist/);
  writeFileSync(path.join(dir, 'a-file'), 'x');
  assert.match((await save({ SIEMXR_PLAYBOOKS_DIR: path.join(dir, 'a-file') })).data.message, /not a folder/);
  const shared = path.join(dir, 'shared');
  mkdirSync(shared);
  chmodSync(shared, 0o777);
  assert.match((await save({ SIEMXR_HUNTS_DIR: shared })).data.message, /other accounts can change/);
  const copy = path.join(env.SIEMXR_DATA_DIR, 'content', 'hunts');
  mkdirSync(copy, { recursive: true, mode: 0o700 });
  assert.match((await save({ SIEMXR_HUNTS_DIR: copy })).data.message, /repository copy/);
  assert.equal((await save({ SIEMXR_HUNTS_DIR: own })).status, 200);
  assert.equal(readSettings(env.SIEMXR_SETTINGS_FILE).SIEMXR_HUNTS_DIR, own);

  assert.match((await save({ SIEMXR_HUNT_ELASTIC_INDEX: 'logs-*/_delete' })).data.message, /index pattern/);
  assert.equal((await save({ SIEMXR_HUNT_ELASTIC_INDEX: 'logs-*,winlogbeat-*', SIEMXR_HUNT_SPLUNK_LOGONS: 'index=auth sourcetype="win:security"' })).status, 200);
  assert.match((await save({ SIEMXR_CONTENT_REPO: 'http://git.example.org/team/content', SIEMXR_CONTENT_REF: 'v1' })).data.message, /plain HTTP/);
  assert.match((await save({ SIEMXR_CONTENT_REPO: 'https://git.example.org/team/content', SIEMXR_CONTENT_REF: '' })).data.message, /SIEMXR_CONTENT_REF/);
  assert.equal((await save({ SIEMXR_CONTENT_REPO: 'https://git.example.org/team/content', SIEMXR_CONTENT_REF: 'v1.0.0', SIEMXR_CONTENT_HUNTS_PATH: 'hunts' })).status, 200);
  assert.match((await save({ SIEMXR_CONTENT_TOKEN: 'x' })).data.message, /is a secret/, 'the token goes to the credential store only');

  const state = await (await call('GET', '/api/state')).json();
  assert.equal(state.settings.content.SIEMXR_CONTENT_HUNTS_PATH, 'hunts');
  assert.equal(state.settings.hunts.SIEMXR_HUNT_SPLUNK_LOGONS, 'index=auth sourcetype="win:security"');
  assert.deepEqual(state.sourceSecrets.content, ['SIEMXR_CONTENT_TOKEN']);
  const stopped = await call('POST', '/api/content/check');
  assert.equal(stopped.status, 409, 'the gateway reads the repository: it has to run');
  assert.equal((await call('POST', '/api/content/activate', { sha: 'nope' })).status, 400);
  assert.equal((await call('GET', '/api/content/check')).status, 405);
});
