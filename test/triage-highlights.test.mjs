// Triage highlights (2026-12-09): a device's IP and open sessions, a user's last sign-ins, devices
// and failures; and the "last hour" network hunt with its own window.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { highlights, openSessions, shortTime, TRIAGE_PLAN } from '../services/gateway/src/triage.mjs';
import { huntHours } from '../services/gateway/src/hunt.mjs';
import { loadHuntFiles, parseSplunkFile, parseSearchFile, validateHunt } from '../services/gateway/src/hunt-files.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'h'.repeat(40);

const section = (id, columns, rows) => ({ id, result: { columns, rows: rows.map((cells) => ({ cells })) } });
const SESSION_COLUMNS = [{ label: 'Time' }, { label: 'User', type: 'user' }, { label: 'Source', type: 'ip' }, { label: 'Event' }, { label: 'Type' }];

test('open sessions: the last event per user decides; a sign-out in the same second comes after', () => {
  const rows = [
    { time: '2026-12-09T10:00:00Z', user: 'ana', event: 'PAM: Login session opened.' },
    { time: '2026-12-09T10:05:00Z', user: 'ana', event: 'PAM: Login session closed.' },
    { time: '2026-12-09T11:00:00Z', user: 'bob', event: 'Windows Logon Success', source: '10.0.0.9' },
    { time: '2026-12-09T11:30:00Z', user: 'cid', event: 'session closed' },
    { time: '2026-12-09T11:30:00Z', user: 'cid', event: 'session opened' },
    { time: '2026-12-09T12:00:00Z', user: 'dan', event: 'Windows Logon Failure 4625' },
    { time: '2026-12-09T12:10:00Z', user: 'eve', event: 'Windows User Logoff 4634' },
  ];
  const { open, events, signOuts } = openSessions(rows);
  assert.deepEqual(open.map((row) => row.user), ['bob'], 'ana signed out, cid signed out in the same second, dan failed, eve only signed out');
  assert.equal(events, 6, 'the failed sign-in is not a session event');
  assert.equal(signOuts, true);
  assert.equal(openSessions(rows.slice(2, 3)).signOuts, false);
});

test('device highlights: its IP from the inventory, else from its connections; open sessions', () => {
  const device = section('host.device', [{ label: 'Host', type: 'host' }, { label: 'Address', type: 'ip' }], [['WS-1', '10.0.0.5, 127.0.0.1']]);
  const sessions = section('host.sessions', SESSION_COLUMNS, [
    ['2026-12-09T08:00:00Z', 'ana', '10.0.0.7', 'session opened', '10'],
    ['2026-12-09T09:00:00Z', 'bob', '127.0.0.1', 'session opened', '2'],
    ['2026-12-09T09:30:00Z', 'cid', '', 'session opened', '2'],
    ['2026-12-09T09:40:00Z', 'cid', '', 'session closed', '2'],
  ]);
  const out = highlights('host', [device, sessions]);
  assert.deepEqual(out.find((item) => item.key === 'address').values, ['10.0.0.5'], 'loopback is not the device address');
  const open = out.find((item) => item.key === 'sessions');
  assert.equal(open.title, 'Open sessions (2)');
  assert.deepEqual(open.values, ['bob since 12-09 09:00 (local)', 'ana since 12-09 08:00 from 10.0.0.7'], 'newest first; a loopback source reads as local');

  // No inventory: the most frequent source of the device's own connections, said as such.
  const connections = section('host.connections', [{ label: 'Time' }, { label: 'Source', type: 'ip' }, { label: 'Destination', type: 'ip' }],
    [['t1', '10.0.0.8', '8.8.8.8'], ['t2', '10.0.0.8', '1.1.1.1'], ['t3', '10.0.0.9', '1.1.1.1']]);
  assert.deepEqual(highlights('host', [connections]).find((item) => item.key === 'address').values, ['10.0.0.8, 10.0.0.9 (source of its connections)']);

  // Sign-ins without any sign-out event in the SIEM: said, because the sessions may have ended.
  const onlyOpens = section('host.sessions', SESSION_COLUMNS, [['2026-12-09T08:00:00Z', 'ana', '', 'session opened', '']]);
  assert.match(highlights('host', [onlyOpens])[0].values.at(-1), /no sign-out events/);
  const none = section('host.sessions', SESSION_COLUMNS, []);
  assert.deepEqual(highlights('host', [none])[0].values, ['no sign-in in the window']);
});

test('user highlights: last sign-ins, other devices beside the alert\'s, failures, addresses', () => {
  const logons = section('user.logons', [{ label: 'Time' }, { label: 'Host', type: 'host' }, { label: 'Source', type: 'ip' }, { label: 'Result' }, { label: 'Type' }], [
    ['2026-12-09T07:00:00Z', 'WS-1', '10.0.0.5', 'success', '2'],
    ['2026-12-09T09:00:00Z', 'SRV-2', '10.0.0.6', 'success', '10'],
    ['2026-12-09T08:00:00Z', 'WS-3', '', 'PAM: Login session opened.', ''],
    ['2026-12-09T06:00:00Z', 'WS-1', '203.0.113.9', 'failure', '3'],
    ['2026-12-09T06:01:00Z', 'WS-1', '203.0.113.10', 'sshd: authentication failed', ''],
  ]);
  const hosts = section('user.hosts', [{ label: 'Host', type: 'host' }, { label: 'Events' }], [['WS-1', '3'], ['SRV-2', '1'], ['WS-3', '1'], ['LAPTOP-4', '1']]);
  const out = highlights('user', [logons, hosts], { alertHosts: ['ws-1'] });
  const by = Object.fromEntries(out.map((item) => [item.key, item.values]));
  assert.deepEqual(by.signins, ['12-09 09:00 on SRV-2 from 10.0.0.6', '12-09 08:00 on WS-3', '12-09 07:00 on WS-1 from 10.0.0.5']);
  assert.deepEqual(by.devices, ['3 other devices: SRV-2, WS-3, LAPTOP-4'], 'the alert\'s own device is not "other"');
  assert.deepEqual(by.failures, ['2 from 2 addresses, last 12-09 06:01']);
  assert.deepEqual(by.addresses, ['2: 10.0.0.6, 10.0.0.5'], 'newest first');
  // Without an alert host: every device counts.
  assert.deepEqual(Object.fromEntries(highlights('user', [logons, hosts]).map((item) => [item.key, item.values])).devices, ['4 devices: WS-1, SRV-2, WS-3, LAPTOP-4']);
  assert.deepEqual(highlights('ip', [logons]), [], 'highlights are for devices and users');
  assert.equal(shortTime('1765276800'), '12-09 10:40', 'epoch seconds (Splunk aggregations) read as a time');
});

test('triage runs the sessions hunt for a device', () => {
  assert.deepEqual(TRIAGE_PLAN.host.slice(0, 2), ['host.device', 'host.sessions']);
});

test('hunt files: "hours" narrows the window, never widens it, and is validated', () => {
  assert.equal(huntHours(1, 24), 1);
  assert.equal(huntHours(48, 24), 24, 'a hunt never searches past the gateway window');
  assert.equal(huntHours(undefined, 24), 24);
  const spl = (hours) => `# id: x\n# title: X\n# tactics: discovery\n# hours: ${hours}\n# columns: host:host Host\nindex=main`;
  assert.equal(validateHunt(parseSplunkFile(spl(1)), 'splunk').hours, 1);
  for (const bad of ['0', '1.5', '721', 'one']) assert.throws(() => validateHunt(parseSplunkFile(spl(bad)), 'splunk'), /hours/);
  const json = { id: 'y', title: 'Y', tactics: ['discovery'], hours: 2, columns: [{ field: 'host.name', label: 'Host' }], query: { match_all: {} } };
  assert.equal(validateHunt(parseSearchFile(JSON.stringify(json)), 'elastic').hours, 2);

  const { hunts, problems } = loadHuntFiles([{ dir: path.join(ROOT, 'hunts'), origin: 'built-in' }]);
  assert.deepEqual(problems, []);
  for (const id of ['soc.recent-connections', 'host.sessions']) {
    assert.deepEqual(Object.keys(hunts.get(id).platforms).sort(), ['elastic', 'sentinel', 'splunk', 'wazuh'], `${id} ships for every SIEM`);
  }
  assert.equal(hunts.get('soc.recent-connections').hours, 1);
  for (const hunt of Object.values(hunts.get('soc.recent-connections').platforms)) assert.equal(hunt.hours, 1, `${hunt.file} searches the last hour`);
});

async function gateway(t, env = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-th-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HUNT_FIXTURES: 'true', SIEMXR_FIXTURES: 'true', ...env(dataDir) });
  const gw = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { info() {}, warn() {}, error() {} } });
  const { port } = await gw.start();
  const base = `http://127.0.0.1:${port}`;
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  t.after(async () => { await gw.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const call = async (method, url, body) => {
    const res = await fetch(`${base}${url}`, { method, headers: { cookie, origin: base, 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json() };
  };
  for (let i = 0; i < 40; i++) { const { body } = await call('GET', '/api/alerts'); if (body.alerts?.length) break; await new Promise((r) => setTimeout(r, 25)); }
  return { call };
}

test('the last-hour network hunt: listed under Network, searches one hour, one row per conversation', async (t) => {
  const { call } = await gateway(t, () => ({ SIEMXR_HUNT_HOURS: '24' }));
  const { body: info } = await call('GET', '/api/hunt');
  const listed = info.standard.find((search) => search.id === 'soc.recent-connections');
  assert.ok(listed && listed.available, 'offered in Hunt mode');
  assert.equal(listed.label, 'Network communications (last hour)');
  const { status, body } = await call('POST', '/api/hunt', { id: 'soc.recent-connections' });
  assert.equal(status, 200);
  assert.equal(body.window.hours, 1, 'its own window, not the gateway\'s 24 h');
  assert.ok(body.rows.length > 0, 'the lab telemetry has connections in the last hour');
  const labels = body.columns.map((column) => column.label);
  for (const label of ['Host', 'Source', 'Destination', 'Port', 'Connections', 'Last']) assert.ok(labels.includes(label), label);
  // Every row is inside the hour.
  const last = labels.indexOf('Last');
  for (const row of body.rows) assert.ok(Date.now() - Date.parse(row.cells[last]) <= 3600_000 + 5000, row.cells[last]);
  // A hunt beside it keeps the gateway window.
  assert.equal((await call('POST', '/api/hunt', { id: 'soc.external-connections' })).body.window.hours, 24);
});

test('alert triage: the device shows its IP and sessions, the user its sign-ins and devices', async (t) => {
  const { call } = await gateway(t, () => ({}));
  const { body: { alerts } } = await call('GET', '/api/alerts');
  const alert = alerts.find((a) => a.entities.some((e) => e.type === 'host' && e.value === 'WS-FIN-07') && a.entities.some((e) => e.type === 'user'));
  assert.ok(alert, 'a fixture alert on WS-FIN-07 with a user');
  const { status, body } = await call('POST', '/api/triage', { alertId: alert.id });
  assert.equal(status, 200);
  const host = body.indicators.find((one) => one.subject.type === 'host');
  assert.ok(host.hunts.some((hunt) => hunt.id === 'host.sessions'));
  const by = Object.fromEntries(host.highlights.map((item) => [item.key, item]));
  assert.deepEqual(by.address.values, ['10.20.4.37']);
  assert.ok(by.sessions, 'open sessions are listed');
  const user = body.indicators.find((one) => one.subject.type === 'user');
  assert.ok(user.highlights.some((item) => item.key === 'signins'), 'the user\'s last sign-ins');
  assert.ok(user.highlights.some((item) => item.key === 'devices'), 'the user\'s devices');
});

test('panel: triage highlights are drawn first and nothing leaves the panel', async () => {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js');
  const texts = [];
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 12 }) : prop === 'fillText' ? (text, x, y) => texts.push({ text: String(text), y }) : prop in target ? target[prop] : () => {}),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  const p = Object.create(HuntPanel.prototype);
  const highlightsOf = [
    { key: 'address', title: 'Device IP', values: ['10.0.0.5'] },
    { key: 'sessions', title: 'Open sessions (5)', values: ['ana since 12-09 08:00 from 10.0.0.7', 'bob since 12-09 09:00 (local)', 'cid since 12-09 09:30', 'dan since 12-09 09:40', '+1 more'] },
  ];
  const facts = Array.from({ length: 6 }, (_, i) => ({ key: 'ip', title: `Fact ${i}`, values: ['x'] }));
  const result = { provenance: [], ran: 4, indicators: ['host', 'user', 'ip'].map((type) => ({ subject: { type, value: `${type}-1` }, highlights: highlightsOf, facts, hunts: [{ id: 'host.device', label: 'Device profile', ok: true, count: 1 }] })) };
  Object.assign(p, { ctx, regions: [], texture: { dispose() {} }, view: { kind: 'triage', title: 'Triage', result, offset: 0 }, cw: 1024, canvas: { width: 1024 }, mesh: { scale: { x: 1 } } });
  p.draw();
  const y = (text) => texts.find((entry) => entry.text === text)?.y;
  assert.ok(y('DEVICE IP') < y('OPEN SESSIONS (5)') && y('OPEN SESSIONS (5)') < y('FACT 0'), 'highlights before facts');
  assert.ok(texts.every((entry) => entry.y <= 1152), 'nothing drawn below the panel');
  assert.ok(p.regions.every((r) => r.y + r.h <= 1152 + 1));
  assert.ok(texts.some((entry) => entry.text === '1–2 of 3'), 'two indicators a page');
});
