// Fixes from the 2026-12-07 headset test: examples kept out of a live investigation, result
// provenance and empty-result reasons, triage of a device/user/indicators, and the panel views.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { condense, fitTriage, triageHuntCount, TRIAGE_PLAN } from '../services/gateway/src/triage.mjs';
import { createHunting, emptyReason } from '../services/gateway/src/hunt.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'u'.repeat(40);
const FILE = path.join(ROOT, 'fixtures/alerts.json');

async function gateway(t, { huntDelayMs = 0 } = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-hf-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HUNT_FIXTURES: 'true', SIEMXR_FIXTURES: 'true' });
  const connectors = [createFixtureConnector({ file: FILE }), createFixtureConnector({ file: FILE, limit: 3, source: 'examples' })];
  // huntDelayMs: every hunt takes real time, as against a SIEM, so concurrent requests overlap.
  const createHuntingEngine = (cfg, options) => {
    const engine = createHunting(cfg, options);
    return huntDelayMs ? { ...engine, run: async (...args) => { await new Promise((r) => setTimeout(r, huntDelayMs)); return engine.run(...args); } } : engine;
  };
  const gw = await createGateway(config, { connectors, log: { info() {}, warn() {}, error() {} }, createHuntingEngine });
  const { port } = await gw.start();
  const base = `http://127.0.0.1:${port}`;
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest', analyst: 'ana' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  t.after(async () => { await gw.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const call = async (method, url, body) => {
    const res = await fetch(`${base}${url}`, { method, headers: { cookie, origin: base, 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json() };
  };
  // Wait for the first poll of both connectors.
  for (let i = 0; i < 40; i++) { const { body } = await call('GET', '/api/alerts'); if (body.alerts?.some((a) => a.source === 'examples')) break; await new Promise((r) => setTimeout(r, 25)); }
  return { call };
}

test('Alerts with this indicator: the example alerts only in training mode', async (t) => {
  const { call } = await gateway(t);
  const { body: { alerts } } = await call('GET', '/api/alerts');
  const example = alerts.find((a) => a.source === 'examples' && a.entities.some((e) => e.type === 'host'));
  const host = example.entities.find((e) => e.type === 'host').value;
  const live = await call('POST', '/api/hunt', { id: 'alerts', type: 'host', value: host });
  assert.equal(live.status, 200);
  const ids = live.body.rows.map((row) => row.alertId);
  assert.ok(ids.length > 0, 'the live fixture alerts on that host are listed');
  assert.ok(!ids.includes(example.id), 'no example alert outside training mode');
  const training = await call('POST', '/api/hunt', { id: 'alerts', type: 'host', value: host, training: true });
  assert.ok(training.body.rows.some((row) => row.alertId === example.id));
  assert.equal(live.body.provenance[0].source, 'gateway');
});

test('every hunt result says where it came from; an empty one says what the source must collect', async (t) => {
  const { call } = await gateway(t);
  const ran = await call('POST', '/api/hunt', { id: 'host.processes', type: 'host', value: 'WS-FIN-07' });
  assert.equal(ran.status, 200);
  assert.ok(ran.body.provenance.some((p) => p.source === 'fixtures' && /processes/.test(p.search)));
  assert.ok(ran.body.window.hours > 0);
  const none = await call('POST', '/api/hunt', { id: 'host.connections', type: 'host', value: 'NO-SUCH-HOST-01' });
  assert.equal(none.body.rows.length, 0);
  assert.match(none.body.empty, /not proof/);
  assert.match(none.body.empty, /Sysmon 3 and 22/);
  assert.match(emptyReason({ needs: ['logons'] }, ['splunk'], 24), /^splunk returned no rows in the last 24 h/);
});

test('triage: an alert\'s device, user and indicators in one request, saved in the case', async (t) => {
  const { call } = await gateway(t);
  const { body: { alerts } } = await call('GET', '/api/alerts');
  const alert = alerts.find((a) => a.source === 'fixtures' && a.techniques.includes('T1059.001'));
  const { body: created } = await call('POST', '/api/cases', { alertId: alert.id });
  const { status, body } = await call('POST', '/api/triage', { alertId: alert.id, caseId: created.case.id });
  assert.equal(status, 200);
  assert.equal(body.indicators[0].subject.type, 'host', 'the device first');
  const host = body.indicators[0];
  assert.ok(host.hunts.some((h) => h.id === 'host.device'));
  assert.ok(host.facts.length > 0, 'facts were condensed from the context hunts');
  assert.ok(host.facts.every((fact) => fact.values.every((value) => value.toLowerCase() !== host.subject.value.toLowerCase())), 'the host is not listed as a fact about itself');
  assert.ok(body.provenance.length > 0 && body.ran > 0);
  assert.ok(!host.hunts.some((h) => /virustotal|abuseipdb/.test(h.id)), 'triage never calls external services');
  const { body: { case: item } } = await call('GET', `/api/cases/${created.case.id}`);
  assert.ok(item.journal.some((entry) => entry.kind === 'context' && /^Triage of host /.test(entry.text)));

  // One indicator; the catalogue offers triage first.
  const one = await call('POST', '/api/triage', { indicators: [{ type: 'user', value: alert.entities.find((e) => e.type === 'user').value }] });
  assert.equal(one.status, 200);
  assert.equal(one.body.indicators.length, 1);
  const catalog = await call('GET', `/api/hunt/pivots?type=host&value=WS-FIN-07`);
  assert.equal(catalog.body.pivots[0].id, 'triage');

  // An example alert cannot be triaged outside training mode.
  const example = alerts.find((a) => a.source === 'examples');
  assert.equal((await call('POST', '/api/triage', { alertId: example.id })).status, 404);
  assert.equal((await call('POST', '/api/triage', {})).status, 400);
});

test('triage condenses rows into facts, most frequent first, without the subject itself', () => {
  const columns = [{ label: 'Host', type: 'host' }, { label: 'Address', type: 'ip' }, { label: 'OS' }, { label: 'User', type: 'user' }, { label: 'Last seen' }];
  const rows = [
    { cells: ['ws-1', '10.0.0.5', 'Windows', 'ana', '2026-12-07T10:00:00Z'] },
    { cells: ['WS-1', '10.0.0.5, 10.0.0.6', 'Windows', 'bob', '2026-12-07T12:00:00Z'] },
  ];
  const out = condense({ type: 'host', value: 'WS-1' }, [{ result: { columns, rows } }]);
  assert.deepEqual(out.facts.find((f) => f.key === 'ip').values, ['10.0.0.5', '10.0.0.6']);
  assert.deepEqual(out.facts.find((f) => f.key === 'os').values, ['Windows']);
  assert.ok(!out.facts.some((f) => f.key === 'host'), 'the host itself is not a fact');
  assert.equal(out.lastSeen, '2026-12-07T12:00:00Z');
  assert.ok(Object.values(TRIAGE_PLAN).flat().every((id) => !/virustotal|abuseipdb/.test(id)));
});

test('panel views: Hunt mode searches show the tactic, results show provenance, Wide widens, triage fits', async () => {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js');
  const texts = [];
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 12 }) : prop === 'fillText' ? (text) => texts.push(String(text)) : prop in target ? target[prop] : () => {}),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  const panel = (view) => { const p = Object.create(HuntPanel.prototype); Object.assign(p, { ctx, regions: [], texture: { dispose() {} }, view, cw: 1024, canvas: { width: 1024 }, mesh: { scale: { x: 1 } } }); return p; };
  const inside = (p, width) => p.regions.every((r) => r.x >= 0 && r.y >= 0 && r.x + r.w <= width + 1 && r.y + r.h <= 1152 + 1);

  texts.length = 0;
  const standard = [{ id: 'soc.encoded-powershell', label: 'Encoded PowerShell', group: 'Execution', tacticCode: 'TA0002' }];
  const c = panel({ kind: 'console', standard, input: '', lookupType: 'ip' }); c.draw();
  assert.ok(texts.includes('TA0002 · Execution'), 'the tactic is drawn under the search');
  assert.ok(inside(c, 1024));

  texts.length = 0;
  const result = { title: 'Process tree', sources: [{ name: 'splunk', ok: true, count: 1 }], provenance: [{ source: 'splunk', search: 'process.tree.spl' }], window: { hours: 24 }, columns: [{ label: 'Process' }, { label: 'Command line' }], rows: [{ cells: ['powershell.exe', 'x'.repeat(300)] }] };
  const r = panel({ kind: 'results', result, offset: 0 }); r.draw();
  assert.ok(texts.some((text) => text.startsWith('from splunk: process.tree.spl · last 24 h')));
  const wide = r.regions.find((region) => region.w === 160);
  assert.ok(wide, 'a Wide button');
  wide.action();
  assert.equal(r.cw, 1638);
  assert.equal(r.mesh.scale.x, 1638 / 1024);
  assert.ok(inside(r, 1638));
  assert.ok(r.regions.some((region) => region.x + region.w > 1100), 'the widened panel uses its new width');
  r.setWide(false);
  assert.equal(r.cw, 1024);

  texts.length = 0;
  const empty = panel({ kind: 'results', result: { ...result, rows: [], empty: 'splunk returned no rows in the last 24 h. An empty result is not proof that nothing happened.' }, offset: 0 }); empty.draw();
  assert.ok(texts.some((text) => /not proof/.test(text)));

  const triage = { provenance: [{ source: 'splunk', search: 'host.device.spl' }], ran: 9, indicators: ['host', 'user', 'ip', 'hash'].map((type) => ({
    subject: { type, value: `${type}-value` }, lastSeen: '2026-12-07T12:00:00Z',
    facts: [{ key: 'ip', title: 'Addresses', values: ['10.0.0.5', '10.0.0.6'] }, { key: 'os', title: 'OS', values: ['Windows'] }, { key: 'user', title: 'Users', values: ['a***', 'b***'] }, { key: 'host', title: 'Hosts', values: ['WS-1'] }, { key: 'process', title: 'Processes', values: ['powershell.exe'] }],
    hunts: [{ id: 'host.device', label: 'Device profile', count: 1 }, { id: 'host.logons', label: 'Sign-ins on this host', count: 12 }, { id: 'host.processes', label: 'Process activity', count: 40 }, { id: 'host.connections', label: 'Network connections', count: 0, empty: 'x' }, { id: 'alerts', label: 'Alerts with this indicator', count: 2 }],
  })) };
  const tv = panel({ kind: 'triage', title: 'Triage: alert', result: triage, offset: 0 }); tv.draw();
  assert.ok(inside(tv, 1024));
  const big = tv.regions.filter((region) => region.h >= 56);
  for (let i = 0; i < big.length; i++) for (let j = i + 1; j < big.length; j++) {
    const [a, b] = [big[i], big[j]];
    assert.ok(!(a.y < b.y + b.h - 1 && b.y < a.y + a.h - 1 && a.x < b.x + b.w - 1 && b.x < a.x + a.w - 1), 'triage buttons do not overlap');
  }

  const ind = panel({ kind: 'indicators', alert: { title: 'A', severity: 'high' }, entities: Array.from({ length: 9 }, (_, i) => ({ type: 'host', value: `h${i}` })), onTriage() {}, onPlaybook() {}, onHuntMode() {}, playbook: null }); ind.draw();
  const rows = ind.regions.filter((region) => region.h === 84);
  for (let i = 0; i < rows.length; i++) for (let j = i + 1; j < rows.length; j++) assert.ok(rows[i].y + rows[i].h <= rows[j].y + 1 || rows[j].y + rows[j].h <= rows[i].y + 1, 'indicator rows and buttons do not overlap');
});

test('triage leaves loopback and unspecified addresses out of a device\'s addresses', () => {
  const columns = [{ label: 'Address', type: 'ip' }];
  const out = condense({ type: 'host', value: 'WS-1' }, [{ result: { columns, rows: [{ cells: ['127.0.0.1, 10.0.0.5, ::1, 0.0.0.0'] }] } }]);
  assert.deepEqual(out.facts[0].values, ['10.0.0.5']);
});

// The hunt rate (30 a minute per session) holds for triage too: a triage reserves the most it can
// run (its plans in full: a host runs 6) before any query starts, and gives back what it did not
// run. Before 2026-12-10 it reserved 3 per indicator and counted only after the queries.
const HOST = [{ type: 'host', value: 'WS-FIN-07' }];
const hunt = (call) => call('POST', '/api/hunt', { id: 'host.processes', type: 'host', value: 'WS-FIN-07' });

test('triage hunt count: the full plan of each indicator; many hosts fit in one minute', () => {
  assert.equal(triageHuntCount(HOST), TRIAGE_PLAN.host.length);
  assert.equal(TRIAGE_PLAN.host.length, 6, 'a host triage can run 6 hunts, not 3');
  assert.equal(triageHuntCount([{ type: 'host' }, { type: 'user' }, { type: 'ip' }]), 14);
  const sixHosts = Array.from({ length: 6 }, (_, i) => ({ type: 'host', value: `h${i}` }));
  assert.equal(triageHuntCount(sixHosts), 36);
  assert.deepEqual(fitTriage(sixHosts, 30), sixHosts.slice(0, 5), 'the leading 5 hosts (30 hunts)');
  assert.equal(fitTriage([{ type: 'file' }], 30).length, 1);
});

test('a host triage needs room for all 6 of its hunts, and the unused ones are given back', async (t) => {
  const busy = (await gateway(t)).call;
  for (let i = 0; i < 25; i++) assert.equal((await hunt(busy)).status, 200);
  const refused = await busy('POST', '/api/triage', { indicators: HOST });
  assert.equal(refused.status, 429, '25 + 6 > 30 (the old check let it through: 25 + 3)');
  assert.match(refused.body.message, /can run 6/);

  const { call } = await gateway(t);
  for (let i = 0; i < 24; i++) assert.equal((await hunt(call)).status, 200);
  const ran = await call('POST', '/api/triage', { indicators: HOST });
  assert.equal(ran.status, 200, '24 + 6 = 30');
  assert.ok(ran.body.ran > 0 && ran.body.ran <= 6);
  for (let i = 0; i < 30 - 24 - ran.body.ran; i++) assert.equal((await hunt(call)).status, 200, 'what the triage did not run is free again');
  assert.equal((await hunt(call)).status, 429, 'and not one more');
});

test('triages at the same time cannot pass the limit together', async (t) => {
  const { call } = await gateway(t, { huntDelayMs: 150 });
  // 6 host triages at once could run 36 hunts; each is reserved before any query starts. The
  // hunts take 150 ms, so all six requests are checked before the first one finishes.
  const results = await Promise.all(Array.from({ length: 6 }, () => call('POST', '/api/triage', { indicators: HOST })));
  assert.ok(results.every((r) => [200, 429].includes(r.status)), JSON.stringify(results.map((r) => r.status)));
  const ran = results.filter((r) => r.status === 200).reduce((total, r) => total + r.body.ran, 0);
  assert.ok(ran <= 30, `${ran} hunts ran in one minute`);
  assert.ok(results.some((r) => r.status === 429), 'at least one waits');
  const left = 30 - ran;
  for (let i = 0; i < left; i++) assert.equal((await hunt(call)).status, 200);
  assert.equal((await hunt(call)).status, 429, 'the session is at exactly 30');
});
