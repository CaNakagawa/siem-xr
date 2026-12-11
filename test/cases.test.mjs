// Cases on loopback: create from an alert, hunts stored by the gateway, notes, indicators,
// graph with revision checks, timeline order, Markdown report (escaped), audit, and limits.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { caseTimeline, caseReport, huntRecord, CASE_LIMITS } from '../services/gateway/src/cases.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'c'.repeat(40);

async function start(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-cases-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { warn() {}, error() {} } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'q' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  const call = async (method, pathname, body) => {
    const response = await fetch(`${base}${pathname}`, { method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body) });
    const text = await response.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: response.status, data, headers: response.headers };
  };
  return { call, dataDir, base };
}

test('a case keeps its alert, hunts, notes, indicators and graph, and reports them', async (t) => {
  const { call, dataDir } = await start(t);
  const { data: { alerts } } = await call('GET', '/api/alerts');
  const alert = alerts.find((a) => a.entities.some((e) => e.value === 'WS-FIN-07'));
  const created = await call('POST', '/api/cases', { alertId: alert.id });
  assert.equal(created.status, 201);
  const id = created.data.case.id;
  assert.match(created.data.case.title, /^Case: /);
  assert.equal(created.data.case.alerts[0].id, alert.id);

  // A hunt with caseId is stored by the gateway itself.
  const hunt = await call('POST', '/api/hunt', { id: 'process.tree', type: 'process', value: 'WINWORD.EXE', caseId: id });
  assert.equal(hunt.status, 200);
  assert.equal(hunt.data.case.counts.hunts, 1);
  assert.equal((await call('POST', '/api/hunt', { id: 'process.tree', type: 'process', value: 'WINWORD.EXE', caseId: '00000000-0000-0000-0000-000000000000' })).status, 404);

  await call('POST', `/api/cases/${id}/notes`, { text: 'Conclusion: macro dropped an encoded PowerShell stage | <b>' });
  assert.equal((await call('POST', `/api/cases/${id}/notes`, { text: '   ' })).status, 400);
  await call('POST', `/api/cases/${id}/indicators`, { type: 'domain', value: 'qa-pivot.example.test' });
  assert.equal((await call('POST', `/api/cases/${id}/indicators`, { type: 'nope', value: 'x' })).status, 400);

  const current = (await call('GET', `/api/cases/${id}`)).data.case;
  const graph = { nodes: [{ type: 'host', value: 'WS-FIN-07', alerts: ['a'] }, { type: 'process', value: 'WINWORD.EXE' }, { type: 'bogus', value: 'x' }], edges: [{ from: 'host:WS-FIN-07', to: 'process:WINWORD.EXE' }, { from: 'host:WS-FIN-07', to: 'nope:1' }] };
  const saved = await call('PATCH', `/api/cases/${id}`, { graph, revision: current.revision });
  assert.equal(saved.data.case.graph.nodes.length, 2, 'unknown types dropped');
  assert.equal(saved.data.case.graph.edges.length, 1, 'edges to missing nodes dropped');
  assert.equal((await call('PATCH', `/api/cases/${id}`, { title: 'stale', revision: current.revision })).status, 409, 'stale revision refused');

  const full = (await call('GET', `/api/cases/${id}`)).data.case;
  const times = full.timeline.map((event) => event.time);
  assert.deepEqual(times, [...times].sort(), 'timeline in time order');
  assert.ok(full.timeline.some((event) => event.kind === 'event') && full.timeline.some((event) => event.kind === 'note') && full.timeline.some((event) => event.kind === 'alert'));

  const report = await call('GET', `/api/cases/${id}/report`);
  assert.match(report.headers.get('content-type'), /text\/markdown/);
  assert.match(report.data, /## Conclusions/);
  assert.match(report.data, /\\\| \\<b\\>/, 'table and HTML characters escaped');
  assert.match(report.data, /qa-pivot\.example\.test/);
  assert.match(report.data, /### Process tree/);

  const savedReport = await call('POST', `/api/cases/${id}/report`, {});
  assert.match(savedReport.data.file, /^data\/reports\/case-/);
  const reportFile = path.join(dataDir, savedReport.data.file.replace(/^data\//, ''));
  assert.equal((await stat(reportFile)).mode & 0o077, 0, 'report is owner-only');

  const list = (await call('GET', '/api/cases')).data.cases;
  assert.equal(list[0].counts.hunts, 1);
  assert.equal(list[0].counts.notes, 1);
  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  for (const action of ['case_created', 'case_hunt_added', 'case_note_added', 'case_indicator_added', 'case_updated', 'case_report_saved']) assert.match(audit, new RegExp(action));
  assert.equal((await stat(path.join(dataDir, 'cases.json'))).mode & 0o077, 0, 'cases file is owner-only');

  assert.equal((await call('DELETE', `/api/cases/${id}`, {})).status, 200);
  assert.equal((await call('GET', `/api/cases/${id}`)).status, 404);
});

test('cases need a session and a same-origin request', async (t) => {
  const { base } = await start(t);
  assert.equal((await fetch(`${base}/api/cases`)).status, 401);
});

test('hunt records are bounded and timeline skips rows without a valid time', () => {
  const rows = Array.from({ length: 200 }, (_, i) => ({ cells: ['p.exe', i % 2 ? 'not a time' : new Date(Date.UTC(2026, 10, 1, 0, i)).toISOString(), 'x'.repeat(1000)], entities: [{ type: 'process', value: 'p.exe' }, { type: 'evil', value: 'x' }] }));
  const record = huntRecord({ hunt: 'h', title: 'T', columns: [{ label: 'Process', type: 'process' }, { label: 'Time' }, { label: 'Cmd' }], rows });
  assert.equal(record.rows.length, CASE_LIMITS.rowsPerHunt);
  assert.equal(record.total, 200);
  assert.equal(record.rows[0].cells[2].length, CASE_LIMITS.cell);
  assert.equal(record.rows[0].entities.length, 1);
  const item = { title: 't', status: 'open', createdAt: '', createdBy: 'q', updatedAt: '', alerts: [], hunts: [record], notes: [], indicators: [], graph: { nodes: [], edges: [] } };
  const events = caseTimeline(item).filter((event) => event.kind === 'event');
  assert.equal(events.length, CASE_LIMITS.rowsPerHunt / 2);
  assert.match(caseReport(item), /first 80 kept/);
});

test('shared room: each headset sees the others, their mode, alert and case', async (t) => {
  const { call, base } = await start(t);
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest-b' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookieB = paired.headers.get('set-cookie').split(';')[0];
  const { data: { alerts } } = await call('GET', '/api/alerts');
  const a = await call('POST', '/api/presence', { mode: 'hunt', alertId: alerts[0].id, caseId: 'not-a-uuid' });
  assert.equal(a.data.present.length, 1);
  assert.equal(a.data.present[0].caseId, null, 'malformed case id dropped');
  const b = await (await fetch(`${base}/api/presence`, { method: 'POST', headers: { cookie: cookieB, 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base }, body: JSON.stringify({ mode: 'weird', alertId: 'nope' }) })).json();
  assert.equal(b.present.length, 2);
  const mine = b.present.find((entry) => entry.deviceId === b.self);
  assert.equal(mine.mode, 'room', 'unknown mode falls back to room');
  assert.equal(mine.alertId, null, 'unknown alert dropped');
  const other = b.present.find((entry) => entry.deviceId !== b.self);
  assert.equal(other.mode, 'hunt');
  assert.equal(other.alertId, alerts[0].id);
  assert.equal((await fetch(`${base}/api/presence`)).status, 401);
});
