// Retests for the 0.9.7 security review fixes (findings SEC-AUTHZ-001, SEC-PRIV-002 is in
// hunt.test.mjs, SEC-AUTHZ-003, SEC-DATA-004, SEC-AI-005, SEC-TLS-008), on loopback with
// synthetic fixtures only.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, utimes, writeFile, mkdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { openCases } from '../services/gateway/src/cases.mjs';
import { openState } from '../services/gateway/src/state.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { isSplunkDefaultCa } from '../packages/connectors/splunk.mjs';
import { userScrubber } from '../services/gateway/src/hunt.mjs';
import { forgetLocal } from '../apps/xr/src/bootstrap.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 's'.repeat(40);

async function start(t, env = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-sec-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { warn() {}, error() {} } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const pair = async (name, extra = {}) => {
    const issued = await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name, ...extra }) });
    const { code } = await issued.json();
    const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
    assert.equal(paired.status, 201);
    return paired.headers.get('set-cookie').split(';')[0];
  };
  const call = async (cookie, method, pathname, body) => {
    const response = await fetch(`${base}${pathname}`, { method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body) });
    const text = await response.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: response.status, data };
  };
  return { base, pair, call, dataDir, gateway };
}

/** Collect a device's live events for `ms` milliseconds while `act` runs. */
async function eventsDuring(base, cookie, act, ms = 400) {
  const controller = new AbortController();
  const response = await fetch(`${base}/api/stream`, { headers: { cookie }, signal: controller.signal });
  const reader = response.body.getReader();
  let text = '';
  const reading = (async () => { try { for (;;) { const { value, done } = await reader.read(); if (done) break; text += Buffer.from(value).toString('utf8'); } } catch { /* aborted */ } })();
  await new Promise((resolve) => setTimeout(resolve, 50));
  await act();
  await new Promise((resolve) => setTimeout(resolve, ms));
  controller.abort();
  await reading;
  return text;
}

test('SEC-AUTHZ-001: a case belongs to its analyst; others cannot see, change or delete it', async (t) => {
  const { base, pair, call, dataDir } = await start(t);
  const ana = await pair('quest-a', { analyst: 'ana' });
  const { data: { alerts } } = await call(ana, 'GET', '/api/alerts');
  const created = await call(ana, 'POST', '/api/cases', { title: 'Ana private case', alertId: alerts[0].id });
  assert.equal(created.status, 201);
  const id = created.data.case.id;
  assert.equal(created.data.case.owner, 'ana');
  await call(ana, 'POST', `/api/cases/${id}/notes`, { text: 'Suspect: payroll admin' });
  await call(ana, 'POST', '/api/presence', { mode: 'hunt', caseId: id });
  assert.equal((await call(ana, 'POST', '/api/logout', {})).status, 200);

  // The probe from the review: another analyst pairs after Ana signed out.
  const bruno = await pair('quest-b', { analyst: 'bruno' });
  assert.deepEqual((await call(bruno, 'GET', '/api/cases')).data.cases, []);
  assert.equal((await call(bruno, 'GET', `/api/cases/${id}`)).status, 404);
  assert.equal((await call(bruno, 'GET', `/api/cases/${id}/report`)).status, 404);
  assert.equal((await call(bruno, 'POST', `/api/cases/${id}/notes`, { text: 'x' })).status, 404);
  assert.equal((await call(bruno, 'PATCH', `/api/cases/${id}`, { status: 'closed' })).status, 404);
  assert.equal((await call(bruno, 'DELETE', `/api/cases/${id}`, {})).status, 404);
  assert.equal((await call(bruno, 'POST', '/api/hunt', { id: 'soc.beaconing', caseId: id })).status, 404);
  const seen = (await call(bruno, 'GET', '/api/presence')).data.present;
  assert.ok(seen.every((entry) => entry.caseId === null), 'presence does not reveal another analyst\'s case');

  // Ana, on a new device, still has her case; Bruno receives no live event about it.
  const ana2 = await pair('quest-a2', { analyst: 'ana' });
  assert.equal((await call(ana2, 'GET', '/api/cases')).data.cases.length, 1);
  const stream = await eventsDuring(base, bruno, () => call(ana2, 'POST', `/api/cases/${id}/notes`, { text: 'second note' }));
  assert.doesNotMatch(stream, /event: case/);
  assert.doesNotMatch(stream, /Ana private case/);

  // Shared with Bruno: he can read and add, but not close, share or delete.
  assert.equal((await call(ana2, 'POST', `/api/cases/${id}/members`, { analyst: 'bruno' })).status, 200);
  assert.equal((await call(bruno, 'GET', `/api/cases/${id}`)).status, 200);
  assert.equal((await call(bruno, 'POST', `/api/cases/${id}/notes`, { text: 'Bruno was here' })).status, 200);
  assert.equal((await call(bruno, 'PATCH', `/api/cases/${id}`, { status: 'closed' })).status, 403);
  assert.equal((await call(bruno, 'POST', `/api/cases/${id}/members`, { analyst: 'carla' })).status, 403);
  assert.equal((await call(bruno, 'DELETE', `/api/cases/${id}`, {})).status, 403);
  const note = (await call(bruno, 'GET', `/api/cases/${id}`)).data.case.notes.at(-1);
  assert.equal(note.by, 'bruno', 'notes carry the analyst, not the device');

  // A lead may manage every case.
  const lead = await pair('quest-lead', { analyst: 'lea', role: 'lead' });
  assert.equal((await call(lead, 'GET', '/api/cases')).data.cases.length, 1);
  assert.equal((await call(lead, 'DELETE', `/api/cases/${id}`, {})).status, 200);
  assert.equal((await call(lead, 'POST', '/api/admin/pairings', { name: 'x' })).status, 401, 'the admin API stays out of reach of headsets');

  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"case_created".*"analyst":"ana"/);
  assert.match(audit, /"case_note_added".*"analyst":"bruno"/);
  assert.match(audit, /"case_removed".*"analyst":"lea"/);
  assert.match(audit, /"device_paired".*"analyst":"bruno","role":"analyst"/);
});

test('pairing refuses unknown roles and malformed analyst names', async (t) => {
  const { base } = await start(t);
  const issue = (body) => fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  assert.equal((await issue({ name: 'q', role: 'admin' })).status, 400);
  assert.equal((await issue({ name: 'q', analyst: '<script>' })).status, 400);
  assert.equal((await issue({ name: 'q', analyst: 'ana.lima@example.test', role: 'lead' })).status, 201);
});

test('SEC-DATA-004: deleting a case removes its reports; sign-out is audited', async (t) => {
  const { pair, call, dataDir } = await start(t);
  const ana = await pair('quest-a', { analyst: 'ana' });
  const id = (await call(ana, 'POST', '/api/cases', { title: 'Report me' })).data.case.id;
  const saved = await call(ana, 'POST', `/api/cases/${id}/report`, {});
  assert.equal(saved.status, 200);
  assert.match(saved.data.file, new RegExp(`case-${id}-`));
  assert.equal((await readdir(path.join(dataDir, 'reports'))).length, 1);
  assert.equal((await call(ana, 'DELETE', `/api/cases/${id}`, {})).status, 200);
  assert.deepEqual(await readdir(path.join(dataDir, 'reports')), [], 'the report went with its case');
  await call(ana, 'POST', '/api/logout', {});
  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"case_removed".*"reports":1/);
  assert.match(audit, /"session_ended".*"analyst":"ana"/);
});

test('SEC-DATA-004: retention removes old closed cases, their reports, orphans and stale statuses', async () => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-ret-'));
  try {
    const lines = [];
    const cases = await openCases(dataDir, async (action, details) => { lines.push({ action, ...details }); });
    const owner = { id: 'd1', name: 'q', analyst: 'ana', role: 'analyst' };
    const old = await cases.create({ title: 'old closed' }, owner);
    const open = await cases.create({ title: 'old but open' }, owner);
    const fresh = await cases.create({ title: 'recent closed' }, owner);
    await cases.update(old.id, { status: 'closed' }, owner);
    await cases.update(fresh.id, { status: 'closed' }, owner);
    await cases.saveReport(old.id, owner, '# old');
    await cases.saveReport(fresh.id, owner, '# fresh');
    const reports = path.join(dataDir, 'reports');
    await writeFile(path.join(reports, 'case-deadbeef-2026-01-01-00-00-00.md'), '# orphan');
    const past = new Date(Date.now() - 100 * 86_400_000);
    await utimes(path.join(reports, 'case-deadbeef-2026-01-01-00-00-00.md'), past, past);
    old.updatedAt = past.toISOString();
    open.updatedAt = past.toISOString();
    const removed = await cases.expire(90);
    assert.deepEqual(removed, { cases: 1, reports: 2 });
    assert.deepEqual(cases.list({ role: 'lead' }).map((item) => item.title).sort(), ['old but open', 'recent closed'], 'open investigations are never expired');
    assert.ok((await readdir(reports)).every((name) => name.startsWith(`case-${fresh.id}-`)));
    assert.ok(lines.some((line) => line.action === 'case_expired'));
    assert.deepEqual(await cases.expire(0), { cases: 0, reports: 0 }, '0 keeps everything');

    const store = await openState(path.join(dataDir, 'state'));
    store.state.statuses['gone'] = { status: 'closed', at: past.toISOString() };
    store.state.statuses['live'] = { status: 'closed', at: past.toISOString() };
    store.state.statuses['recent'] = { status: 'closed', at: new Date().toISOString() };
    assert.equal(await store.pruneStatuses(90, new Set(['live'])), 1);
    assert.deepEqual(Object.keys(store.state.statuses).sort(), ['live', 'recent']);
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
});

test('SEC-DATA-004: sign-out clears what the room kept in this browser', () => {
  const store = new Map([['siemxr.layout.v1', '{"nodes":[["ip:10.0.0.5",[0,0,0]]]}'], ['siemxr.ai.context', 'case'], ['other.app', 'keep']]);
  const localStorage = { removeItem: (key) => store.delete(key) };
  for (const key of store.keys()) Object.defineProperty(localStorage, key, { value: store.get(key), enumerable: true, configurable: true });
  let cleared = false;
  forgetLocal({ localStorage, sessionStorage: { clear: () => { cleared = true; } } });
  assert.deepEqual([...store.keys()], ['other.app']);
  assert.equal(cleared, true);
  assert.doesNotThrow(() => forgetLocal(undefined));
});

test('SEC-AUTHZ-003: QR and code pairing grant no host access unless asked for', async (t) => {
  const cli = await readFile(path.join(ROOT, 'services/gateway/src/cli.mjs'), 'utf8');
  assert.doesNotMatch(cli, /desktop\s*:\s*true/, 'no hard-coded host grant');
  assert.match(cli, /desktop: rest\.includes\('--rdp'\), shell: rest\.includes\('--shell'\)/);
  const { base } = await start(t);
  const issue = async (body) => (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify(body) })).json();
  const { invite } = await issue({ name: 'qr', qr: true });
  const scanned = await (await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ invite }) })).json();
  assert.equal(scanned.desktop, false);
  assert.equal(scanned.shell, false);
});

test('SEC-AI-005: alert data reaches the AI provider only when the owner allows it', async (t) => {
  const { pair, call } = await start(t, { SIEMXR_AI_CUSTOM_URL: 'http://127.0.0.1:9/v1', SIEMXR_AI_CUSTOM_MODEL: 'm' });
  const ana = await pair('quest-a');
  const info = (await call(ana, 'GET', '/api/ai')).data;
  assert.equal(info.alertContext, false, 'off by default');
  assert.equal((await call(ana, 'GET', '/api/me')).data.aiAlertContext, false);
});

test('SEC-TLS-008: Splunk default trust is flagged, and refused in the enterprise profile', () => {
  assert.equal(isSplunkDefaultCa(undefined, 'SplunkServerDefaultCert'), true);
  assert.equal(isSplunkDefaultCa(undefined, 'splunk.example.test'), false);
  assert.equal(isSplunkDefaultCa(Buffer.from('not a pem'), ''), false);
  const base = { SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_ENTERPRISE: 'true' };
  assert.throws(() => loadConfig({ ...base, SIEMXR_FIXTURES: 'true' }), /fixtures must be off/);
  assert.throws(() => loadConfig({ ...base, SPLUNK_URL: 'https://splunk.example.test:8089', SPLUNK_TOKEN: 't', SPLUNK_TLS_SERVERNAME: 'SplunkServerDefaultCert' }), /default certificate/);
  assert.throws(() => loadConfig({ ...base, SPLUNK_URL: 'https://splunk.example.test:8089', SPLUNK_TOKEN: 't', SIEMXR_MASK_USERS: 'false' }), /masking/);
  assert.equal(loadConfig({ ...base, SPLUNK_URL: 'https://splunk.example.test:8089', SPLUNK_TOKEN: 't', SIEMXR_OIDC_ISSUER: 'https://idp.example.test', SIEMXR_OIDC_CLIENT_ID: 'siem-xr', SIEMXR_OIDC_REDIRECT: 'https://gw.example.test/api/oidc/callback' }).enterprise, true);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN }).retentionDays, 90);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_RETENTION_DAYS: '-1' }), /RETENTION/);
});

test('SEC-PRIV-002: user names inside free text are masked too', () => {
  const scrub = userScrubber(['ana.lima@example.test', 'CORP\\svc-backup', 'al'], (user) => `${user.slice(0, 2)}***#0000`);
  assert.equal(scrub('WINWORD.EXE /n C:\\Users\\ANA.LIMA\\Downloads\\x.docm'), 'WINWORD.EXE /n C:\\Users\\an***#0000\\Downloads\\x.docm');
  assert.equal(scrub('net use /user:CORP\\svc-backup'), 'net use /user:CO***#0000');
  assert.equal(scrub('mail from ana.lima@example.test'), 'mail from an***#0000');
  assert.equal(scrub('also fine'), 'also fine', 'names shorter than three characters are not matched alone');
});
