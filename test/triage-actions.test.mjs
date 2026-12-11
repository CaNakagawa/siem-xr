import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createTriageActions } from '../apps/xr/src/triage-actions.js';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';

const initial = { id: 'fixtures:case', title: 'Synthetic finding', status: 'open' };

function client(write) {
  let current = initial;
  const messages = [];
  const actions = createTriageActions({
    write,
    apply(updated) { current = updated; },
    notify(message) { messages.push(message); },
  });
  return { actions, messages, get current() { return current; } };
}

function echoWrite(id, status, expected) {
  return { alert: { ...initial, id, status, statusRevision: expected.revision + 1 } };
}

test('Triage 1: successive edits to one alert can both be undone in order', async () => {
  const versions = [];
  const c = client((id, status, expected) => {
    versions.push(expected);
    return echoWrite(id, status, expected);
  });
  await c.actions.setStatus(c.current, 'acknowledged');
  await c.actions.setStatus(c.current, 'escalated');
  await c.actions.undo();
  await c.actions.undo();
  assert.deepEqual(versions, [
    { status: 'open', revision: 0 }, { status: 'acknowledged', revision: 1 },
    { status: 'escalated', revision: 2 }, { status: 'acknowledged', revision: 3 },
  ]);
  assert.equal(c.current.status, 'open');
  assert.equal(c.actions.canUndo, false);
});

test('Triage 2: a failed undo retains the last edit for retry and displays the failure', async () => {
  let offline = false;
  const c = client((...args) => {
    if (offline) throw new Error('offline');
    return echoWrite(...args);
  });
  await c.actions.setStatus(c.current, 'closed');
  offline = true;
  await c.actions.undo();
  assert.equal(c.actions.canUndo, true);
  assert.equal(c.current.status, 'closed');
  assert.match(c.messages.at(-1), /Undo failed: offline/);
  offline = false;
  await c.actions.undo();
  assert.equal(c.current.status, 'open');
  assert.equal(c.actions.canUndo, false);
  assert.match(c.messages.at(-1), /Undone just now: Synthetic finding is open again/);
});

test('Triage 3: duplicate undo while a request is pending issues only one write', async () => {
  let finish;
  const pending = new Promise((resolve) => { finish = resolve; });
  const calls = [];
  const c = client(async (id, status, expected) => {
    calls.push(status);
    if (status === 'open') await pending;
    return echoWrite(id, status, expected);
  });
  await c.actions.setStatus(c.current, 'closed');
  const first = c.actions.undo();
  await c.actions.undo();
  assert.match(c.messages.at(-1), /pending/i);
  finish();
  await first;
  assert.deepEqual(calls, ['closed', 'open']);
  assert.equal(c.actions.canUndo, false);
});

test('Triage 4: gateway rejects a stale undo even after status cycles back', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-triage-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: 't'.repeat(40), SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir });
  const gateway = await createGateway(config);
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const pairing = await gateway.store.createPairing('test viewer');
  const response = await fetch(`${base}/api/pair`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' },
    body: JSON.stringify({ code: pairing.code }),
  });
  const cookie = response.headers.get('set-cookie').split(';')[0];
  const headers = { cookie, 'content-type': 'application/json', 'x-siemxr-request': '1' };
  const { alerts } = await (await fetch(`${base}/api/alerts`, { headers })).json();
  const alert = alerts.find((item) => item.status === 'open');
  const url = `${base}/api/alerts/${encodeURIComponent(alert.id)}/status`;
  const write = async (id, status, expected) => {
    assert.equal(id, alert.id);
    const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify({ status, expected }) });
    const data = await res.json();
    if (!res.ok) {
      assert.equal(res.status, 409);
      throw Object.assign(new Error(data.message), { code: data.error, alert: data.alert });
    }
    return data;
  };
  const c = client(write);
  await c.actions.setStatus(alert, 'acknowledged');
  await write(alert.id, 'closed', { status: 'acknowledged', revision: 1 });
  await write(alert.id, 'acknowledged', { status: 'closed', revision: 2 });
  await c.actions.undo();
  assert.match(c.messages.at(-1), /Undo failed: Alert has changed/);
  assert.equal(c.current.statusRevision, 3);
  assert.equal(c.current.status, 'acknowledged');
  assert.equal(c.actions.canUndo, false);
  const entries = (await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8')).trim().split('\n').map(JSON.parse);
  assert.deepEqual(entries.filter((e) => e.action === 'alert_status_changed').map((e) => e.status),
    ['acknowledged', 'closed', 'acknowledged']);
});
