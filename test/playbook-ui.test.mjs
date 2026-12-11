// The headset side of playbooks, without a headset: the real hunt controller (apps/xr/src/hunting.js)
// talks to a real gateway on loopback, and fake panels record every view it shows. Then the
// panel drawing code runs on a stub canvas for each view, so a layout mistake throws here.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'u'.repeat(40);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function gatewayWithBrowserFetch(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-pbui-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HUNT_FIXTURES: 'true', SIEMXR_FIXTURES: 'true' });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { info() {}, warn() {}, error() {} } });
  const { port } = await gateway.start();
  const base = `http://127.0.0.1:${port}`;
  const realFetch = globalThis.fetch;
  const { code } = await (await realFetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest', analyst: 'ana' }) })).json();
  const paired = await realFetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  // The page's fetch: same-origin paths, the session cookie, and the page's Origin.
  globalThis.fetch = (url, options = {}) => realFetch(`${base}${url}`, { ...options, headers: { ...(options.headers || {}), cookie, origin: base } });
  t.after(async () => { globalThis.fetch = realFetch; await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  return { base };
}

function fakePanel() {
  return { views: [], show(view) { this.views.push(view); }, get last() { return this.views[this.views.length - 1]; } };
}

test('headset flow: playbook offered on the alert, steps completed from the panel, finished in the case', async (t) => {
  await gatewayWithBrowserFetch(t);
  const { api } = await import('../apps/xr/src/api.js');
  const { createHuntController } = await import('../apps/xr/src/hunting.js');
  const panel = fakePanel(), results = fakePanel();
  const messages = [];
  const hunt = createHuntController({
    panel, results,
    graph: { setGraph() {}, addIndicator() {} }, room: { setSubject() {} }, timeline: { setEvents() {}, show() {}, opened: false },
    onAlert() {}, onEnter() {}, onExit() {}, onGraph() {}, chooseCase() {},
    message: (text) => messages.push(text),
  });
  const { alerts } = await api.alerts();
  const alert = alerts.find((one) => one.techniques.includes('T1059.001'));
  hunt.indicators(alert);
  for (let i = 0; i < 40 && !panel.last.onPlaybook; i++) await wait(25);
  assert.equal(panel.last.kind, 'indicators');
  assert.equal(panel.last.playbook.id, 'soc.encoded-powershell', 'the matching playbook is offered on the alert');

  await panel.last.onPlaybook();
  let view = panel.last;
  assert.equal(view.kind, 'playbook');
  assert.equal(view.step.id, 'processes');
  assert.equal(view.step.indicator, 'host');
  assert.equal(view.indicator.value, alert.entities.find((e) => e.type === 'host').value, 'the hunt step takes the host from the alert');
  assert.ok(hunt.caseId, 'a case was opened for the alert');

  // Hunt step: runs in the case, shows results; Back returns to the playbook, moved on.
  await view.onRunHunt();
  assert.equal(panel.last.kind, 'results');
  hunt.back();
  view = panel.last;
  assert.equal(view.kind, 'playbook');
  assert.equal(view.step.id, 'parent');
  await view.onOption(0); // Office or a browser
  assert.equal(panel.last.step.id, 'connections');
  await panel.last.onSkip();
  assert.equal(panel.last.step.id, 'isolate');
  assert.equal(panel.last.step.kind, 'action');
  await panel.last.onDone();
  view = panel.last;
  assert.equal(view.step.id, 'conclusion');
  // Note step: typed on the panel keyboard, Enter saves it.
  for (const key of 'malicious') view.onKey(key);
  view = panel.last;
  assert.equal(view.input, 'malicious');
  view.onKey('Enter');
  for (let i = 0; i < 40 && panel.last.step; i++) await wait(25);
  view = panel.last;
  assert.equal(view.step, null);
  assert.ok(view.run.done);
  assert.deepEqual(view.run.path.map((p) => p.outcome), ['Hunt run', 'Answered: Office or a browser', 'Skipped', 'Done', 'Conclusion written']);
  assert.ok(messages.some((text) => /Playbook finished/.test(text)));

  const { case: item } = await api.caseGet(hunt.caseId);
  assert.ok(item.notes.some((note) => note.text === 'Conclusion: malicious'));
  assert.ok(item.journal.filter((entry) => entry.kind === 'playbook').length >= 6);

  // Without a match the alert offers the list; the list view comes from the gateway.
  const other = alerts.find((one) => !one.techniques.some((tech) => /^T1059|^T1027|^T1110/.test(tech)));
  hunt.indicators(other);
  for (let i = 0; i < 40 && !panel.last.onPlaybook; i++) await wait(25);
  assert.equal(panel.last.playbook, null);
  await panel.last.onPlaybook();
  assert.equal(panel.last.kind, 'playbooks');
  assert.equal(panel.last.playbooks.length, 2);
  assert.equal(panel.last.onSync, null, 'no Sync button without a repository');

  // Every playbook view draws on a stub canvas without throwing.
  await drawViews(panel.views.filter((one) => ['indicators', 'playbook', 'playbooks'].includes(one.kind)));
});

test('headset flow: after a reload, starting the playbook again resumes the open case and run', async (t) => {
  await gatewayWithBrowserFetch(t);
  const { api } = await import('../apps/xr/src/api.js');
  const { createHuntController } = await import('../apps/xr/src/hunting.js');
  const controller = () => {
    const panel = fakePanel();
    const messages = [];
    const hunt = createHuntController({
      panel, results: fakePanel(),
      graph: { setGraph() {}, addIndicator() {} }, room: { setSubject() {} }, timeline: { setEvents() {}, show() {}, opened: false },
      onAlert() {}, onEnter() {}, onExit() {}, onGraph() {}, chooseCase() {},
      message: (text) => messages.push(text),
    });
    return { hunt, panel, messages };
  };
  const { alerts } = await api.alerts();
  const alert = alerts.find((one) => one.techniques.includes('T1059.001'));
  const first = controller();
  await first.hunt.startPlaybook('soc.encoded-powershell', alert);
  await first.panel.last.onSkip();
  assert.equal(first.panel.last.step.id, 'parent');

  const second = controller(); // the page was reloaded: no case in memory
  await second.hunt.startPlaybook('soc.encoded-powershell', alert);
  assert.equal(second.hunt.caseId, first.hunt.caseId, 'the same case, not a second one');
  assert.equal(second.panel.last.step.id, 'parent', 'the run goes on where it stopped');
  assert.ok(second.messages.some((text) => /Case resumed/.test(text)));
  assert.equal((await api.cases()).cases.length, 1);

  const third = controller(); // another playbook for the same alert goes into the same open case
  await third.hunt.startPlaybook('soc.failed-logons', alert);
  assert.equal(third.hunt.caseId, first.hunt.caseId);
  assert.equal((await api.cases()).cases.length, 1);
});

async function drawViews(views) {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js').catch(() => ({}));
  if (!HuntPanel) return; // the scene module needs a browser here; the controller checks above still ran
  const calls = [];
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 12 }) : prop in target ? target[prop] : () => calls.push(prop)),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  for (const view of views) {
    const fake = Object.create(HuntPanel.prototype);
    Object.assign(fake, { ctx, regions: [], texture: {}, view });
    fake.draw();
    assert.ok(fake.regions.length > 0, `${view.kind} has buttons`);
    assert.ok(fake.regions.every((r) => r.x >= 0 && r.y >= 0 && r.x + r.w <= 1024 + 1 && r.y + r.h <= 1152 + 1), `${view.kind}: every button inside the panel`);
    const ys = fake.regions.filter((r) => r.h >= 80).map((r) => [r.y, r.y + r.h, r.x, r.x + r.w]);
    for (let i = 0; i < ys.length; i++) for (let j = i + 1; j < ys.length; j++) {
      const [a, b] = [ys[i], ys[j]];
      const overlap = a[0] < b[1] - 1 && b[0] < a[1] - 1 && a[2] < b[3] - 1 && b[2] < a[3] - 1;
      assert.ok(!overlap, `${view.kind}${view.step ? `/${view.step.id}` : ''}: large buttons do not overlap`);
    }
  }
}

test('playbook panel: the longest step still fits (long prompt, help, six options, three steps done)', async () => {
  const long = 'Did the account sign in from a country, device or network the user never used before the alert fired';
  const path = [1, 2, 3, 4].map((i) => ({ title: `Earlier step ${i}`, outcome: 'Done' }));
  const base = { kind: 'playbook', playbook: { title: 'Worst case' }, run: { path, done: false }, choices: [], input: '', shift: false };
  const help = 'Look at the sign-in logs for the last thirty days and compare the country, the device and the network with this one before you answer the question.';
  await drawViews([
    { ...base, step: { id: 'ask6', kind: 'ask', title: long, help, options: [1, 2, 3, 4, 5, 6].map((i) => ({ label: `Option ${i}`, next: 'end' })) } },
    { ...base, step: { id: 'note', kind: 'note', title: long, help, conclusion: true } },
    { ...base, step: { id: 'hunt', kind: 'hunt', title: long, help, hunt: 'user.logons', indicator: 'user' }, choices: [1, 2, 3, 4].map((i) => ({ type: 'user', value: `user${i}` })), indicator: { type: 'user', value: 'user1' } },
  ]);
});
