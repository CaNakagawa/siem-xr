// Playbook workflow window (2026-12-08): the layout of a playbook file as a flowchart, the hunt
// controller feeding the window in an investigation (real gateway on loopback, fake panels), and
// the drawing on a stub canvas at the wide panel size.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { layoutWorkflow, visibleLayers, END } from '../apps/xr/src/scene/workflow-math.js';
import { readPlaybookFile } from '../services/gateway/src/playbooks.mjs';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'w'.repeat(40);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const shipped = (id) => readPlaybookFile(path.join(ROOT, 'playbooks', `${id}.yaml`), 'shipped');
const byId = (layout) => Object.fromEntries(layout.nodes.map((node) => [node.id, node]));

test('workflow layout: every arrow points down, the branches of a question sit side by side, one END', () => {
  for (const id of ['soc.failed-logons', 'soc.encoded-powershell']) {
    const playbook = shipped(id);
    const layout = layoutWorkflow(playbook, null);
    const nodes = byId(layout);
    assert.equal(layout.nodes.length, playbook.steps.length + 1);
    assert.equal(nodes[END].layer, layout.layers - 1, 'END is the last row');
    assert.equal(nodes[playbook.steps[0].id].layer, 0, 'the first step is on top');
    for (const edge of layout.edges) assert.ok(nodes[edge.to].layer > nodes[edge.from].layer, `${id}: ${edge.from} → ${edge.to} points down`);
    for (const node of layout.nodes) assert.equal(node.state, 'idle', 'no run: every step idle');
    // No two steps share a place.
    const places = new Set(layout.nodes.map((node) => `${node.layer}:${node.lane}`));
    assert.equal(places.size, layout.nodes.length);
  }
  const failed = byId(layoutWorkflow(shipped('soc.failed-logons')));
  assert.equal(failed['source-logons'].layer, failed['block-source'].layer, 'Yes and No branches share a row');
  assert.notEqual(failed['source-logons'].lane, failed['block-source'].lane);
  const labels = layoutWorkflow(shipped('soc.failed-logons')).edges.filter((edge) => edge.from === 'success').map((edge) => edge.label);
  assert.deepEqual(labels, ['Yes', 'No'], 'option labels go on the arrows');
});

test('workflow layout: the state of a run (done, skipped, current, next, ahead, off the path)', () => {
  const playbook = shipped('soc.encoded-powershell');
  const run = { current: 'expected', done: null, path: [{ step: 'processes', outcome: 'Hunt run' }, { step: 'parent', outcome: 'Answered: An admin tool or script we know' }, { step: 'confirm-admin', outcome: 'Skipped' }] };
  const layout = layoutWorkflow(playbook, run);
  const nodes = byId(layout);
  assert.equal(nodes.processes.state, 'done');
  assert.equal(nodes['confirm-admin'].state, 'skipped');
  assert.equal(nodes.expected.state, 'current');
  assert.equal(nodes.conclusion.state, 'next');
  assert.equal(nodes.connections.state, 'next');
  assert.equal(nodes.isolate.state, 'pending');
  const edge = (from, to) => layout.edges.filter((one) => one.from === from && one.to === to).map((one) => one.state);
  assert.deepEqual(edge('processes', 'parent'), ['taken']);
  assert.deepEqual(edge('parent', 'confirm-admin'), ['taken']);
  assert.deepEqual(edge('parent', 'connections'), ['closed', 'closed'], 'branches not taken are closed');
  assert.deepEqual(edge('expected', 'conclusion'), ['next']);

  // Yes → conclusion: connections and isolate are no longer on the path.
  const later = byId(layoutWorkflow(playbook, { ...run, current: 'conclusion', path: [...run.path, { step: 'expected', outcome: 'Answered: Yes' }] }));
  assert.equal(later.connections.state, 'bypassed');
  assert.equal(later.isolate.state, 'bypassed');
  assert.equal(later[END].state, 'next');

  const finished = layoutWorkflow(playbook, { current: null, done: '2026-12-08T10:00:00Z', path: [...run.path, { step: 'expected', outcome: 'Answered: Yes' }, { step: 'conclusion', outcome: 'Conclusion written' }] });
  assert.equal(byId(finished)[END].state, 'done');
  assert.equal(finished.edges.find((one) => one.from === 'conclusion').state, 'taken');
  const stopped = layoutWorkflow(playbook, { current: null, done: '2026-12-08T10:00:00Z', abandoned: true, path: run.path });
  assert.equal(byId(stopped)[END].state, 'bypassed', 'a stopped run never reached the end');
});

test('workflow layout: a long playbook scrolls around the current step', () => {
  assert.deepEqual(visibleLayers(8, 9, 3), { first: 0, count: 8, more: { up: false, down: false } });
  const window = visibleLayers(40, 9, 30);
  assert.ok(window.first <= 30 && 30 < window.first + window.count, 'the current step is in view');
  assert.ok(window.more.up && window.more.down);
  assert.equal(visibleLayers(40, 9, 39).first, 31, 'never past the end');
  assert.equal(visibleLayers(40, 9, 0, -5).first, 0, 'never before the start');
});

async function gatewayWithBrowserFetch(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-wf-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HUNT_FIXTURES: 'true', SIEMXR_FIXTURES: 'true' });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { info() {}, warn() {}, error() {} } });
  const { port } = await gateway.start();
  const base = `http://127.0.0.1:${port}`;
  const realFetch = globalThis.fetch;
  const { code } = await (await realFetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'quest', analyst: 'ana' }) })).json();
  const paired = await realFetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  globalThis.fetch = (url, options = {}) => realFetch(`${base}${url}`, { ...options, headers: { ...(options.headers || {}), cookie, origin: base } });
  t.after(async () => { globalThis.fetch = realFetch; await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
}

const fakePanel = () => ({ views: [], hidden: 0, show(view) { this.views.push(view); }, hide() { this.hidden++; }, get last() { return this.views[this.views.length - 1]; } });

function controller(createHuntController, { workflow = fakePanel() } = {}) {
  const panel = fakePanel(), results = fakePanel();
  const messages = [];
  const hunt = createHuntController({
    panel, results, workflow,
    graph: { setGraph() {}, addIndicator() {} }, room: { setSubject() {} }, timeline: { setEvents() {}, show() {}, opened: false },
    onAlert() {}, onEnter() {}, onExit() {}, onGraph() {}, chooseCase() {},
    message: (text) => messages.push(text),
  });
  return { hunt, panel, results, workflow, messages };
}

test('workflow window: offered in an investigation, started, driven from the flowchart, resumed after a reload', async (t) => {
  await gatewayWithBrowserFetch(t);
  const { api } = await import('../apps/xr/src/api.js');
  const { createHuntController } = await import('../apps/xr/src/hunting.js');
  const { alerts } = await api.alerts();
  const alert = alerts.find((one) => one.techniques.includes('T1059.001'));

  const one = controller(createHuntController);
  one.hunt.enter(); // plain Hunt mode: no investigation, no workflow window
  assert.equal(one.workflow.views.length, 0);
  assert.ok(one.workflow.hidden > 0);
  one.hunt.exit();

  const investigating = one.hunt.investigate(alert);
  for (let i = 0; i < 80 && !one.workflow.last?.suggestion; i++) await wait(25);
  let view = one.workflow.last;
  assert.equal(view.kind, 'workflow');
  assert.equal(view.playbook, null, 'nothing running yet');
  assert.equal(view.suggestion.id, 'soc.encoded-powershell', 'the matching playbook is offered');
  await investigating;

  await view.onStart(view.suggestion);
  view = one.workflow.last;
  assert.equal(view.playbook.id, 'soc.encoded-powershell');
  assert.equal(view.step.id, 'processes');
  assert.equal(view.indicator.type, 'host');

  await view.onRunHunt(); // results go to the results panel; the flowchart moves on
  assert.equal(one.results.last.kind, 'results');
  view = one.workflow.last;
  assert.equal(view.step.id, 'parent');
  assert.equal(view.run.path.length, 1);

  view.onSelect('isolate'); // reading another step does not move the run
  assert.equal(one.workflow.last.selected, 'isolate');
  one.workflow.last.onSelect(null);
  assert.equal(one.workflow.last.selected, null);

  await one.workflow.last.onOption(1); // An admin tool or script we know
  assert.equal(one.workflow.last.step.id, 'confirm-admin');
  await one.workflow.last.onSkip();
  assert.equal(one.workflow.last.step.id, 'expected');
  one.workflow.last.onOpenStep(); // the classic step panel opens on the results side
  assert.equal(one.results.last.kind, 'playbook');
  assert.equal(one.results.last.step.id, 'expected');

  // A reload: investigating the same alert brings the run back on the flowchart.
  const two = controller(createHuntController);
  await two.hunt.investigate(alert);
  view = two.workflow.last;
  assert.equal(view.playbook?.id, 'soc.encoded-powershell');
  assert.equal(view.step.id, 'expected', 'the run goes on where it stopped');
  assert.equal(two.hunt.caseId, one.hunt.caseId);
  assert.ok(two.messages.some((text) => /Playbook resumed/.test(text)));
  await view.onOption(0); // Yes
  assert.equal(two.workflow.last.step.id, 'conclusion');

  two.hunt.exit();
  assert.ok(two.workflow.hidden > 0, 'leaving Hunt mode hides the window');

  await drawWorkflows([...one.workflow.views, ...two.workflow.views.slice(0, -1)]);
});

async function drawWorkflows(views) {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js').catch(() => ({}));
  if (!HuntPanel) return; // the scene module needs a browser here; the checks above still ran
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 12 }) : prop in target ? target[prop] : () => undefined),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  for (const view of views) {
    const fake = Object.create(HuntPanel.prototype);
    Object.assign(fake, { ctx, regions: [], texture: {}, view, cw: 1638 });
    fake.draw();
    assert.ok(fake.regions.length > 0, 'the workflow has tap targets');
    for (const r of fake.regions) assert.ok(r.x >= 0 && r.y >= 0 && r.x + r.w <= 1638 + 1 && r.y + r.h <= 1152 + 1, `${view.step?.id || 'empty'}: every target inside the wide panel`);
  }
}

test('workflow window: the drawing fits for a 40-step playbook with six-way questions', async () => {
  const steps = [];
  for (let i = 0; i < 38; i++) steps.push({ id: `s${i}`, kind: i % 4 === 1 ? 'ask' : ['hunt', 'action', 'note'][i % 3], title: `Step ${i} with a rather long title that will not fit in one box`, help: 'Some help text for the analyst.', next: i % 4 === 1 ? null : `s${i + 1}`, ...(i % 4 === 1 ? { options: [1, 2, 3, 4, 5, 6].map((n) => ({ label: `Option ${n}`, next: n % 2 ? `s${i + 1}` : `s${i + 2}` })) } : {}), ...(i % 3 === 0 ? { hunt: 'host.processes', indicator: 'host' } : {}) });
  steps.push({ id: 's38', kind: 'note', title: 'Conclusion', next: 'end', conclusion: true });
  const playbook = { id: 'big', title: 'A very large playbook', steps };
  const layout = layoutWorkflow(playbook, null);
  for (const edge of layout.edges) assert.ok(byId(layout)[edge.to].layer > byId(layout)[edge.from].layer);
  const run = { current: 's21', done: null, path: Array.from({ length: 21 }, (_, i) => ({ step: `s${i}`, outcome: 'Done' })) };
  const step = steps[21];
  await drawWorkflows([
    { kind: 'workflow', playbook, run: null },
    { kind: 'workflow', playbook, run, step, choices: [], indicator: null },
    { kind: 'workflow', playbook, run, step, choices: [], indicator: null, selected: 's30', scroll: 2 },
    { kind: 'workflow', playbook: null, suggestion: { id: 'x', title: 'Suggested', reason: 'technique T1059' } },
  ]);
});

test('workflow window: arrow labels never overlap each other or a step (six-way question, jumps)', async () => {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js');
  const steps = [
    { id: 'q', kind: 'ask', title: 'Which of the six situations best describes what you see?', options: [['A first option', 'a'], ['A second option', 'a'], ['Third', 'b'], ['Fourth', 'b'], ['Fifth option with a longer label', 'c'], ['Sixth', 'end']].map(([label, next]) => ({ label, next })) },
    { id: 'a', kind: 'action', title: 'Disable the account', next: 'c' },
    { id: 'b', kind: 'action', title: 'Do B', next: 'c' },
    { id: 'c', kind: 'note', title: 'Conclusion', next: 'end', conclusion: true },
  ];
  const pills = [];
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 11 }) : prop === 'roundRect' ? (x, y, w, h) => { if (h === 26) pills.push({ x, y, w, h }); } : prop in target ? target[prop] : () => undefined),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  const fake = Object.create(HuntPanel.prototype);
  Object.assign(fake, { ctx, regions: [], texture: {}, cw: 1638, view: { kind: 'workflow', playbook: { title: 'Six', steps }, run: { current: 'q', path: [] }, step: steps[0], choices: [] } });
  fake.draw();
  const overlap = (a, b) => a.x < b.x + b.w - 1 && b.x < a.x + a.w - 1 && a.y < b.y + b.h - 1 && b.y < a.y + a.h - 1;
  assert.equal(pills.length, 4, 'six options, four arrows: two pairs share one arrow each');
  for (let i = 0; i < pills.length; i++) for (let j = i + 1; j < pills.length; j++) assert.ok(!overlap(pills[i], pills[j]), 'labels do not overlap');
  for (const pill of pills) for (const region of fake.regions) assert.ok(!overlap(pill, region), 'no label over a step or button');
});
