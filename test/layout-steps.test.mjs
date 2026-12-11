// What each investigation step shows (layout review of 2026-12-10):
// header counts and sources, the alert detail rows, other open alerts on the same host or user,
// the decision row under a triage, the scope count, and the report's outcome.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ago, alsoOn, detailRows, plainMeaning, scopeText, utcText } from '../apps/xr/src/alert-facts.js';
import { caseReport } from '../services/gateway/src/cases.mjs';

const NOW = Date.parse('2026-12-10T12:00:00Z');
const entity = (type, value) => ({ type, value });

test('detail rows: UTC time, status, evidence in white, one technique per line, nothing cut', () => {
  assert.equal(utcText('2026-12-10T03:04:59.000Z'), '2026-12-10 03:04 UTC');
  assert.equal(ago('2026-12-10T10:00:00Z', NOW), '2 h ago');
  const alert = {
    id: 'a', time: '2026-12-10T10:00:00Z', status: 'open', source: 'wazuh', rule: 'Office child process',
    techniques: ['T1059.001', 'T1027', 'T1566.001', 'T1204.002'],
    evidence: [{ label: 'Command line', value: 'powershell -enc AAAA' }, { label: 'Parent', value: 'WINWORD.EXE' }],
  };
  const rows = detailRows(alert, NOW);
  assert.deepEqual(rows.map((row) => row.label), ['TIME', 'STATUS', 'MEANS', 'CMD LINE', 'PARENT', 'RULE', 'ATT&CK', '', '', '', 'SOURCE']);
  assert.equal(rows[0].value, '2026-12-10 10:00 UTC · 2 h ago');
  assert.equal(rows[1].value, 'open · nobody has taken it');
  assert.match(rows[2].value, /^A script or shell ran a command\./, 'plain words from the first technique (T1059.001)');
  assert.ok(rows[3].strong && rows[3].lines === 2, 'evidence is white and may wrap');
  assert.equal(rows[6].value, 'T1059.001 PowerShell');
  assert.equal(rows[9].value, '+1 more', 'a fourth technique is counted, not cut');
  const taken = detailRows({ ...alert, status: 'closed', statusBy: 'ana', statusVerdict: 'false_positive', statusReason: 'Known admin tool', groupCount: 3, groupOldest: '2026-12-10T09:00:00Z' }, NOW);
  assert.equal(taken[1].label, 'REPEATS');
  assert.match(taken[2].value, /^closed by ana · False positive · Known admin tool$/);
});

test('plain meaning: the first technique with a line wins; an unknown or missing one gets the general line', () => {
  assert.match(plainMeaning({ techniques: ['T9999', 'T1490'] }), /shadow copies/);
  assert.match(plainMeaning({ techniques: ['t1003.001'] }), /passwords from memory/);
  assert.match(plainMeaning({}), /^A detection rule matched/);
});

test('also open on: other open alerts on the same host or user, the group itself excluded', () => {
  const alert = { id: 'a', groupIds: ['a', 'a2'], entities: [entity('host', 'WS-1'), entity('user', 'ana'), entity('ip', '10.0.0.1')] };
  const alerts = [
    alert, { id: 'a2', entities: [entity('host', 'ws-1')] },
    { id: 'b', status: 'open', entities: [entity('host', 'ws-1')] },
    { id: 'c', status: 'closed', entities: [entity('host', 'WS-1')] },
    { id: 'd', status: 'acknowledged', entities: [entity('user', 'ana'), entity('host', 'WS-2')] },
    { id: 'e', status: 'open', entities: [entity('ip', '10.0.0.1')] },
  ];
  assert.deepEqual(alsoOn(alerts, alert), [{ type: 'host', value: 'WS-1', open: 1 }, { type: 'user', value: 'ana', open: 1 }]);
  assert.deepEqual(alsoOn([alert], alert), []);
});

test('scope: hosts, users and other indicators in the investigation graph', () => {
  const graph = { nodes: [entity('host', 'A'), entity('host', 'B'), entity('user', 'u'), entity('ip', '1'), entity('hash', 'h'), entity('domain', 'd')].map((node) => ({ ...node, id: `${node.type}:${node.value}` })) };
  assert.equal(scopeText(graph), '2 hosts · 1 user · 3 indicators');
  assert.equal(scopeText(graph, new Set(['host:B', 'hash:h'])), '1 host · 1 user · 2 indicators');
  assert.equal(scopeText({ nodes: [] }), '');
});

test('header: the configured sources only, the examples only in training', async () => {
  const { sourcesShown } = await import('../apps/xr/src/scene/ribbon.js');
  const sources = [{ name: 'wazuh', ok: true }, { name: 'sentinel', ok: false }, { name: 'examples', ok: true }];
  assert.deepEqual(sourcesShown(sources).map((s) => s.name), ['wazuh', 'sentinel']);
  assert.deepEqual(sourcesShown(sources, true).map((s) => s.name), ['wazuh', 'sentinel', 'examples']);
  assert.deepEqual(sourcesShown(undefined), []);
});

test('triage of an alert: the decision row stays below the indicators and inside the panel', async () => {
  const { HuntPanel } = await import('../apps/xr/src/scene/huntpanel.js');
  const texts = [];
  const ctx = new Proxy({}, {
    get: (target, prop) => (prop === 'measureText' ? (text) => ({ width: String(text).length * 12 }) : prop === 'fillText' ? (text, x, y) => texts.push({ text: String(text), y }) : prop in target ? target[prop] : () => {}),
    set: (target, prop, value) => { target[prop] = value; return true; },
  });
  const p = Object.create(HuntPanel.prototype);
  const highlights = [{ key: 'address', title: 'Device IP', values: ['10.0.0.5'] }, { key: 'sessions', title: 'Open sessions (2)', values: ['ana since 12-09 08:00', 'bob since 12-09 09:00'] }];
  const facts = Array.from({ length: 9 }, (_, i) => ({ key: 'ip', title: `Fact ${i}`, values: ['x'] }));
  const result = {
    provenance: [{ source: 'wazuh', search: 'a very long search text that used to fill the line' }, { source: 'wazuh', search: 'another' }, { source: 'gateway', search: 'alerts' }],
    indicators: ['host', 'user'].map((type) => ({ subject: { type, value: `${type}-1` }, highlights, facts, hunts: [{ id: 'x', label: 'Device profile', ok: true, count: 1 }] })),
  };
  const decided = [];
  const decide = { close: () => decided.push('close'), escalate: () => decided.push('escalate'), investigate: () => decided.push('investigate') };
  Object.assign(p, { ctx, regions: [], texture: { dispose() {} }, view: { kind: 'triage', title: 'Triage', result, offset: 0, decide }, cw: 1024, canvas: { width: 1024 }, mesh: { scale: { x: 1 } } });
  p.draw();
  assert.ok(texts.some((entry) => /^from wazuh, gateway · |^from wazuh, gateway$/.test(entry.text)), 'sources named once, searches left out');
  const row = texts.find((entry) => entry.text === 'Close…');
  assert.ok(row && texts.some((entry) => entry.text === 'Escalate…') && texts.some((entry) => entry.text === 'Investigate ▶'));
  const blocks = texts.filter((entry) => /^FACT |^DEVICE IP|^OPEN SESSIONS|Device profile/.test(entry.text));
  assert.ok(blocks.every((entry) => entry.y < row.y - 40), 'indicator facts end above the decision row');
  assert.ok(texts.every((entry) => entry.y <= 1152));
  for (const region of p.regions) if (region.y > 900 && region.y < 1000) region.action();
  assert.deepEqual(decided, ['close', 'escalate', 'investigate']);
});

test('case report: the outcome first, with each alert\'s verdict and the affected scope', () => {
  const alerts = [
    { id: 'a1', title: 'One', severity: 'high', status: 'open', time: '2026-12-10T10:00:00Z', source: 'wazuh', techniques: [], entities: [entity('host', 'WS-1'), entity('user', 'ana')] },
    { id: 'a2', title: 'Two', severity: 'low', status: 'open', time: '2026-12-10T10:05:00Z', source: 'wazuh', techniques: [], entities: [entity('host', 'WS-2'), entity('hash', 'abc')] },
    { id: 'a3', title: 'Three', severity: 'low', status: 'open', time: '2026-12-10T10:06:00Z', source: 'wazuh', techniques: [], entities: [] },
  ];
  const item = { title: 'Case: test', status: 'closed', createdAt: '2026-12-10T10:00:00Z', createdBy: 'ana', updatedAt: '2026-12-10T11:00:00Z', alerts, hunts: [], notes: [], indicators: [], graph: { nodes: [], edges: [] }, journal: [], playbooks: [] };
  const statuses = { a1: { status: 'closed', verdict: 'true_positive', reason: 'Contained', by: 'ana' }, a2: { status: 'closed', by: 'ana' } };
  const report = caseReport(item, { statuses, generatedAt: '2026-12-10T11:00:00Z' });
  const outcome = report.indexOf('## Outcome');
  assert.ok(outcome > 0 && outcome < report.indexOf('## Investigation steps'), 'outcome before the details');
  assert.match(report, /- Verdict: True positive[^\n]*\(1\), closed, verdict pending \(1\), not closed \(1\)/);
  assert.match(report, /- Scope: 2 host\(s\) \(WS-1, WS-2\), 1 user\(s\) \(ana\), 1 other indicator\(s\)/);
  assert.match(report, /\| One \| wazuh \|  \| closed · True positive[^|]* · Contained · by ana \|/);
  assert.match(caseReport(item), /- Verdict: not closed \(3\)/, 'without statuses, the alerts as linked');
});
