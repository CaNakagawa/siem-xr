import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ICON_LEGEND, legendLabel, legendSpans, nodesOfKind, toggleKind } from '../apps/xr/src/scene/icon-kind.js';

const nodes = [
  { id: 'ip:203.0.113.7', type: 'ip', value: '203.0.113.7' },
  { id: 'ip:10.0.0.5', type: 'ip', value: '10.0.0.5' },
  { id: 'host:WS-ANA-01', type: 'host', value: 'WS-ANA-01' },
  { id: 'host:srv-db-01', type: 'host', value: 'srv-db-01' },
  { id: 'user:ana', type: 'user', value: 'ana' },
  { id: 'user:ana@corp.test', type: 'user', value: 'ana@corp.test' },
  { id: 'domain:evil.example.net', type: 'domain', value: 'evil.example.net' },
];

test('a legend kind keeps only that kind of indicator from the graph', () => {
  assert.deepEqual(nodesOfKind(nodes, 'ip').map((n) => n.id), ['ip:203.0.113.7', 'ip:10.0.0.5']);
  assert.deepEqual(nodesOfKind(nodes, 'server').map((n) => n.id), ['host:srv-db-01'], 'servers and workstations are separate legend items');
  assert.deepEqual(nodesOfKind(nodes, 'monitor').map((n) => n.id), ['host:WS-ANA-01']);
  assert.deepEqual(nodesOfKind(nodes, 'email').map((n) => n.id), ['user:ana@corp.test']);
  assert.deepEqual(nodesOfKind(nodes, 'hash'), [], 'a kind absent from the context leaves the graph empty');
});

test('no filter keeps every indicator', () => {
  assert.equal(nodesOfKind(nodes, null), nodes);
});

test('tapping the active kind clears the filter; another kind switches to it', () => {
  assert.equal(toggleKind(null, 'ip'), 'ip');
  assert.equal(toggleKind('ip', 'ip'), null);
  assert.equal(toggleKind('ip', 'domain'), 'domain');
});

test('every legend item has a label and a tap span, side by side and centred', () => {
  const spans = legendSpans((label) => label.length * 12, 1280);
  assert.deepEqual(spans.map((s) => s.kind), ICON_LEGEND.map(([kind]) => kind));
  for (let i = 1; i < spans.length; i++) assert.equal(spans[i].x0, spans[i - 1].x1, 'no gap between tap targets');
  assert.ok(Math.abs(spans[0].x0 - (1280 - spans.at(-1).x1)) < 1e-9, 'centred on the canvas');
  for (const [kind, label] of ICON_LEGEND) assert.equal(legendLabel(kind), label);
  assert.equal(legendLabel('nope'), null);
});

test('the graph filters through the legend and the room toggles it on tap', () => {
  const graph = readFileSync(new URL('../apps/xr/src/scene/graph.js', import.meta.url), 'utf8');
  const edited = graph.slice(graph.indexOf('  edited(graph) {'), graph.indexOf('  setGraph(graph) {'));
  assert.match(edited, /nodesOfKind\(nodes, this\.kindFilter\)/, 'the filter applies with the analyst\'s own edits, on every refresh');
  assert.match(edited, /kept\.has\(edge\.from\) && kept\.has\(edge\.to\)/, 'links to filtered-out indicators go too');
  assert.match(graph, /action: 'legend', iconKind: kind/, 'one tap target per legend item');
  assert.match(graph, /rebuildPicks\(\) \{[\s\S]{0,240}\.\.\.\(this\.legendHits \|\| \[\]\)/, 'the tap targets can be picked, also after setRelated rebuilds the list');
  const main = readFileSync(new URL('../apps/xr/src/main.js', import.meta.url), 'utf8');
  assert.match(main, /action === 'legend'[\s\S]{0,200}toggleKind\(graph\.kindFilter, object\.userData\.iconKind\)[\s\S]{0,80}graph\.setKindFilter\(kind\)/);
});
