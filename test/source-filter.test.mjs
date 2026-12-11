import test from 'node:test';
import assert from 'node:assert/strict';
import { SOURCE_TABS, filterGraph, matchesSource, sourceCounts, sourceHealth, sourceTab } from '../apps/xr/src/source-filter.js';

const alerts = [
  { id: 1, source: 'splunk', status: 'open', severity: 'high' },
  { id: 2, source: 'splunk', status: 'closed', severity: 'low' },
  { id: 3, source: 'elastic', status: 'acknowledged', severity: 'critical' },
  { id: 4, source: 'fixtures', status: 'open', severity: 'medium' },
  { id: 5, source: 'Elastic', status: 'open', severity: 'low' },
  { id: 6, source: 'edr-lab', status: 'open', severity: 'low' },
  { id: 7, source: 'wazuh', status: 'open', severity: 'high' },
  { id: 8, source: 'examples', status: 'open', severity: 'medium' },
];

test('source tabs: All, Elastic, Splunk, Wazuh, Sentinel, Others (every source without a tab), Examples', () => {
  assert.deepEqual(SOURCE_TABS.map((tab) => tab.id), ['all', 'elastic', 'splunk', 'wazuh', 'sentinel', 'others', 'examples']);
  assert.deepEqual(alerts.filter((a) => matchesSource(a, 'splunk')).map((a) => a.id), [1, 2]);
  assert.deepEqual(alerts.filter((a) => matchesSource(a, 'elastic')).map((a) => a.id), [3, 5]);
  assert.deepEqual(alerts.filter((a) => matchesSource(a, 'others')).map((a) => a.id), [4, 6]);
  assert.deepEqual(alerts.filter((a) => matchesSource(a, 'wazuh')).map((a) => a.id), [7]);
  assert.deepEqual(alerts.filter((a) => matchesSource(a, 'examples')).map((a) => a.id), [8]);
  assert.equal(alerts.filter((a) => matchesSource(a, 'all')).length, 7, 'example alerts stay out of All');
  assert.deepEqual(sourceCounts(alerts), { all: 6, elastic: 2, splunk: 1, wazuh: 1, sentinel: 0, others: 2, examples: 1 }, 'closed alerts are not counted; examples only under their tab');
  assert.equal(sourceTab('others'), 'others');
  assert.equal(sourceTab('bogus'), 'all');
  assert.equal(sourceTab(null), 'all');
});

test('source tab status dot follows the connector', () => {
  const sources = [{ name: 'fixtures', ok: true }, { name: 'splunk', ok: true }, { name: 'elastic', ok: false }];
  assert.equal(sourceHealth(sources, 'splunk'), true);
  assert.equal(sourceHealth(sources, 'elastic'), false);
  assert.equal(sourceHealth(sources, 'others'), true, 'fixtures is ok');
  assert.equal(sourceHealth([], 'elastic'), null, 'not configured');
  assert.equal(sourceHealth(sources, 'all'), true);
  assert.equal(sourceHealth([{ name: 'examples', ok: true }, { name: 'wazuh', ok: false }], 'all'), false, 'the examples connector does not make All look healthy');
  assert.equal(sourceHealth([{ name: 'examples', ok: true }], 'examples'), true);
  assert.equal(sourceHealth([{ name: 'examples', ok: true }], 'others'), null);
});

test('the graph follows the source tab (0.9.2)', () => {
  const graph = {
    nodes: [
      { id: 'host:A', alerts: [1, 3], maxSeverity: 'critical' },
      { id: 'user:u', alerts: [1], maxSeverity: 'high' },
      { id: 'host:B', alerts: [3], maxSeverity: 'critical' },
      { id: 'ip:x', alerts: [4], maxSeverity: 'medium' },
    ],
    edges: [
      { from: 'host:A', to: 'user:u', alerts: [1] },
      { from: 'host:A', to: 'host:B', alerts: [3] },
      { from: 'host:A', to: 'ip:x', alerts: [4] },
    ],
  };
  const splunk = filterGraph(graph, alerts.filter((a) => matchesSource(a, 'splunk')), 'splunk');
  assert.deepEqual(splunk.nodes.map((n) => n.id), ['host:A', 'user:u']);
  assert.equal(splunk.nodes[0].maxSeverity, 'high', 'severity recomputed from the kept alerts');
  assert.deepEqual(splunk.nodes[0].alerts, [1]);
  assert.deepEqual(splunk.edges.map((e) => `${e.from}>${e.to}`), ['host:A>user:u'], 'a link shared by both ends but from another source is dropped');
  assert.equal(filterGraph(graph, alerts, 'all'), graph, 'All is the graph itself when nothing is left out');
  const withExample = { nodes: [...graph.nodes, { id: 'host:EX', alerts: [8], maxSeverity: 'medium' }, { id: 'host:A2', alerts: [1, 8], maxSeverity: 'medium' }], edges: [...graph.edges, { from: 'host:EX', to: 'host:A', alerts: [8] }] };
  const all = filterGraph(withExample, alerts.filter((a) => matchesSource(a, 'all')), 'all');
  assert.ok(!all.nodes.some((n) => n.id === 'host:EX'), 'example-only indicators are not on the All graph');
  assert.deepEqual(all.nodes.find((n) => n.id === 'host:A2').alerts, [1]);
  assert.ok(!all.edges.some((e) => e.from === 'host:EX'));
  assert.deepEqual(filterGraph(graph, [], 'elastic').nodes, []);
});
