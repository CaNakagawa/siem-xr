import test from 'node:test';
import assert from 'node:assert/strict';
import { buildGraph, getPath, makeAlert, maskValue, normalizeSeverity, normalizeTechniques } from '../packages/schema/index.mjs';

test('severity from words, 1-5 scales, and 0-100 scores', () => {
  assert.equal(normalizeSeverity('Critical'), 'critical');
  assert.equal(normalizeSeverity('informational'), 'low');
  assert.equal(normalizeSeverity('warning'), 'medium');
  assert.equal(normalizeSeverity(4), 'critical');
  assert.equal(normalizeSeverity(3), 'high');
  assert.equal(normalizeSeverity('73'), 'high');
  assert.equal(normalizeSeverity(undefined, 95), 'critical');
  assert.equal(normalizeSeverity(undefined), 'medium');
});

test('getPath reads nested, dotted-key, and mixed documents', () => {
  assert.equal(getPath({ host: { name: 'a' } }, 'host.name'), 'a');
  assert.equal(getPath({ 'host.name': 'b' }, 'host.name'), 'b');
  assert.equal(getPath({ kibana: { 'alert.rule.name': 'c' } }, 'kibana.alert.rule.name'), 'c');
  assert.equal(getPath({ 'kibana.alert': { rule: { name: 'd' } } }, 'kibana.alert.rule.name'), 'd');
  assert.equal(getPath({ host: {} }, 'host.name'), undefined);
});

test('techniques from strings, arrays, and nested threat objects', () => {
  assert.deepEqual(normalizeTechniques('T1059.001, t1027 junk'), ['T1027', 'T1059.001']);
  assert.deepEqual(normalizeTechniques([{ technique: [{ id: 'T1003', subtechnique: [{ id: 'T1003.001' }] }] }]), ['T1003', 'T1003.001']);
});

test('makeAlert drops unknown fields and empty or duplicate entities', () => {
  const alert = makeAlert({
    source: 's', sourceRef: '1', title: 'x', severity: 'high', time: '2026-01-01T00:00:00Z', raw: 'secret',
    entities: [{ type: 'host', value: 'h1' }, { type: 'host', value: 'h1' }, { type: 'ip', value: ['192.0.2.1', ''] }, { type: 'bogus', value: 'z' }, { type: 'user', value: undefined }],
  });
  assert.equal(alert.id, 's:1');
  assert.equal(alert.raw, undefined);
  assert.deepEqual(alert.entities, [{ type: 'host', value: 'h1' }, { type: 'ip', value: '192.0.2.1' }]);
  assert.equal(alert.status, 'open');
});

test('graph links entities of the same alert in type order', () => {
  const alerts = [
    makeAlert({ source: 's', sourceRef: '1', severity: 'critical', entities: [{ type: 'ip', value: '192.0.2.1' }, { type: 'host', value: 'h1' }, { type: 'user', value: 'u1' }] }),
    makeAlert({ source: 's', sourceRef: '2', severity: 'low', entities: [{ type: 'host', value: 'h1' }] }),
  ];
  const graph = buildGraph(alerts);
  assert.equal(graph.nodes.length, 3);
  assert.deepEqual(graph.edges.map((edge) => edge.id).sort(), ['host:h1->ip:192.0.2.1', 'user:u1->host:h1']);
  const host = graph.nodes.find((node) => node.id === 'host:h1');
  assert.equal(host.alerts.length, 2);
  assert.equal(host.maxSeverity, 'critical');
});

test('masking is stable, keeps domains and NetBIOS prefixes, and hides the name', () => {
  const a = maskValue('ana.lima@example.test', 'salt');
  assert.equal(a, maskValue('ana.lima@example.test', 'salt'));
  assert.match(a, /^an\*\*\*#[0-9a-f]{4}@example\.test$/);
  assert.match(maskValue('CORP\\svc-backup', 'salt'), /^CORP\\sv\*\*\*#[0-9a-f]{4}$/);
  assert.notEqual(maskValue('x', 'salt1'), maskValue('x', 'salt2'));
});
