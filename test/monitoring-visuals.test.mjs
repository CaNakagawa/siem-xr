import assert from 'node:assert/strict';
import test from 'node:test';
import { cardEntity, updateGraphLabels } from '../apps/xr/src/scene/monitoring-labels.js';

test('graph focus keeps related labels and restores the overview when cleared', () => {
  const labels = ['host:lab', 'ip:192.0.2.1', 'domain:example.test']
    .map(nodeId => ({ userData: { nodeId }, material: {} }));
  updateGraphLabels(labels, new Set(['host:lab', 'ip:192.0.2.1']), null, 0.4);
  assert.deepEqual(labels.map(label => label.visible), [true, true, false]);
  updateGraphLabels(labels, null, null, 0.4);
  assert.ok(labels.every(label => label.visible && label.material.opacity === 0.4));
});

test('hover reveals one unrelated label until the pointer leaves, including for an empty selection', () => {
  const labels = ['host:a', 'host:b'].map(nodeId => ({ userData: { nodeId }, material: {} }));
  const selection = new Set();
  for (const [hover, visible] of [['host:a', [true, false]], ['host:b', [false, true]], [null, [false, false]]]) {
    updateGraphLabels(labels, selection, hover, 0.65);
    assert.deepEqual(labels.map(label => label.visible), visible);
    assert.ok(labels.every(label => label.material.opacity === 0.65));
  }
});

test('wall card shows the host first, then masked user or another available entity', () => {
  const ip = { type: 'ip', value: '192.0.2.1' };
  const user = { type: 'user', value: 'a***z' };
  const host = { type: 'host', value: 'LAB-02' };
  assert.equal(cardEntity([ip, user, host]), 'HOST  LAB-02');
  assert.equal(cardEntity([ip, user]), 'USER  a***z');
  assert.equal(cardEntity([ip]), 'IP  192.0.2.1');
  assert.equal(cardEntity([]), '');
});
