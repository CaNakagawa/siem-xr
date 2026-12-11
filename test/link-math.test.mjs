import test from 'node:test';
import assert from 'node:assert/strict';
import { arcLift, quadraticPoint, priorityQueue, queueRowAt, QUEUE_ROWS } from '../apps/xr/src/scene/link-math.js';

test('links start and end on their targets and arc higher for longer spans, within a cap', () => {
  const a = { x: 0, y: 1, z: 0 }, b = { x: 2, y: 1, z: 0 }, c = { x: 1, y: 1.5, z: 0 };
  assert.deepEqual(quadraticPoint(a, c, b, 0, {}), a);
  assert.deepEqual(quadraticPoint(a, c, b, 1, {}), b);
  assert.equal(quadraticPoint(a, c, b, 0.5, {}).y, 1.25);
  assert.ok(arcLift(2) > arcLift(0.5));
  assert.ok(arcLift(50) <= 0.45);
});

test('the priority queue skips closed alerts and orders by severity, then age', () => {
  const alert = (id, severity, minutes, status = 'open') => ({ id, severity, status, time: new Date(Date.UTC(2026, 10, 26, 12, minutes)).toISOString() });
  const queue = priorityQueue([
    alert('low-old', 'low', 0), alert('crit-new', 'critical', 50), alert('crit-old', 'critical', 10),
    alert('crit-closed', 'critical', 0, 'closed'), alert('high', 'high', 5, 'acknowledged'),
  ], 3);
  assert.deepEqual(queue.map((item) => item.id), ['crit-old', 'crit-new', 'high']);
});

test('taps on the idle panel map to priority rows, gaps included, and nothing past the list', () => {
  const v = (y) => 1 - y / QUEUE_ROWS.canvas;
  assert.equal(queueRowAt(v(QUEUE_ROWS.top + 10), 6), 0);
  assert.equal(queueRowAt(v(QUEUE_ROWS.top + QUEUE_ROWS.step + 60), 6), 1);
  assert.equal(queueRowAt(v(QUEUE_ROWS.top + QUEUE_ROWS.height + 8), 6), 0);
  assert.equal(queueRowAt(v(100), 6), -1);
  assert.equal(queueRowAt(v(QUEUE_ROWS.top + 3 * QUEUE_ROWS.step + 10), 3), -1);
});
