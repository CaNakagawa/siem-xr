import test from 'node:test';
import assert from 'node:assert/strict';
import { isAlertThrow, throwStatus, windowOpacity } from '../apps/xr/src/interaction-rules.js';

test('window opacity combines the global and individual settings', () => {
  assert.equal(windowOpacity(0.8, 0.5), 0.4);
  assert.equal(windowOpacity(1, 1), 1);
});

test('combined opacity keeps the documented ten percent floor', () => {
  assert.equal(windowOpacity(0.1, 0.1), 0.1);
  assert.equal(windowOpacity(0.3, 0.3), 0.1);
});

test('a throw uses its dominant camera-relative direction', () => {
  assert.equal(throwStatus(3, -1), 'escalated');
  assert.equal(throwStatus(-1, 3), 'escalated');
  assert.equal(throwStatus(-3, 1), 'acknowledged');
  assert.equal(throwStatus(1, -3), 'closed');
  assert.equal(throwStatus(-2, 2), 'acknowledged');
});

test('only alerts released above the input-specific speed become throws', () => {
  assert.equal(isAlertThrow('alert', 'xr', 1.3), false);
  assert.equal(isAlertThrow('alert', 'xr', 1.31), true);
  assert.equal(isAlertThrow('alert', 'mouse', 2), false);
  assert.equal(isAlertThrow('alert', 'mouse', 2.01), true);
  assert.equal(isAlertThrow('graph', 'xr', 3), false);
});
