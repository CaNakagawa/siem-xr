import test from 'node:test';
import assert from 'node:assert/strict';
import { VIEW_ACTION_ROWS, viewStepDisabled } from '../apps/xr/src/scene/viewpanel-layout.js';

test('text size, font and effects have distinct rows and all four quality levels share one row', () => {
  const rowOf = action => VIEW_ACTION_ROWS.findIndex(row => row.some(([id]) => id === action));
  const rows = ['text', 'font', null, 'effects:Low'].map(rowOf);
  assert.ok(rows.every(index => index >= 0));
  assert.equal(new Set(rows).size, rows.length);
  assert.deepEqual(VIEW_ACTION_ROWS[rowOf('effects:Low')].map(([id]) => id),
    ['effects:Low', 'effects:Medium', 'effects:High', 'effects:Auto']);
  assert.ok(rowOf('close') >= 0);
});

test('Mixed reality opacity steppers disable at their visible limits', () => {
  assert.equal(viewStepDisabled('immersion', '-', { immersion: 0, immersionLocked: false }), true);
  assert.equal(viewStepDisabled('immersion', '+', { immersion: 1, immersionLocked: false }), true);
  assert.equal(viewStepDisabled('immersion', '+', { immersion: 0.8, immersionLocked: true }), true);
  assert.equal(viewStepDisabled('wall', '-', { windows: { wall: 0.1 } }), true);
  assert.equal(viewStepDisabled('wall', '+', { windows: { wall: 0.9 } }), false);
});
