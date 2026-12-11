import test from 'node:test';
import assert from 'node:assert/strict';
import { pokeStep, onControl, POKE } from '../apps/xr/src/poke-math.js';

const run = (zs, start = { armed: false, until: 0 }) => {
  let state = start, presses = 0, t = 0;
  for (const z of zs) { state = pokeStep(state, z, t += 0.05); if (state.pressed) presses++; }
  return presses;
};

test('a finger moving in from the front presses once', () => {
  assert.equal(run([0.08, 0.04, 0.015, 0.005, 0.0, -0.01]), 1);
});

test('resting on the button does not repeat; pulling back and pushing again does', () => {
  assert.equal(run([0.05, 0.004, 0.003, 0.004, 0.002]), 1);
  assert.equal(run([0.05, 0.004, 0.03, 0.03, 0.03, 0.03, 0.03, 0.03, 0.004]), 2);
});

test('a finger that starts on or behind the button, or reaches from behind, does not press', () => {
  assert.equal(run([0.0, -0.01, 0.003]), 0);
  assert.equal(run([0.05, -0.08]), 0);
});

test('jitter during the cooldown does not double-press', () => {
  assert.equal(run([0.05, 0.004, 0.025, 0.004]), 1);
});

test('edges are forgiving by a few millimetres, scaled to the control', () => {
  assert.ok(onControl(0.104, 0, 0.2, 0.1));
  assert.ok(!onControl(0.12, 0, 0.2, 0.1));
  assert.ok(onControl(0.11, 0, 0.2, 0.1, 0.5), 'a half-size control gets a wider margin in its own units');
  assert.ok(POKE.press < POKE.release);
});
