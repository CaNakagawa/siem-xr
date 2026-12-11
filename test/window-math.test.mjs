import test from 'node:test';
import assert from 'node:assert/strict';
import { resizeScale, wheelScale, floorHeading, SCALE_LIMITS } from '../apps/xr/src/scene/window-math.js';

test('dragging a corner away from the centre grows the window in proportion, within limits', () => {
  assert.equal(resizeScale(1, 0.5, 0.75), 1.5);
  assert.equal(resizeScale(1.2, 0.6, 0.3), 0.6);
  assert.equal(resizeScale(1, 0.5, 50), SCALE_LIMITS.max);
  assert.equal(resizeScale(1, 0.5, 0), SCALE_LIMITS.min);
  assert.ok(Number.isFinite(resizeScale(1, 0, 0.1)), 'a press on the centre itself does not divide by zero');
});

test('the mouse wheel grows on scroll up, shrinks on scroll down, and stays within limits', () => {
  assert.ok(wheelScale(1, -100) > 1);
  assert.ok(wheelScale(1, 100) < 1);
  assert.equal(wheelScale(2.9, -5000), SCALE_LIMITS.max);
  assert.equal(wheelScale(0.5, 5000), SCALE_LIMITS.min);
});

test('old graph poses keep their floor heading across pitch, including an edge-on disc', () => {
  for (const yaw of [-2.4, 0, 1.9]) {
    for (const pitch of [-Math.PI / 2, -0.9, 0, 1.1, Math.PI / 2]) {
      const cy = Math.cos(yaw / 2), sy = Math.sin(yaw / 2);
      const cp = Math.cos(pitch / 2), sp = Math.sin(pitch / 2);
      assert.ok(Math.abs(floorHeading({ x: cy * sp, y: sy * cp, z: -sy * sp, w: cy * cp }) - yaw) < 1e-9);
    }
  }
});
