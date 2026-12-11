// The palm menu stays on the hand and faces the eyes, but turning the head (rotation without
// moving) changes nothing; it sits to the user's right, ignores tremor, and catches up quickly.

import test from 'node:test';
import assert from 'node:assert/strict';
import * as THREE from '../apps/xr/vendor/three.module.min.js';
import { MenuFollower, FOLLOW } from '../apps/xr/src/scene/menu-follow.js';

const v = (x, y, z) => new THREE.Vector3(x, y, z);
const HEAD = v(0, 1.6, 0);

test('beside the palm, to the right, facing the eyes, upright', () => {
  const follow = new MenuFollower();
  const palm = v(-0.15, 1.25, -0.35), normal = v(0.3, 0.2, 0.93).normalize();
  const pose = follow.update(palm, normal, 0.016, HEAD);
  const front = v(0, 0, 1).applyQuaternion(pose.quaternion);
  const toEye = HEAD.clone().sub(pose.position).normalize();
  assert.ok(front.dot(toEye) > 0.9999, 'faces the eyes (not the palm tilt)');
  assert.ok(Math.abs(v(1, 0, 0).applyQuaternion(pose.quaternion).y) < 1e-6, 'no roll');
  assert.ok(pose.position.x > palm.x + FOLLOW.side * 0.9, "to the user's right");
  assert.ok(pose.position.distanceTo(palm) < FOLLOW.side + 0.1, 'close to the hand');
});

test('turning the head changes nothing: the pose depends on the head position only', () => {
  const a = new MenuFollower(), b = new MenuFollower();
  const palm = v(-0.1, 1.2, -0.3), normal = v(0, 0, 1);
  a.update(palm, normal, 0.016, HEAD);
  b.update(palm, normal, 0.016, HEAD.clone());
  assert.ok(a.position.distanceTo(b.position) < 1e-12 && a.quaternion.angleTo(b.quaternion) < 1e-12);
  const before = a.quaternion.clone();
  a.update(palm, normal, 0.1, v(0.01, 1.6, 0)); // head moves 1 cm sideways: inside the turn dead zone
  assert.ok(a.quaternion.angleTo(before) < 1e-12, 'small head drift ignored');
});

test('tremor is ignored and a real hand move is followed within a few frames', () => {
  const follow = new MenuFollower();
  const normal = v(0, 0, 1);
  const start = follow.update(v(0, 1.2, -0.3), normal, 0.016, HEAD).position.clone();
  for (let i = 0; i < 60; i++) follow.update(v(0.0015 * Math.sin(i), 1.2, -0.3), normal, 0.016, HEAD);
  assert.ok(follow.position.distanceTo(start) < 1e-9, '1.5 mm jitter ignored');
  for (let i = 0; i < 10; i++) follow.update(v(0.1, 1.2, -0.3), normal, 0.016, HEAD);
  const goal = follow.target(v(0.1, 1.2, -0.3), normal, HEAD).position;
  assert.ok(follow.position.distanceTo(goal) < 0.02, `close after 10 frames (${follow.position.distanceTo(goal).toFixed(3)} m)`);
});
