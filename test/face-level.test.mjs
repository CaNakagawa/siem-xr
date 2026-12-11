// The graph turns toward the analyst around the vertical only (upright to the floor), from any
// side and height, inside a rotated workspace, and keeps its heading when the eye is right above.

import test from 'node:test';
import assert from 'node:assert/strict';
import * as THREE from '../apps/xr/vendor/three.module.min.js';
import { faceViewerLevel } from '../apps/xr/src/scene/frames.js';

const near = (a, b, msg) => assert.ok(Math.abs(a - b) < 1e-6, `${msg}: ${a} vs ${b}`);

function setup(eye, at, parentYaw = 0) {
  const scene = new THREE.Scene();
  const parent = new THREE.Group(); parent.rotation.y = parentYaw; scene.add(parent);
  const root = new THREE.Group(); parent.add(root);
  root.position.copy(parent.worldToLocal(at.clone()));
  const camera = new THREE.PerspectiveCamera(); camera.position.copy(eye); scene.add(camera);
  scene.updateMatrixWorld(true);
  return { root, camera, scene };
}

test('faces the eye horizontally and stays upright, even from above or below', () => {
  for (const [eye, at] of [
    [new THREE.Vector3(0, 1.6, 0), new THREE.Vector3(0, 1.4, -1.5)],
    [new THREE.Vector3(2, 2.4, 1), new THREE.Vector3(-1, 0.6, -1)], // eye well above, off to the side
    [new THREE.Vector3(-1, 0.3, 2), new THREE.Vector3(0.5, 1.8, -0.5)], // eye below
  ]) {
    for (const parentYaw of [0, 1.1]) {
      const { root, camera, scene } = setup(eye, at, parentYaw);
      faceViewerLevel(root, camera);
      scene.updateMatrixWorld(true);
      const up = new THREE.Vector3(0, 1, 0).applyQuaternion(root.getWorldQuaternion(new THREE.Quaternion()));
      near(up.y, 1, 'world up kept');
      const front = new THREE.Vector3(0, 0, 1).applyQuaternion(root.getWorldQuaternion(new THREE.Quaternion()));
      const toEye = new THREE.Vector3(eye.x - at.x, 0, eye.z - at.z).normalize();
      near(front.y, 0, 'front is level');
      near(front.dot(toEye), 1, 'front points at the eye horizontally');
    }
  }
});

test('keeps its heading when the eye is straight above', () => {
  const { root, camera } = setup(new THREE.Vector3(0, 3, -1), new THREE.Vector3(0, 1, -1));
  root.rotation.y = 0.7;
  faceViewerLevel(root, camera);
  near(root.rotation.y, 0.7, 'heading unchanged');
});
