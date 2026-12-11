// Finger presses (0.9.4): alert cards, the details screen and graph nodes take presses with the
// index fingertip, not only menus; a pinching hand leaves cards and nodes to its near grab.

import test from 'node:test';
import assert from 'node:assert/strict';
import * as THREE from '../apps/xr/vendor/three.module.min.js';
import { FingerPoke } from '../apps/xr/src/poke.js';

const tip = (z, x = 0, y = 0) => ({ id: 0, active: true, position: new THREE.Vector3(x, y, z) });

function pressSequence(object, zs, pinching = () => false) {
  const poke = new FingerPoke();
  const pressed = [];
  zs.forEach((z, i) => poke.update(i * 0.05, [tip(z)], [object], (o) => pressed.push(o), pinching));
  return pressed.length;
}

test('an alert card and the details screen take a finger press', () => {
  for (const kind of ['alert', 'panel']) {
    const card = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.12));
    card.userData = { kind };
    assert.equal(pressSequence(card, [0.05, 0.02, 0.004, -0.005]), 1, kind);
  }
});

test('a graph node (sphere) is pressed when the fingertip enters it', () => {
  const node = new THREE.Mesh(new THREE.SphereGeometry(1, 8, 6));
  node.scale.setScalar(0.025);
  node.userData = { kind: 'node' };
  assert.equal(pressSequence(node, [0.1, 0.06, 0.03, 0.01]), 1);
  assert.equal(pressSequence(node, [0.1, 0.08, 0.07]), 0, 'a finger passing near does not press');
});

test('a pinching hand does not press cards or nodes (its pinch holds them), but still presses buttons', () => {
  const card = new THREE.Mesh(new THREE.PlaneGeometry(0.2, 0.12));
  card.userData = { kind: 'alert' };
  assert.equal(pressSequence(card, [0.05, 0.02, 0.004], () => true), 0);
  const button = new THREE.Mesh(new THREE.PlaneGeometry(0.1, 0.05));
  button.userData = { kind: 'menu' };
  assert.equal(pressSequence(button, [0.05, 0.02, 0.004], () => true), 1);
});
