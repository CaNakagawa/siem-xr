// Gesture rules from the 2026-12-07 headset test: pinching a graph node to drag it must not open
// its hunt options and a node starts moving with little hand travel. 2026-12-10: an item held
// between the fingers follows the hand 1:1; only the ray carry is amplified.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as THREE from '../apps/xr/src/three.js';
import { Gestures, TAP_MAX, carryGain, farGain, visibleHit } from '../apps/xr/src/gestures.js';

function setup() {
  const camera = new THREE.PerspectiveCamera();
  camera.position.set(0, 0, 0); camera.lookAt(0, 0, -1); camera.updateMatrixWorld();
  const scene = new THREE.Scene();
  const node = new THREE.Mesh(new THREE.SphereGeometry(0.05), new THREE.MeshBasicMaterial());
  node.position.set(0, 0, -1); node.userData = { kind: 'node', id: 'host:a' };
  scene.add(node); scene.updateMatrixWorld(true);
  const events = { taps: [], held: [], moved: [] };
  const gestures = new Gestures({
    camera, targets: () => [node], graphRoot: new THREE.Group(),
    grabFor: (object) => (object.userData.kind === 'node' ? { root: object, kind: 'node', drag: (world) => events.moved.push(world.clone()) } : null),
    on: { tap: (object) => events.taps.push(object), heldStill: (grab) => events.held.push(grab.kind), grab() {}, drop() {} },
  });
  // A hand ray from the hand towards -z; the hand can move.
  const hand = new THREE.Vector3(0, 0, 0);
  const pointer = {
    type: 'xr', isHand: true,
    origin: () => hand.clone(),
    setRay(raycaster) { raycaster.set(hand.clone(), new THREE.Vector3(0, 0, -1)); },
  };
  return { gestures, pointer, hand, events };
}

test('a quick pinch on a graph node is a tap (opens its hunt options)', () => {
  const { gestures, pointer, events } = setup();
  gestures.down(pointer, 10);
  gestures.up(pointer, 10 + TAP_MAX / 2);
  assert.equal(events.taps.length, 1);
  assert.equal(events.taps[0].userData.kind, 'node');
});

test('a long still pinch on a graph node is not a tap: it shows the drag hint instead', () => {
  const { gestures, pointer, events } = setup();
  gestures.down(pointer, 10);
  gestures.update(10 + TAP_MAX / 2);
  gestures.up(pointer, 10 + TAP_MAX + 0.2);
  assert.equal(events.taps.length, 0);
  assert.deepEqual(events.held, ['node']);
});

test('a graph node starts moving with a small hand motion (below the usual drag threshold)', () => {
  const { gestures, pointer, hand, events } = setup();
  gestures.down(pointer, 10);
  hand.x = 0.015; // 1.5 cm: under the 2.5 cm a window or card needs at 1 m
  gestures.update(10.1);
  assert.ok(events.moved.length > 0, 'the node is being dragged');
  gestures.up(pointer, 10.2);
  assert.equal(events.taps.length, 0);
});

test('carry gain: fingers 1:1, the ray faster the further the item, the mouse never', () => {
  assert.equal(carryGain({ hand: true, near: true, distance: 0 }), 1);
  assert.equal(carryGain({ hand: true, near: true, distance: 3 }), 1, 'a near grab is 1:1 whatever the distance');
  assert.equal(carryGain({ hand: true, near: false, distance: 0.3 }), 1, 'the ray up close stays 1:1');
  assert.ok(Math.abs(carryGain({ hand: true, near: false, distance: 2 }) - 2.12) < 1e-9);
  assert.equal(carryGain({ hand: true, near: false, distance: 8 }), 2.6, 'capped');
  assert.equal(carryGain({ hand: false, near: false, distance: 5 }), 1, 'mouse');
});

/** A card at `z`, carried by a hand that pinches at it (near) or points the ray at it. */
function carrySetup(z, { near, flings = [] }) {
  const camera = new THREE.PerspectiveCamera();
  camera.position.set(0, 0, 0); camera.lookAt(0, 0, -1); camera.updateMatrixWorld();
  const scene = new THREE.Scene();
  const card = new THREE.Mesh(new THREE.PlaneGeometry(0.3, 0.2), new THREE.MeshBasicMaterial());
  card.position.set(0, 0, z); card.userData = { kind: 'alert' };
  scene.add(card); scene.updateMatrixWorld(true);
  const grab = { root: card, kind: 'alert' };
  const hand = new THREE.Vector3(0, 0, 0);
  const gestures = new Gestures({
    camera, targets: () => [card], graphRoot: new THREE.Group(),
    grabFor: (object) => (object === card ? grab : null),
    nearGrab: near ? () => ({ object: card, grab }) : null,
    on: { grab() {}, drop() {}, tap() {}, fling: (g, status) => flings.push(status) },
  });
  const pointer = {
    type: 'xr', isHand: true,
    origin: () => hand.clone(),
    setRay(raycaster) { raycaster.set(hand.clone(), new THREE.Vector3(0, 0, -1)); },
    // The pinch is at the fingertips, just in front of the card when pinching near it.
    pinchPoint: (out) => out.set(hand.x, hand.y, near ? z : hand.z - 0.1),
  };
  return { gestures, pointer, hand, card };
}

test('held between the fingers, a card follows the hand exactly (no gain)', () => {
  const { gestures, pointer, hand, card } = carrySetup(-0.4, { near: true });
  gestures.down(pointer, 10);
  hand.set(0.1, 0.05, 0); // 10 cm right, 5 cm up
  gestures.update(10.05);
  gestures.up(pointer, 10.6); // slow release: a drop, not a throw
  assert.ok(Math.abs(card.position.x - 0.1) < 1e-6, `x ${card.position.x}`);
  assert.ok(Math.abs(card.position.y - 0.05) < 1e-6, `y ${card.position.y}`);
});

test('carried with the ray from 2 m, a card moves further than the hand (far gain)', () => {
  const { gestures, pointer, hand, card } = carrySetup(-2, { near: false });
  gestures.down(pointer, 10);
  hand.set(0.1, 0, 0);
  gestures.update(10.05);
  gestures.up(pointer, 10.6);
  assert.ok(Math.abs(card.position.x - 0.1 * farGain(2)) < 1e-6, `x ${card.position.x}`);
});

// 2026-12-10: while a card is carried its throw directions are shown, and the one a release would
// pick lights up. The preview must use the release's own rule, or the hint would lie.
test('throw preview: nothing while slow; the lit direction is what the release does', () => {
  for (const [dx, dy, expected] of [[-0.3, 0, 'acknowledged'], [0.3, 0, 'escalated'], [0, 0.3, 'escalated'], [0, -0.3, 'closed']]) {
    const flings = [];
    const { gestures, pointer, hand } = carrySetup(-0.4, { near: true, flings });
    gestures.down(pointer, 10);
    let t = 10;
    for (let i = 1; i <= 10; i++) { // a slow carry, one frame every 20 ms: 25 cm/s (past the drag threshold)
      t += 0.02; hand.set(0.005 * i, 0, 0); gestures.update(t);
    }
    assert.equal(gestures.throwPreview(t), null, 'a slow carry previews no throw');
    const from = hand.clone();
    for (let i = 1; i <= 5; i++) { // then 6 cm a frame: 3 m/s, above the throw speed
      t += 0.02; hand.set(from.x + dx * i / 5, dy * i / 5, 0); gestures.update(t);
    }
    assert.equal(gestures.throwPreview(t), expected, `${dx},${dy}`);
    gestures.up(pointer, t);
    assert.deepEqual(flings, [expected], 'the release does what the preview showed');
  }
});

test('throw preview: a mouse that stopped moving previews nothing', () => {
  const { gestures, pointer, hand } = carrySetup(-0.4, { near: true });
  gestures.down(pointer, 10);
  hand.set(-0.3, 0, 0);
  gestures.update(10.1);
  assert.equal(gestures.throwPreview(10.1), 'acknowledged');
  assert.equal(gestures.throwPreview(10.5), null, 'no sample for 0.4 s: the hand stopped');
});

// 2026-12-11 (analyst profiles): a node menu is drawn without the depth test, but a press on its
// rows went to a graph node nearer the camera, so another node's menu opened instead of the search.
test('visibleHit: the press goes to what is drawn on top, not to the nearest object', () => {
  const hit = (name, distance, { onTop = false, order = 0, kind, pickAs } = {}) => ({ distance, object: { name, renderOrder: order, material: { depthTest: !onTop }, userData: { kind, pickAs } } });
  const node = hit('node', 1.76, { kind: 'node' });
  const menu = hit('menu row', 1.82, { onTop: true, order: 20, kind: 'nodemenu' });
  assert.equal(visibleHit([node, menu]).object.name, 'menu row');
  assert.equal(visibleHit([node, hit('panel', 2)]).object.name, 'node', 'depth-tested objects: the nearest');
  assert.equal(visibleHit([]), null);
  // A graph label stands for its own node, even over a neighbouring node, but not over a panel.
  const own = { name: 'host node' };
  const label = hit('label', 1.8, { pickAs: own });
  assert.equal(visibleHit([node, label]).object, own);
  assert.equal(visibleHit([hit('panel', 1.5), label]).object.name, 'panel');
  assert.equal(visibleHit([node, label, menu]).object.name, 'menu row', 'an open menu still wins');
  // A related-alert marker ("⚠ 3 other alerts") stands for itself: it wins over the node behind its text.
  const marker = hit('marker', 1.9, { kind: 'relatedAlert' });
  marker.object.userData.pickAs = marker.object;
  assert.equal(visibleHit([node, marker]).object.name, 'marker');
});
