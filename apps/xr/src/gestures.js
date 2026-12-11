// Gestures shared by hands, controllers, and the mouse. Every pointer is a ray: a pinch or a
// trigger press on the headset, a mouse button on the desktop.
//
//   tap (press and release without moving)  -> select what is under the ray
//   press on a card and drag                -> carry the card; release to leave it there
//   drag a card and throw it                -> right or up: escalate, left: acknowledge, down: close
//   press on the detail panel or a node     -> carry the panel or the whole graph
//   two pointers held, pulled apart/turned  -> scale the window used last (or the one both hold); turn the graph
//   press on empty space and swipe sideways -> next or previous page of the wall (headset)
//   pinch with the hand at a card, node or window -> carry it directly (near grab, 0.9.0)
//   pinch and hold still on a window's content -> carry that window (0.9.0)
//
// 0.9.0: head turns no longer count as hand motion. On the headset the drag threshold and the
// page swipe use the hand's own position, not the far end of the ray: the Quest derives the hand
// ray from an estimated shoulder, so turning the head swings the ray while the hand is still.

import { isAlertThrow, throwStatus } from './interaction-rules.js';
import * as THREE from './three.js';

const DRAG_START = 0.02; // minimum metres the grab point moves before a hold becomes a drag
const DRAG_START_PER_METRE = 0.025; // plus this much per metre of distance, to ignore hand tremor
const SWIPE_SPEED = 0.6; // m/s sideways of the hand itself for a page swipe on empty space
const SWIPE_DISTANCE = 0.12; // metres the hand travels sideways for a page swipe
const HAND_MOVE = 0.012; // metres the hand itself moves before a headset hold counts as moved
const MAX_TURN = 0.3; // radians: a press during which the head turned more is not a swipe
const HOLD_GRAB = 0.5; // seconds holding a pinch still on a window's content before carrying it
// 0.9.2: carrying with the ray from afar moves the item further than the ray end moved, so a small
// hand motion repositions a far icon or window quickly: 1x up close, rising 0.7x per metre, at most 2.6x.
export const FAR_GAIN = { perMetre: 0.7, max: 2.6 };
export const farGain = (distance) => Math.min(FAR_GAIN.max, 1 + FAR_GAIN.perMetre * Math.max(0, distance - 0.4));
/**
 * How much a carried item moves per metre of hand (or ray end) motion. Only the headset ray
 * carry is amplified. An item held between the fingers (near grab) follows the hand exactly:
 * the owner's rule after the 2026-12-10 headset use ("pegar com os dedos tem que seguir a
 * movimentação das mãos"); the 1.35 near gain of 2026-12-07 made a held item run ahead of the
 * hand. The mouse is never amplified.
 */
export const carryGain = ({ hand = false, near = false, distance = 0 } = {}) => (hand && !near ? farGain(distance) : 1);

/**
 * Of the ray's hits (nearest first), the one drawn on top. A menu drawn without the depth test
 * shows over a nearer graph node, so the press goes to the menu row the analyst sees, not to the
 * node hidden under it: the last drawn of the nearest depth-tested hit and every hit drawn
 * without the depth test (higher render order, then nearer). A hit marked `pickAs` (a graph
 * label) stands for that object, and wins over graph nodes in front of it: the analyst taps the
 * name they read, even where the label sits over a neighbouring node.
 */
export function visibleHit(hits) {
  const labelAt = hits.findIndex((hit) => hit.object.userData?.pickAs);
  if (labelAt > 0 && hits.slice(0, labelAt).every((hit) => hit.object.userData?.kind === 'node')) {
    hits = [hits[labelAt], ...hits.slice(0, labelAt), ...hits.slice(labelAt + 1)];
  }
  let best = null;
  let firstTested = false;
  for (const hit of hits) {
    const onTop = hit.object.material?.depthTest === false;
    if (!onTop) { if (firstTested) continue; firstTested = true; }
    if (!best || (hit.object.renderOrder || 0) > (best.object.renderOrder || 0)) best = hit;
  }
  if (!best) return null;
  const owner = best.object.userData?.pickAs;
  return owner ? { ...best, object: owner } : best;
}
// A pinch held longer than this on something that can be carried (a graph node, a card) is a
// carry that did not move, not a tap: releasing it does not open the node's hunt options.
export const TAP_MAX = 0.4;
// A graph node starts moving with half the usual hand travel (it is small and meant to be dragged).
const NODE_DRAG = 0.5;
const SAMPLE_WINDOW = 0.12; // seconds of motion used to measure release speed
const SCALE_RANGE = [0.4, 3];

export class Gestures {
  /**
   * @param {object} options
   * @param {THREE.Camera} options.camera
   * @param {() => THREE.Object3D[]} options.targets pickable objects
   * @param {(object) => ({root, kind, face}|null)} options.grabFor what a press on `object` carries
   * @param {THREE.Object3D} options.graphRoot scaled and turned by two-pointer gestures
   * @param {(pointer, point) => ({object, grab}|null)} [options.nearGrab] what a hand pinching at `point` holds directly
   * @param {(object) => (grab|null)} [options.holdGrab] the window carried by a held pinch on `object`
   * @param {object} options.on callbacks: tap(object), grab(grab), drop(grab), fling(grab, status, velocity), page(delta), transformEnd()
   */
  constructor({ camera, targets, grabFor, graphRoot, on, nearGrab, holdGrab }) {
    this.camera = camera;
    this.targets = targets;
    this.grabFor = grabFor;
    this.nearGrab = nearGrab;
    this.holdGrab = holdGrab;
    this.graphRoot = graphRoot;
    this.on = on;
    this.hits=[];
    this.raycaster = new THREE.Raycaster();
    this.pressed = new Set();
    this.twoHand = null;
    this.tmp = { point: new THREE.Vector3(), world: new THREE.Vector3(), cam: new THREE.Vector3(), face: new THREE.Vector3(), right: new THREE.Vector3(), up: new THREE.Vector3(), hand: new THREE.Vector3(), dir: new THREE.Vector3() };
  }

  /** Cast the pointer's ray and return the hit the analyst sees under it, or null. */
  cast(pointer) {
    pointer.setRay(this.raycaster);
    this.hits.length=0;
    return visibleHit(this.raycaster.intersectObjects(this.targets(),false,this.hits));
  }

  rayPoint(distance, out) {
    return out.copy(this.raycaster.ray.origin).addScaledVector(this.raycaster.ray.direction, distance);
  }

  /** Returns the press, so the caller can tell whether it carries something. */
  down(pointer, time) {
    const rayHit = this.cast(pointer);
    let hit = rayHit;
    let grab = hit ? this.grabFor(hit.object) : null;
    // A hand pinching right at something holds it directly, wherever the ray points.
    const pinch = pointer.pinchPoint?.(new THREE.Vector3()) || null;
    const near = pinch && this.nearGrab ? this.nearGrab(pointer, pinch) : null;
    if (near) { hit = { object: near.object, distance: 0 }; grab = near.grab; }
    const distance = hit && !near ? hit.distance : 1.5;
    const start = near ? pinch.clone() : this.rayPoint(distance, new THREE.Vector3());
    pointer.samplePool ||= Array.from({length:128},()=>({time:0,position:new THREE.Vector3()}));
    const press = { pool:pointer.samplePool, nextSample:0, time, hit, object: hit?.object || null, grab, distance, start, near: Boolean(near), rayHit, dragging: false, moved: false, consumed: false, samples: [], offset: new THREE.Vector3(),
      hand: pointer.type === 'xr' ? pointer.origin().clone() : null, yaw: this.headYaw(), turned: false, handSamples: [] };
    if (grab) press.offset.copy(grab.root.getWorldPosition(this.tmp.world)).sub(start);
    if (press.hand) press.handSamples.push({ time, position: press.hand.clone() });
    press.samples.push({ time, position: grab ? grab.root.getWorldPosition(new THREE.Vector3()) : start.clone() });
    pointer.press = press;
    this.on.press?.(press.object,true);
    this.pressed.add(pointer);

    // Two pointers held at once always zoom: a window either hand holds is scaled; otherwise the
    // window used last (the graph by default). A pinch on a window's content counts as
    // that window (zoomTarget decides). A card being carried is dropped.
    if (this.pressed.size === 2) {
      const [a, b] = [...this.pressed];
      const ga = a.press.grab, gb = b.press.grab;
      const held = [ga, gb].find((g) => g && g.kind !== 'alert' && g.kind !== 'graph' && g.kind !== 'node')?.root;
      const target = held || this.zoomTarget?.(a.press.object, b.press.object) || this.graphRoot;
      for (const p of [a, b]) {
        if (p.press.dragging) this.on.drop?.(p.press.grab);
        p.press.dragging = false;
        p.press.consumed = true;
      }
      this.twoHand = {
        a, b,
        distance: Math.max(a.origin().distanceTo(b.origin()), 0.05),
        angle: this.yawBetween(a.origin(), b.origin()),
        target,
        turn: target === this.graphRoot,
        scale: target.scale.x,
        rotation: target.rotation.y,
      };
      this.on.zoomStart?.(target);
    }
    return press;
  }

  /** The head's heading around the vertical (radians). */
  headYaw() {
    this.camera.getWorldDirection(this.tmp.dir);
    return Math.atan2(this.tmp.dir.x, this.tmp.dir.z);
  }

  yawBetween(a, b) {
    return Math.atan2(b.z - a.z, b.x - a.x);
  }

  /** Call every frame. */
  update(time) {
    if (this.twoHand) {
      const { a, b } = this.twoHand;
      const distance = Math.max(a.origin().distanceTo(b.origin()), 0.05);
      const scale = THREE.MathUtils.clamp(this.twoHand.scale * (distance / this.twoHand.distance), ...SCALE_RANGE);
      this.twoHand.target.scale.setScalar(scale);
      this.on.zoom?.(this.twoHand.target, scale);
      if (this.twoHand.turn) this.twoHand.target.rotation.y = this.twoHand.rotation - (this.yawBetween(a.origin(), b.origin()) - this.twoHand.angle);
      return;
    }
    // XR input poses arrive with each frame; the mouse is sampled from its own events (see step).
    for (const pointer of this.pressed) this.step(pointer, time, pointer.type === 'xr');
  }

  /**
   * Follow one held pointer: start a drag once it moves, carry the grabbed object, and, when
   * `record` is set, add a motion sample at `time`. The desktop calls this from pointer events
   * with the event's timestamp, which stays accurate when rendering is slow.
   */
  step(pointer, time, record = true) {
    const press = pointer.press;
    if (!press || press.consumed) return;
    pointer.setRay(this.raycaster);
    // A near grab follows the pinch itself; everything else follows the ray at its starting distance.
    const point = press.near ? (pointer.pinchPoint?.(this.tmp.point) || this.rayPoint(press.distance, this.tmp.point)) : this.rayPoint(press.distance, this.tmp.point);
    const yawChange = Math.abs(Math.atan2(Math.sin(this.headYaw() - press.yaw), Math.cos(this.headYaw() - press.yaw)));
    if (yawChange > MAX_TURN) press.turned = true;
    if (press.hand) {
      // Headset: only the hand's own motion counts, so turning the head does not end a tap or start a drag.
      const hand = pointer.origin();
      if (record) {
        press.handSamples.push({ time, position: hand.clone() });
        while (press.handSamples.length > 2 && time - press.handSamples[1].time > SAMPLE_WINDOW * 3) press.handSamples.shift();
      }
      const easy = press.grab?.kind === 'node' ? NODE_DRAG : 1;
      if (hand.distanceTo(press.hand) > HAND_MOVE * easy && point.distanceTo(press.start) > easy * (press.near ? DRAG_START / 2 : Math.max(DRAG_START, DRAG_START_PER_METRE * press.distance))) press.moved = true;
      // Holding a pinch still on a window's content picks up that window.
      if (!press.grab && !press.moved && !press.holdChecked && press.object && this.holdGrab && time - press.time > HOLD_GRAB) {
        const grab = this.holdGrab(press.object);
        if (grab) {
          press.grab = grab;
          press.start.copy(point);
          press.offset.copy(grab.root.getWorldPosition(this.tmp.world)).sub(point);
          press.moved = true;
        } else press.holdChecked = true;
      }
    } else if (point.distanceTo(press.start) > Math.max(DRAG_START, DRAG_START_PER_METRE * press.distance)) press.moved = true;
    if (press.grab && press.moved && !press.dragging) {
      press.dragging = true;
      this.on.grab?.(press.grab);
    }
    if (press.dragging) {
      const { root, face, drag } = press.grab;
      // Headset ray carry: amplify the motion from where the drag started (more from afar).
      // A near grab (held between the fingers) follows the hand 1:1.
      press.gain = carryGain({ hand: Boolean(press.hand), near: press.near, distance: press.distance });
      if (press.gain !== 1) point.sub(press.start).multiplyScalar(press.gain).add(press.start);
      const world = this.tmp.world.copy(point).add(press.offset);
      // A grab with its own drag (resize handles, single graph nodes) decides what moving means.
      if (drag) drag(world, point, press);
      else root.position.copy(root.parent ? root.parent.worldToLocal(world) : world);
      this.camera.getWorldPosition(this.tmp.cam);
      // 'camera' turns the window to face the analyst in yaw and pitch (lookAt keeps it upright).
      if (face === 'camera') root.lookAt(this.tmp.cam);
      else if (face === 'yaw') { // turn around the vertical only: faces the analyst, upright to the floor
        const at = root.getWorldPosition(this.tmp.face);
        if (Math.hypot(this.tmp.cam.x - at.x, this.tmp.cam.z - at.z) > 0.05) root.lookAt(this.tmp.cam.x, at.y, this.tmp.cam.z);
      }
      if (record) this.sample(press, time, root.getWorldPosition(this.tmp.world));
    } else if (!press.grab && record) {
      this.sample(press,time,point);
    }
  }

  sample(press, time, position) {
    if(press.samples.length>=press.pool.length)press.samples.shift();
    const sample=press.pool[press.nextSample];
    press.nextSample=(press.nextSample+1)%press.pool.length;
    sample.time=time;sample.position.copy(position);
    press.samples.push(sample);
    // Keep one sample older than the window, so the measured span always covers it even at low frame rates.
    while (press.samples.length > 2 && time - press.samples[1].time > SAMPLE_WINDOW) press.samples.shift();
  }

  velocity(press) {
    const { samples } = press;
    if (samples.length < 2) return new THREE.Vector3();
    const first = samples[0];
    const last = samples[samples.length - 1];
    const dt = Math.max(last.time - first.time, 1 / 120);
    return last.position.clone().sub(first.position).divideScalar(dt);
  }

  /**
   * While an alert card is carried: the status a release at `time` would give ('escalated',
   * 'acknowledged', 'closed'), or null when the hand is too slow for a throw. Same rule as the
   * release (hand speed, not the amplified carry), so the lit hint is what will happen.
   */
  throwPreview(time) {
    for (const pointer of this.pressed) {
      const press = pointer.press;
      if (!press?.dragging || press.grab?.kind !== 'alert' || press.consumed) continue;
      const last = press.samples[press.samples.length - 1];
      if (!last || time - last.time > SAMPLE_WINDOW) return null; // the mouse stopped: no new samples
      const velocity = this.velocity(press).divideScalar(press.gain || 1);
      if (!isAlertThrow('alert', pointer.type, velocity.length())) return null;
      const { right, up } = this.screenAxes(velocity);
      return throwStatus(right, up);
    }
    return null;
  }

  /** Sideways hand travel (metres, + is right) of a press if it was a swipe, else 0. */
  handSwipe(press) {
    if (press.turned || press.handSamples.length < 2) return 0;
    const samples = press.handSamples;
    const last = samples[samples.length - 1];
    let first = samples[0];
    for (const sample of samples) if (last.time - sample.time <= SAMPLE_WINDOW * 3) { first = sample; break; }
    const { right } = this.screenAxes(last.position.clone().sub(first.position));
    const dt = Math.max(last.time - first.time, 1 / 120);
    return Math.abs(right) >= SWIPE_DISTANCE && Math.abs(right) / dt >= SWIPE_SPEED ? right : 0;
  }

  /** Split a velocity into the camera's right and up components. */
  screenAxes(velocity) {
    this.camera.matrixWorld.extractBasis(this.tmp.right, this.tmp.up, new THREE.Vector3());
    return { right: velocity.dot(this.tmp.right), up: velocity.dot(this.tmp.up) };
  }

  up(pointer, time) {
    if (pointer.press && !this.twoHand) this.step(pointer, time); // include the release position
    const press = pointer.press;
    this.pressed.delete(pointer);
    pointer.press = null;
    if (!press) return;
    this.on.press?.(press.object,false);

    if (this.twoHand && (this.twoHand.a === pointer || this.twoHand.b === pointer)) {
      const other = this.twoHand.a === pointer ? this.twoHand.b : this.twoHand.a;
      this.twoHand = null;
      if (other.press) other.press.consumed = true; // the other hand must release before doing anything else
      this.on.transformEnd?.();
      return;
    }
    if (press.consumed) return;

    if (press.dragging) {
      // Throws are judged on the hand's own speed, not the amplified carry.
      const velocity = this.velocity(press).divideScalar(press.gain || 1);
      if (isAlertThrow(press.grab.kind, pointer.type, velocity.length())) {
        const { right, up } = this.screenAxes(velocity);
        const status = throwStatus(right, up);
        this.on.fling?.(press.grab, status, velocity);
      } else {
        this.on.drop?.(press.grab);
      }
      return;
    }

    if (!press.grab && press.moved && pointer.type === 'xr') {
      // A page swipe is the hand itself moving sideways, with the head held steady.
      const side = this.handSwipe(press);
      if (side) this.on.page?.(side < 0 ? 1 : -1); // swipe left: next page
      return;
    }
    // A long still pinch on something carriable was meant as a carry: no tap, a hint instead.
    if (!press.moved && press.hand && press.grab && time - press.time > TAP_MAX) { this.on.heldStill?.(press.grab); return; }
    // A pinch that did not move is a tap on what the ray points at, even next to a near grab.
    if (!press.moved) { const tapped = press.near ? press.rayHit : press.hit; this.on.tap?.(tapped?.object || null, tapped?.uv); }
  }

  /**
   * Forget a press without a tap (0.9.3: a hand that closes into a fist for the wrist dials).
   * Whatever it carried is dropped where it is.
   */
  cancel(pointer) {
    const press = pointer.press;
    if (!press) return;
    if (this.twoHand && (this.twoHand.a === pointer || this.twoHand.b === pointer)) {
      const other = this.twoHand.a === pointer ? this.twoHand.b : this.twoHand.a;
      this.twoHand = null;
      if (other.press) other.press.consumed = true;
      this.on.transformEnd?.();
    } else if (press.dragging && !press.consumed) this.on.drop?.(press.grab);
    this.pressed.delete(pointer);
    pointer.press = null;
    this.on.press?.(press.object, false);
  }

  /** True while any pointer carries something (the desktop preview then does not turn the view). */
  get busy() {
    return this.twoHand !== null || [...this.pressed].some((pointer) => pointer.press?.grab);
  }
}
