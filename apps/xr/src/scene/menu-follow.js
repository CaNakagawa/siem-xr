// Palm menu placement (0.8.1): the menu stays with the left hand and faces your eyes, but does
// not react to turning your head.
//
// - Position: from the hand only (in front of the palm, a little up, to your right), with light
//   smoothing (0.05 s) so it stays aligned with the hand, and a 2.5 mm dead zone for tremor.
// - Turn: toward the head's *position* (never its rotation), upright, with a 3° dead zone and
//   slower smoothing, so looking around leaves the menu still while it stays square to the eyes.
// - "Your right" is measured from the head to the hand, not from where the head points.

import * as THREE from '../three.js';

export const FOLLOW = {
  out: 0.07, // metres in front of the palm, along its normal
  lift: 0.03, // metres up
  side: 0.2, // metres to the user's right of the hand, clear of the left hand (0.13 until 0.9.3)
  smoothing: 0.05, // seconds: position filter (small, so the menu stays on the hand)
  turnSmoothing: 0.12, // seconds: turn filter
  deadZone: 0.0025, // metres: tremor below this is ignored
  turnDeadZone: 0.052, // radians (3°): head and wrist wobble below this is ignored
};

const UP = new THREE.Vector3(0, 1, 0);

export class MenuFollower {
  constructor(settings = FOLLOW) {
    this.settings = settings;
    this.position = new THREE.Vector3();
    this.quaternion = new THREE.Quaternion();
    this.started = false;
    this.tmp = { target: new THREE.Vector3(), right: new THREE.Vector3(), quat: new THREE.Quaternion(), m: new THREE.Matrix4(), look: new THREE.Vector3() };
  }

  reset() { this.started = false; }

  /** The pose the hand asks for: beside the palm, to the user's right, facing the head's position, upright. */
  target(palmPosition, palmNormal, headPosition) {
    const { target, right, quat, m, look } = this.tmp;
    // The user's right, seen from the head looking at the hand (horizontal).
    right.subVectors(palmPosition, headPosition).setY(0);
    if (right.lengthSq() < 1e-6) right.set(0, 0, -1);
    right.normalize().cross(UP).normalize();
    target.copy(palmPosition).addScaledVector(palmNormal, this.settings.out).addScaledVector(UP, this.settings.lift).addScaledVector(right, this.settings.side);
    // +Z (the menu's front) points at the eyes; lookAt keeps it upright (no roll).
    look.copy(headPosition);
    if (look.distanceToSquared(target) < 1e-6) look.copy(target).add(right.cross(UP));
    m.lookAt(look, target, UP);
    quat.setFromRotationMatrix(m);
    return { position: target, quaternion: quat };
  }

  /** Advance by `dt` seconds toward the hand's pose; returns { position, quaternion }. */
  update(palmPosition, palmNormal, dt, headPosition) {
    const goal = this.target(palmPosition, palmNormal, headPosition);
    if (!this.started) {
      this.position.copy(goal.position);
      this.quaternion.copy(goal.quaternion);
      this.started = true;
      return this;
    }
    const step = (tau) => 1 - Math.exp(-Math.max(0, dt) / tau);
    const distance = this.position.distanceTo(goal.position);
    if (distance > this.settings.deadZone) this.position.lerp(goal.position, ((distance - this.settings.deadZone) / distance) * step(this.settings.smoothing));
    const angle = this.quaternion.angleTo(goal.quaternion);
    if (angle > this.settings.turnDeadZone) this.quaternion.slerp(goal.quaternion, ((angle - this.settings.turnDeadZone) / angle) * step(this.settings.turnSmoothing));
    return this;
  }
}
