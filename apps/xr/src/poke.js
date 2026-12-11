// Press buttons with the index fingertip, like real buttons, as well as with the pinch ray.
// Each frame, every flat control near a tracked fingertip is tested in its own coordinates:
// on the control and within a few millimetres of its surface counts as a press (poke-math.js).
// 0.9.4: alert cards, the alert details screen and graph nodes (spheres, pressed when the tip
// enters them) take presses too; before, only menus and panel buttons did.

import * as THREE from './three.js';
import { POKE, onControl, pokeStep } from './poke-math.js';

export const POKE_KINDS = new Set(['menu', 'view', 'status', 'remote', 'hunt', 'pin', 'shell', 'keyboard', 'nodemenu', 'graphButton', 'choicemenu', 'timeline', 'investigate', 'relatedAlert', 'source', 'aipanel', 'alert', 'panel', 'node']);
// A pinching hand is holding (near grab), not pressing: these kinds leave it to the pinch.
const GRAB_KINDS = new Set(['alert', 'node']);

export class FingerPoke {
  constructor() {
    this.state = new Map(); // `${hand}:${object.id}` -> { armed, until }
    this.local = new THREE.Vector3();
    this.scale = new THREE.Vector3();
    this.centre = new THREE.Vector3();
    this.hovered = [null, null];
  }

  /**
   * fingertips: [{ position, active, id }]; targets: candidate meshes (PlaneGeometry);
   * press(object, uv) fires on a press; pinching(id) says that hand is pinching. Returns the
   * control a fingertip hovers, if any.
   */
  update(time, fingertips, targets, press, pinching = () => false) {
    let hover = null;
    for (const tip of fingertips) {
      this.hovered[tip.id] = null;
      if (!tip.active) continue;
      let best = null, bestZ = Infinity, bestUv = null;
      const pinch = pinching(tip.id);
      for (const object of targets) {
        const kind = object.userData.kind;
        if (!POKE_KINDS.has(kind) || (pinch && GRAB_KINDS.has(kind)) || !object.visible) continue;
        const size = object.geometry?.parameters;
        if (size?.radius && !size.width) { // a sphere (graph node): depth below its surface
          object.updateWorldMatrix(true, false);
          object.getWorldScale(this.scale);
          object.getWorldPosition(this.centre);
          const z = this.centre.distanceTo(tip.position) - Math.max(size.radius * this.scale.x, POKE.minRadius) - POKE.margin;
          if (z > POKE.hover || z < POKE.behind) continue;
          if (z < bestZ) { best = object; bestZ = z; bestUv = { x: 0.5, y: 0.5 }; }
          continue;
        }
        if (!size?.width) continue;
        object.updateWorldMatrix(true, false);
        const local = object.worldToLocal(this.local.copy(tip.position));
        object.getWorldScale(this.scale);
        const z = local.z * this.scale.z;
        if (z > POKE.hover || z < POKE.behind || !onControl(local.x, local.y, size.width, size.height, this.scale.x)) continue;
        if (z < bestZ) {
          best = object; bestZ = z;
          bestUv = { x: THREE.MathUtils.clamp(local.x / size.width + 0.5, 0, 1), y: THREE.MathUtils.clamp(local.y / size.height + 0.5, 0, 1) };
        }
      }
      if (!best) continue;
      this.hovered[tip.id] = best;
      hover ||= best;
      const key = `${tip.id}:${best.id}`;
      const next = pokeStep(this.state.get(key) || { armed: false, until: 0 }, bestZ, time);
      this.state.set(key, { armed: next.armed, until: next.until });
      if (next.pressed) press(best, bestUv);
    }
    if (this.state.size > 64) this.state.clear(); // controls come and go; keep the map small
    return hover;
  }
}
