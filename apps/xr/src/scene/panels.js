import { controlMaterial } from './controls.js';
// Detail panel (to the analyst's right) with status buttons, and the header above the wall.
// The detail panel can be grabbed and moved like the graph.

import * as THREE from '../three.js';
import { buttonTexture, detailTexture } from './textures.js';
import { HOLO, makeHalo } from './holo.js';
import { queueRowAt } from './link-math.js';

export const DETAIL_W = 0.8;
export const DETAIL_H = DETAIL_W * (1152 / 1024);
export const DETAIL_HOME = new THREE.Vector3(1.3, 1.4, -0.95);

export class DetailPanel {
  constructor(scene) {
    this.root = new THREE.Group();
    this.root.name = 'detail-panel';
    scene.add(this.root);
    this.resetTransform();
    this.panel = new THREE.Mesh(
      new THREE.PlaneGeometry(DETAIL_W, DETAIL_H),
      new THREE.MeshBasicMaterial({ map: detailTexture(null), transparent: true }),
    );
    this.panel.userData = { kind: 'panel' };
    this.halo = makeHalo(DETAIL_W, DETAIL_H, HOLO.cyan, 0.3);
    this.panel.add(this.halo);
    this.root.add(this.panel);
    this.buttons = [
      // Each says what it does: Take it (acknowledge, your name on the card); Escalate and
      // Close open the verdict and reason menus first (the ellipsis).
      ['acknowledged', 'Take it'],
      ['escalated', 'Escalate…'],
      ['closed', 'Close…'],
    ].map(([status, label], index) => {
      const button = new THREE.Mesh(
        new THREE.PlaneGeometry(0.26, 0.078),
        controlMaterial(buttonTexture(label, HOLO.cyanCss, { size: 28 })), // a button colour, not a status colour
      );
      button.position.set(-0.29 + index * 0.29, -DETAIL_H / 2 - 0.07, 0.001);
      button.userData = { kind: 'status', status };
      button.visible = false;
      this.root.add(button);
      return button;
    });
    // Investigation (0.8.0): focus the room on this alert, open a case and start the hunts.
    const investigate = new THREE.Mesh(
      new THREE.PlaneGeometry(0.84, 0.08),
      controlMaterial(buttonTexture('Investigate ▶', HOLO.violet, { width: 860, height: 82, size: 30 })),
    );
    investigate.position.set(0, -DETAIL_H / 2 - 0.165, 0.001);
    investigate.userData = { kind: 'investigate' };
    investigate.visible = false;
    this.root.add(investigate);
    this.buttons.push(investigate);
    this.allTargets=[...this.buttons,this.panel];this.panelOnly=[this.panel];this.empty=[];
    this.alert = null;
    this.queue = [];
    this.queueKey = '';
    this.hovered = null;
    this.opacity = 1;
  }

  setOpacity(value) {
    this.opacity = value;
    for (const material of [this.panel.material, ...this.buttons.map((button) => button.material)]) {
      material.opacity = value;
      material.depthWrite = value > 0.98;
    }
  }

  /** Alerts for the idle priority view; redrawn only when the list or a status changes. */
  setQueue(queue) {
    const key = queue.map((alert) => `${alert.id}:${alert.status}`).join('|');
    if (key === this.queueKey) return;
    this.queue = queue;
    this.queueKey = key;
    if (!this.alert) this.show(null);
  }

  /** The queued alert under a tap on the idle panel (uv from the ray hit), or null. */
  queueAt(uv) {
    if (this.alert || !uv) return null;
    return this.queue[queueRowAt(uv.y, this.queue.length)] || null;
  }

  /** context: { alsoOn } (alert-facts.js), drawn under the entities. */
  show(alert, context = this.context) {
    this.alert = alert;
    this.context = alert ? context || {} : {};
    const old = this.panel.material.map;
    this.panel.material.map = detailTexture(alert, this.queue, this.context);
    this.panel.material.needsUpdate = true;
    old.dispose();
    for (const button of this.buttons) button.visible = Boolean(alert);
  }

  setHover(mesh) {
    this.hovered = mesh;
  }

  update(dt, time, grabbed) {
    for (const button of this.buttons) button.scale.setScalar(button === this.hovered ? 1.08 : 1);
    const lit = grabbed || this.hovered === this.panel;
    this.halo.material.opacity = (lit ? 0.8 : 0.25 + 0.05 * Math.sin(time * 1.3)) * this.opacity;
  }

  resetTransform() {
    this.root.position.copy(DETAIL_HOME);
    this.root.rotation.set(0, 0, 0);
    this.root.scale.setScalar(1);
    const target = new THREE.Vector3(0, DETAIL_HOME.y, 0); // a world point, so convert from the workspace
    this.root.lookAt(this.root.parent ? this.root.parent.localToWorld(target) : target);
  }

  /** The buttons, and the panel itself (a grab handle). */
  get targets() { return this.root.visible ? (this.alert?this.allTargets:this.panelOnly) : this.empty; }
}

