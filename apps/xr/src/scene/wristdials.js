// Wrist dials (0.9.3), the visible part: a ring around each tracked wrist while the mode is on,
// and a bracket around the item that has the focus. The gestures themselves are in dial.js.
//
// Each ring has fixed ticks, one per focus step, that stay put while the wrist turns, and a bright
// notch that turns with the hand: turning the notch past a tick moves the focus one item. The
// ring changes colour when the hand closes (amber) and while it holds an item (gold), and a
// short label under it says what that hand does right now.

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';
import { DIAL } from '../dial.js';
import { shown } from './frames.js';

const RADIUS = 0.05;
const COLORS = { right: HOLO.cyan, left: 0xb07cff, fist: 0xff9f43, hold: 0xffc94d };

const labels = new Map();
function labelTexture(text) {
  if (labels.has(text)) return labels.get(text);
  const canvas = document.createElement('canvas');
  canvas.width = 256; canvas.height = 64;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = 'rgba(2, 10, 22, 0.7)';
  ctx.beginPath(); ctx.roundRect(2, 2, 252, 60, 26); ctx.fill();
  ctx.fillStyle = HOLO.ice; ctx.font = `600 30px ${FONT}`; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillText(text, 128, 34, 236);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  labels.set(text, texture);
  return texture;
}

function overlay(material) {
  material.transparent = true; material.depthTest = false; material.depthWrite = false;
  return material;
}

export class WristRings {
  constructor(scene) {
    this.rings = ['right', 'left'].map((side) => {
      const group = new THREE.Group();
      group.visible = false;
      const ring = new THREE.Mesh(new THREE.TorusGeometry(RADIUS, 0.0022, 8, 64), overlay(new THREE.MeshBasicMaterial({ color: COLORS[side] })));
      const ticks = new THREE.Group();
      const count = Math.round((Math.PI * 2) / DIAL.step);
      const tickGeometry = new THREE.BoxGeometry(0.0025, 0.009, 0.0025);
      const tickMaterial = overlay(new THREE.MeshBasicMaterial({ color: COLORS[side], opacity: 0.7 }));
      for (let i = 0; i < count; i++) {
        const tick = new THREE.Mesh(tickGeometry, tickMaterial);
        const a = (i / count) * Math.PI * 2;
        tick.position.set(Math.sin(a) * (RADIUS + 0.007), Math.cos(a) * (RADIUS + 0.007), 0);
        tick.rotation.z = -a;
        ticks.add(tick);
      }
      const notch = new THREE.Mesh(new THREE.SphereGeometry(0.006, 12, 8), overlay(new THREE.MeshBasicMaterial({ color: 0xffffff })));
      notch.position.set(0, RADIUS, 0); // the back of the hand
      const label = new THREE.Sprite(overlay(new THREE.SpriteMaterial({ map: labelTexture('') })));
      label.scale.set(0.08, 0.02, 1);
      group.add(ring, ticks, notch);
      for (const object of [ring, notch, label, ...ticks.children]) object.renderOrder = 97;
      scene.add(group, label);
      return { side, group, ring, ticks, notch, label, tickMaterial, flash: 0, text: '' };
    });
    this.tmp = { up: new THREE.Vector3() };
  }

  /** Light the ring of `side` briefly (a step, a click). */
  flash(side) { const ring = this.rings.find((r) => r.side === side); if (ring) ring.flash = 1; }

  /**
   * @param {object[]} states hand states (hands.js)
   * @param {(side) => {mode: 'idle'|'fist'|'hold', text: string}} info what each hand is doing
   */
  update(enabled, states, info, dt, opacity = 1) {
    for (const entry of this.rings) {
      const hand = states.find((s) => s.active && s.dialValid && s.handedness === entry.side);
      const on = Boolean(enabled && hand);
      entry.group.visible = entry.label.visible = on;
      if (!on) continue;
      const { mode, text } = info(entry.side);
      entry.group.position.copy(hand.wrist).addScaledVector(hand.forward, 0.012);
      entry.group.quaternion.copy(hand.wristQuat);
      // Ticks stay still while the hand rolls (a clockwise roll is a negative turn around +Z).
      entry.ticks.rotation.z = hand.roll;
      entry.flash = Math.max(0, entry.flash - dt * 4);
      const color = mode === 'hold' ? COLORS.hold : mode === 'fist' ? COLORS.fist : COLORS[entry.side];
      entry.ring.material.color.setHex(color);
      entry.tickMaterial.color.setHex(color);
      entry.ring.material.opacity = opacity * (0.75 + 0.25 * entry.flash);
      entry.tickMaterial.opacity = 0.7 * opacity;
      entry.notch.material.opacity = opacity;
      entry.notch.scale.setScalar(1 + entry.flash * 0.8);
      entry.group.scale.setScalar(1 + entry.flash * 0.12);
      // The label floats just below the wrist, always upright toward the eyes.
      entry.label.position.copy(entry.group.position).addScaledVector(this.tmp.up.set(0, 1, 0), -0.075);
      if (text !== entry.text) { entry.text = text; entry.label.material.map = labelTexture(text); entry.label.material.needsUpdate = true; }
      entry.label.material.opacity = opacity;
    }
  }
}

function bracketTexture() {
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 256;
  const ctx = canvas.getContext('2d');
  ctx.strokeStyle = HOLO.accent; ctx.shadowColor = HOLO.accent; ctx.shadowBlur = 14;
  ctx.lineWidth = 10; ctx.lineCap = 'round';
  const m = 14, l = 70, e = 256 - m;
  ctx.beginPath();
  ctx.moveTo(m, m + l); ctx.lineTo(m, m); ctx.lineTo(m + l, m);
  ctx.moveTo(e - l, m); ctx.lineTo(e, m); ctx.lineTo(e, m + l);
  ctx.moveTo(e, e - l); ctx.lineTo(e, e); ctx.lineTo(e - l, e);
  ctx.moveTo(m + l, e); ctx.lineTo(m, e); ctx.lineTo(m, e - l);
  ctx.stroke();
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

/** Gold corner brackets around the focused item, facing the analyst. */
export class FocusMarker {
  constructor(scene) {
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), overlay(new THREE.MeshBasicMaterial({ map: bracketTexture() })));
    this.mesh.renderOrder = 95;
    this.mesh.visible = false;
    this.mesh.raycast = () => {};
    scene.add(this.mesh);
    this.tmp = { size: new THREE.Vector3(), scale: new THREE.Vector3(), centre: new THREE.Vector3() };
    this.pulse = 0;
  }

  /**
   * `entry` is { object } for an item, or { object, region, canvas } for a button drawn on a
   * panel's canvas (region in canvas pixels, as the panel's own tap() reads it).
   */
  update(entry, camera, dt, held = false) {
    const object = entry?.object;
    const on = Boolean(object && shown(object));
    this.mesh.visible = on;
    if (!on) return;
    const geometry = object.geometry;
    const { size, scale, centre } = this.tmp;
    if (geometry) {
      if (!geometry.boundingBox) geometry.computeBoundingBox();
      geometry.boundingBox.getSize(size);
      geometry.boundingBox.getCenter(centre);
    } else { size.set(0.1, 0.1, 0.1); centre.set(0, 0, 0); }
    if (entry.region && geometry) {
      const { region: r, canvas } = entry, box = geometry.boundingBox;
      centre.set(box.min.x + ((r.x + r.w / 2) / canvas.width) * size.x, box.max.y - ((r.y + r.h / 2) / canvas.height) * size.y, 0.003);
      size.set((size.x * r.w) / canvas.width, (size.y * r.h) / canvas.height, 0);
    }
    object.getWorldScale(scale);
    object.localToWorld(this.mesh.position.copy(centre));
    camera.getWorldQuaternion(this.mesh.quaternion);
    this.pulse += dt * 4;
    const grow = 1.08 + 0.04 * Math.sin(this.pulse);
    const w = Math.max(size.x * scale.x, 0.03), h = Math.max(size.y * scale.y, entry.region ? 0 : size.z * scale.z, 0.02);
    this.mesh.scale.set(w * grow + 0.015, h * grow + 0.015, 1);
    this.mesh.material.color.setHex(held ? 0xff9f43 : 0xffffff);
  }
}
