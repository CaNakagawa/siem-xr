import { HOLO, SIZES, MOTION } from './theme.js';
// Triage wall: holographic alert cards on a curved wall in front of the analyst, most severe
// first. Cards glide to their slot when the order changes, grow in with a flash when a new
// alert arrives, and critical cards pulse. A card can be grabbed and left anywhere in the room
// (a "pin") until the layout is reset.

import * as THREE from '../three.js';
import { alertCardTexture, SEVERITY_COLORS } from './textures.js';
import { CardEffects } from './card-effects.js';
import { makeHalo } from './holo.js';
import { ease, tween } from './anim.js';

export const CARD_W = SIZES.cardWidth;
export const CARD_H = CARD_W * (288 / 512);
const RADIUS = 2.0;
const COLUMNS = 6;
const ROWS = 4;
const ARC = THREE.MathUtils.degToRad(84); // total arc width
const TOP = 1.9; // height of the first row's centre, metres above the floor
const WHITE = new THREE.Color(HOLO.ice);
const SEVERITY_THREE = Object.fromEntries(Object.entries(SEVERITY_COLORS).map(([level, css]) => [level, new THREE.Color(css)]));
const severityColor = (level) => SEVERITY_THREE[level] || WHITE;

export class CardWall {
  constructor(scene) {
    this.group = new THREE.Group();
    this.group.name = 'card-wall';
    scene.add(this.group);
    this.geometry = new THREE.PlaneGeometry(CARD_W, CARD_H);
    this.effects = new CardEffects(this.group, this.geometry);
    this.pickList=[];
    this.meshes = new Map(); // alert id -> mesh
    this.all = [];
    this.alerts = []; // the alerts on the current page
    this.page = 0;
    this.selectedId = null;
    this.hoverId = null;
    this.focus = null; // Set of alert ids to keep bright; others are dimmed
    this.pins = new Map(); // alert id -> { position, quaternion } chosen by the analyst
    this.seen = null; // ids seen so far; null until the first load so the first load does not flash
    this.opacity = 1; // window opacity (global x per-window), set from the view panel
  }

  setOpacity(value) {
    this.opacity = value;
  }

  // Larger text makes the cards bigger; the wall then shows fewer columns (and rows) per page.
  get columns() { return Math.max(3, Math.round(COLUMNS / (this.textScale || 1))); }
  get rows() { return (this.textScale || 1) >= 1.5 ? 3 : ROWS; }
  get capacity() { return this.columns * this.rows; }
  get pageCount() { return Math.max(1, Math.ceil(this.all.length / this.capacity)); }

  setAlerts(alerts) {
    this.all = alerts;
    this.page = Math.min(this.page, this.pageCount - 1);
    this.alerts = alerts.slice(this.page * this.capacity, (this.page + 1) * this.capacity);
    const keep = new Set(this.alerts.map((alert) => alert.id));
    for (const [id, mesh] of this.meshes) {
      if (keep.has(id)) continue;
      this.group.remove(mesh);
      mesh.userData.tween?.cancel();
      mesh.userData.grow?.cancel();
      mesh.material.map.dispose();
      mesh.material.dispose();
      mesh.userData.halo.material.dispose();
      mesh.userData.halo.geometry.dispose();
      this.meshes.delete(id);
    }
    const firstLoad = this.seen === null;
    this.seen ||= new Set();
    this.alerts.forEach((alert, index) => {
      let mesh = this.meshes.get(alert.id);
      const isNew = !mesh;
      if (isNew) {
        mesh = new THREE.Mesh(this.geometry, new THREE.MeshBasicMaterial({ transparent: true }));
        const halo = makeHalo(CARD_W, CARD_H, SEVERITY_COLORS[alert.severity], 0.3);
        mesh.add(halo);
        mesh.userData = { kind: 'alert', id: alert.id, halo, flash: 0, scale: 1, fade: 1 };
        this.meshes.set(alert.id, mesh);
        this.group.add(mesh);
      }
      mesh.userData.alert = alert;
      mesh.userData.halo.material.color.set(SEVERITY_COLORS[alert.severity]);
      this.paint(mesh);
      const arriving = !firstLoad && !this.seen.has(alert.id);
      this.seen.add(alert.id);
      if (arriving) this.spawn(mesh, index);
      else this.place(mesh, index, { instant: isNew });
    });
    this.pickList=Array.from(this.meshes.values());
  }

  setPage(page) {
    const next = THREE.MathUtils.clamp(page, 0, this.pageCount - 1);
    if (next === this.page) return false;
    const direction = Math.sign(next - this.page);
    this.page = next;
    this.setAlerts(this.all);
    if (!this.reduceMotion) tween(0.24, k => { this.group.position.x = direction * 0.09 * (1-k); }, { owner:this.group });
    return true;
  }

  slot(index) {
    const scale = this.textScale || 1, columns = this.columns;
    const arc = Math.min(Math.PI * 0.75, (ARC * columns * scale) / COLUMNS);
    const column = index % columns;
    const row = Math.floor(index / columns);
    const angle = -arc / 2 + (arc * (column + 0.5)) / columns;
    const position = new THREE.Vector3(Math.sin(angle) * RADIUS, TOP + (scale - 1) * 0.25 - row * (CARD_H * scale + 0.05), -Math.cos(angle) * RADIUS);
    const quaternion = new THREE.Quaternion().setFromRotationMatrix(
      // Face the analyst: straight across by default; tilted up or down once `viewer` (the eye,
      // in workspace coordinates) is known, for example after Recenter or the Desk layout.
      new THREE.Matrix4().lookAt(position, this.viewer ? new THREE.Vector3(this.viewer.x, this.viewer.y, this.viewer.z) : new THREE.Vector3(0, position.y, 0), new THREE.Vector3(0, 1, 0)),
    );
    // Matrix4.lookAt points -Z at the target; planes face +Z, so turn half a circle.
    quaternion.multiply(new THREE.Quaternion().setFromAxisAngle(new THREE.Vector3(0, 1, 0), Math.PI));
    return { position, quaternion };
  }

  target(mesh, index) {
    return this.pins.get(mesh.userData.id) || this.slot(index);
  }

  /** Glide a card to its slot (or pin). */
  place(mesh, index, { instant = false, duration = MOTION.move } = {}) {
    if (mesh.userData.grabbed) return;
    const { position, quaternion } = this.target(mesh, index);
    if (instant) {
      mesh.position.copy(position);
      mesh.quaternion.copy(quaternion);
      return;
    }
    if (mesh.position.distanceToSquared(position) < 1e-8 && mesh.quaternion.angleTo(quaternion) < 1e-4) return;
    const fromP = mesh.position.clone();
    const fromQ = mesh.quaternion.clone();
    tween(duration, (k) => {
      mesh.position.lerpVectors(fromP, position, k);
      mesh.quaternion.slerpQuaternions(fromQ, quaternion, k);
    }, { owner: mesh, curve: ease.inOutCubic });
  }

  /** A new alert: grow in from a point with a bright flash. */
  spawn(mesh, index) {
    const { position, quaternion } = this.target(mesh, index);
    mesh.position.copy(position);
    mesh.quaternion.copy(quaternion);
    if (this.reduceMotion) return;
    mesh.userData.scan = 0;
    mesh.userData.flash = 1;
    tween(MOTION.arrival, (k) => { mesh.userData.scan = k; }, { owner: mesh, key: 'grow', curve: ease.outCubic });
  }

  /** Throw a card away along `velocity`, fading, then call done() (the caller re-lays the wall). */
  flyOff(mesh, velocity, done) {
    if (this.reduceMotion) { done?.(); return; }
    this.effects.play(mesh, "throw", false, velocity);
    const from = mesh.position.clone();
    const travel = velocity.clone().clampLength(0.6, 1.4);
    mesh.userData.flash = 1;
    tween(0.35, (k) => {
      mesh.position.copy(from).addScaledVector(travel, k);
      mesh.userData.fade = 1 - k;
    }, {
      owner: mesh,
      curve: ease.outCubic,
      done: () => {
        mesh.userData.fade = 1;
        const index = this.alerts.findIndex((alert) => alert.id === mesh.userData.id);
        if (index >= 0) {
          const { position, quaternion } = this.slot(index);
          mesh.position.copy(position);
          mesh.quaternion.copy(quaternion);
          mesh.userData.scale = 0.05;
          tween(0.5, (s) => { mesh.userData.scale = 0.05 + 0.95 * s; }, { owner: mesh, key: 'grow', curve: ease.outBack });
        }
        done?.();
      },
    });
  }

  pin(mesh) {
    this.pins.set(mesh.userData.id, { position: mesh.position.clone(), quaternion: mesh.quaternion.clone() });
  }

  unpin(mesh) {
    this.pins.delete(mesh.userData.id);
    this.relayout();
  }

  clearPins() {
    this.pins.clear();
    this.relayout();
  }

  relayout() {
    this.alerts.forEach((alert, index) => {
      const mesh = this.meshes.get(alert.id);
      if (mesh) this.place(mesh, index);
    });
  }

  paint(mesh) {
    const { alert, id } = mesh.userData;
    const old = mesh.material.map;
    mesh.material.map = alertCardTexture(alert, {
      selected: id === this.selectedId,
      dimmed: this.focus ? !this.focus.has(id) : false,
    });
    mesh.material.needsUpdate = true;
    old?.dispose();
  }

  select(id) {
    this.selectedId = id;
    for (const mesh of this.meshes.values()) this.paint(mesh);
  }

  /** Dim every card not in `ids` (null clears). Used when a graph node is selected. */
  setFocus(ids) {
    this.focus = ids ? new Set(ids) : null;
    for (const mesh of this.meshes.values()) this.paint(mesh);
  }

  setHover(mesh) {
    this.hoverId = mesh?.userData.id ?? null;
  }

  /** Per frame: hover growth, critical pulse, arrival flash fading. */
  update(dt, time) {
    this.effects.update(dt, this.opacity, this.quality !== "Low");
    const approach = 1 - Math.exp(-dt * 14);
    for (const mesh of this.meshes.values()) {
      const data = mesh.userData;
      const hovered = data.id === this.hoverId || data.grabbed;
      data.hoverK = (data.hoverK || 0) + ((hovered ? 1 : 0) - (data.hoverK || 0)) * approach;
      mesh.scale.setScalar(data.scale * (this.textScale || 1) * (1 + 0.06 * data.hoverK));
      if (data.scan < 1) mesh.scale.y *= Math.max(0.012, data.scan);
      data.flash = Math.max(0, data.flash - dt * 0.8);
      const dimmed = this.focus && !this.focus.has(data.id);
      const selected = data.id === this.selectedId;
      const critical = data.alert.severity === 'critical' && data.alert.status !== 'closed';
      let glow = dimmed ? 0.06 : 0.22;
      if (critical && !dimmed && !this.reduceMotion) glow += 0.22 * (0.5 + 0.5 * Math.sin(time * Math.PI + data.id.length));
      glow = Math.max(glow, 0.75 * data.hoverK, selected ? 0.7 : 0, data.flash);
      // Window opacity scales the card and its glow; a card being thrown fades out on top of that.
      mesh.material.opacity = data.fade * this.opacity;
      mesh.material.depthWrite = mesh.material.opacity > 0.98;
      const frame = data.halo.material;
      frame.opacity = (data.fade < 1 ? 0.9 : glow) * this.opacity;
      frame.uniforms.uSelected.value = selected ? 1 : 0;
      frame.uniforms.uHover.value = data.hoverK;
      frame.uniforms.uFade.value = data.fade;
      data.halo.material.color.lerp(selected || data.flash > 0.5 ? WHITE : severityColor(data.alert.severity), 0.15);
    }
  }

  get targets() { return this.pickList; }
}

