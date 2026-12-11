// The Hunt mode surroundings: a violet cage of light around the analyst, rings on the floor,
// and a banner naming what is being hunted. Three draw calls; fades in and out. Lives in the
// workspace, so it follows Recenter and the layouts like the windows do.

import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { HOLO } from './theme.js';
import { tween } from './anim.js';

const RADIUS = 2.3;
const HEIGHT = 2.8;

function cageLines() {
  const points = [];
  for (let i = 0; i < 36; i++) {
    const a = (i / 36) * Math.PI * 2;
    points.push(RADIUS * Math.cos(a), 0, RADIUS * Math.sin(a), RADIUS * Math.cos(a), HEIGHT, RADIUS * Math.sin(a));
  }
  for (let level = 0; level <= 6; level++) {
    const y = (level / 6) * HEIGHT;
    for (let i = 0; i < 96; i++) {
      const a = (i / 96) * Math.PI * 2, b = ((i + 1) / 96) * Math.PI * 2;
      points.push(RADIUS * Math.cos(a), y, RADIUS * Math.sin(a), RADIUS * Math.cos(b), y, RADIUS * Math.sin(b));
    }
  }
  // Floor rings and spokes.
  for (const r of [0.6, 1.1, 1.7]) {
    for (let i = 0; i < 72; i++) {
      const a = (i / 72) * Math.PI * 2, b = ((i + 1) / 72) * Math.PI * 2;
      points.push(r * Math.cos(a), 0.002, r * Math.sin(a), r * Math.cos(b), 0.002, r * Math.sin(b));
    }
  }
  for (let i = 0; i < 12; i++) {
    const a = (i / 12) * Math.PI * 2;
    points.push(0.6 * Math.cos(a), 0.002, 0.6 * Math.sin(a), RADIUS * Math.cos(a), 0.002, RADIUS * Math.sin(a));
  }
  return new THREE.Float32BufferAttribute(points, 3);
}

export class HuntRoom {
  constructor(parent) {
    this.root = new THREE.Group();
    this.root.name = 'hunt-room';
    this.root.visible = false;
    parent.add(this.root);
    this.cage = new THREE.LineSegments(
      new THREE.BufferGeometry().setAttribute('position', cageLines()),
      new THREE.LineBasicMaterial({ color: HOLO.violet, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false }),
    );
    this.cage.raycast = () => {};
    this.root.add(this.cage);
    this.floor = new THREE.Mesh(
      new THREE.CircleGeometry(RADIUS, 64).rotateX(-Math.PI / 2),
      new THREE.MeshBasicMaterial({ color: 0x2a1450, transparent: true, opacity: 0, depthWrite: false }),
    );
    this.floor.position.y = 0.001;
    this.floor.raycast = () => {};
    this.root.add(this.floor);
    this.canvas = document.createElement('canvas');
    this.canvas.width = 1536;
    this.canvas.height = 128;
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.banner = new THREE.Mesh(new THREE.PlaneGeometry(1.8, 1.8 * 128 / 1536), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true, opacity: 0, depthWrite: false }));
    // Above the graph's buttons, in the graph's plane (z -1.45 in Hunt mode): further back, the
    // closer Constellation button covered it from any eye height (parallax).
    this.banner.position.set(0, 2.49, -1.47); // its text (the middle of the plane) clears the button by 2 cm
    this.banner.raycast = () => {};
    this.root.add(this.banner);
    this.level = 0;
    this.setSubject('');
  }

  setSubject(text) {
    const ctx = this.canvas.getContext('2d');
    ctx.clearRect(0, 0, 1536, 128);
    ctx.textAlign = 'center';
    ctx.shadowColor = HOLO.violet;
    ctx.shadowBlur = 22;
    ctx.fillStyle = '#e6d6ff';
    // Case titles run long: shrink to 30 px before cutting, and cut by width with an ellipsis.
    let label = t(text ? `HUNT MODE · ${text.replace(/^case:\s*/i, '')}` : 'HUNT MODE');
    let size = 54;
    ctx.font = `700 ${size}px ${HOLO.mono}`;
    while (size > 30 && ctx.measureText(label).width > 1480) { size -= 2; ctx.font = `700 ${size}px ${HOLO.mono}`; }
    if (ctx.measureText(label).width > 1480) {
      while (label.length > 12 && ctx.measureText(`${label}…`).width > 1480) label = label.slice(0, -1);
      label = `${label.trimEnd()}…`;
    }
    ctx.fillText(label, 768, 84);
    this.texture.needsUpdate = true;
  }

  /** Fade in (on = true) or out. */
  show(on, reduceMotion = false) {
    if (on) this.root.visible = true;
    const from = this.level, to = on ? 1 : 0;
    tween(reduceMotion ? 0.01 : 0.5, (k) => { this.level = from + (to - from) * k; this.apply(); },
      { owner: this.root, key: 'fade', done: () => { if (!on) this.root.visible = false; } });
  }

  apply(global = 1) {
    this.cage.material.opacity = 0.16 * this.level * global;
    this.floor.material.opacity = 0.35 * this.level * global;
    this.banner.material.opacity = this.level * global;
  }

  update(time, reduceMotion) {
    if (!this.root.visible) return;
    if (!reduceMotion) this.cage.rotation.y = time * 0.02;
  }
}
