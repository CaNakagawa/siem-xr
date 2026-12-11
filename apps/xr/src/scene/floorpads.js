// Floor areas (0.9.3): each movable window marks its area on the floor below it, a rounded
// outline with the window's name. Point at an area, press (pinch, trigger or mouse) and drag:
// the window slides across the room at the same height and keeps facing you. The areas follow
// the windows every frame; a hidden or pinned window shows no area (pinned windows stay put).
// The floor is y = 0 of the 'local-floor' reference space.

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';
import { shown } from './frames.js';
import { FLOOR, floorYaw } from '../floor-math.js';

const PX_PER_M = 400;

function padTexture(label, width, depth, round) {
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(Math.min(1024, width * PX_PER_M));
  canvas.height = Math.round(canvas.width * (depth / width));
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height, line = Math.max(4, w * 0.008);
  ctx.strokeStyle = HOLO.cyanCss; ctx.fillStyle = 'rgba(63, 216, 255, 0.10)';
  ctx.lineWidth = line; ctx.shadowColor = HOLO.cyanCss; ctx.shadowBlur = line * 2;
  ctx.beginPath();
  if (round) ctx.ellipse(w / 2, h / 2, w / 2 - line * 2, h / 2 - line * 2, 0, 0, Math.PI * 2);
  else ctx.roundRect(line * 2, line * 2, w - line * 4, h - line * 4, Math.min(w, h) * 0.18);
  ctx.fill();
  ctx.setLineDash([line * 4, line * 2.5]); ctx.stroke(); ctx.setLineDash([]);
  ctx.shadowBlur = 0;
  // Four-way arrows plus the name: "drag this to move the window".
  const s = Math.min(h * 0.32, w * 0.12), cx = w / 2, cy = h * 0.42;
  ctx.lineWidth = line; ctx.lineCap = 'round'; ctx.lineJoin = 'round'; ctx.beginPath();
  for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
    const tx = cx + dx * s, ty = cy + dy * s;
    ctx.moveTo(cx, cy); ctx.lineTo(tx, ty);
    ctx.moveTo(tx - dx * s * 0.3 - dy * s * 0.25, ty - dy * s * 0.3 - dx * s * 0.25);
    ctx.lineTo(tx, ty);
    ctx.lineTo(tx - dx * s * 0.3 + dy * s * 0.25, ty - dy * s * 0.3 + dx * s * 0.25);
  }
  ctx.stroke();
  ctx.fillStyle = HOLO.ice; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.font = `600 ${Math.round(Math.min(h * 0.16, w * 0.07))}px ${FONT}`;
  ctx.fillText(label.toUpperCase(), cx, h * 0.82, w * 0.8);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = 8;
  return texture;
}

export class FloorPads {
  constructor(scene) {
    this.root = new THREE.Group();
    this.root.name = 'floor-areas';
    scene.add(this.root);
    this.pads = new Map(); // window name -> mesh
    this.hovered = null;
    this.active = null; // the area being dragged
    this.enabled = true;
    this.visible = [];
    this.tmp = { at: new THREE.Vector3(), forward: new THREE.Vector3(), scale: new THREE.Vector3() };
  }

  /** An area for window `name` (root), `width` x `depth` metres at scale 1; `round` for the graph. */
  add(name, root, label, width, depth, round = false) {
    const geometry = new THREE.PlaneGeometry(width, depth);
    geometry.rotateX(-Math.PI / 2); // lie on the floor
    const mesh = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({ map: padTexture(label, width, depth, round), transparent: true, depthWrite: false, side: THREE.DoubleSide }));
    mesh.renderOrder = 1;
    mesh.userData = { kind: 'floorpad', window: name, root, label };
    mesh.visible = false;
    this.root.add(mesh);
    this.pads.set(name, mesh);
    return mesh;
  }

  setHover(mesh) { this.hovered = mesh?.userData.kind === 'floorpad' ? mesh : null; }

  /**
   * Follow the windows. `hidden(name)` says when a window shows no area (pinned, or a mode that
   * owns it); `opacity` is the global window opacity.
   */
  update(hidden, opacity = 1) {
    const { at, forward, scale } = this.tmp;
    for (const [name, pad] of this.pads) {
      const root = pad.userData.root;
      const on = this.enabled && shown(root) && !hidden(name);
      pad.visible = on;
      if (!on) continue;
      root.getWorldPosition(at);
      root.getWorldDirection(forward); // a window's front (+Z) faces the analyst
      root.getWorldScale(scale);
      pad.position.set(at.x, FLOOR.y, at.z);
      pad.rotation.set(0, floorYaw(forward), 0);
      pad.scale.setScalar(Math.max(0.2, scale.x));
      const lit = pad === this.hovered || pad === this.active;
      pad.material.opacity = (lit ? 1 : 0.45) * Math.max(0.25, opacity);
      pad.material.color.set(pad === this.active ? HOLO.accent : 0xffffff);
    }
  }

  get targets() {
    this.visible.length = 0;
    if (this.enabled) for (const pad of this.pads.values()) if (pad.visible) this.visible.push(pad);
    return this.visible;
  }
}
