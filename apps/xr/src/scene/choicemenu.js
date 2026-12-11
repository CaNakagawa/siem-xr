// A small list of choices that opens beside the control that asked for it (for example the
// graph's Sort button). Tap a choice to pick it; Close dismisses it.

import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { HOLO, SURFACE } from './theme.js';
import { makeHalo } from './holo.js';

const W = 640, ROW = 84;

export class ChoiceMenu {
  constructor(scene) {
    this.root = new THREE.Group();
    this.root.name = 'choice-menu';
    this.root.visible = false;
    scene.add(this.root);
    this.canvas = document.createElement('canvas');
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.mesh = null;
    this.regions = [];
    this.textScale = 1;
  }

  get opened() { return this.root.visible; }
  get targets() { return this.root.visible && this.mesh ? [this.mesh] : []; }

  /**
   * options: [{ id, label, sub, active }]; onPick(id). Opens beside `anchor`, facing the camera.
   * onTitle: what tapping the title does, if anything (J05 tapped "OTHER ALERTS WITH …" for the list).
   */
  open(title, options, anchor, camera, onPick, { onTitle = null } = {}) {
    this.title = title;
    this.onTitle = onTitle;
    this.options = options;
    this.onPick = onPick;
    const height = 100 + options.length * ROW + 100;
    this.canvas.width = W;
    if (this.canvas.height !== height) {
      // A GPU texture keeps the size it was first uploaded with: a menu with a different number
      // of options needs a new texture, or it draws garbled (0.8.1 fix).
      this.canvas.height = height;
      this.texture.dispose();
      this.texture = new THREE.CanvasTexture(this.canvas);
      this.texture.colorSpace = THREE.SRGBColorSpace;
    }
    const width = 0.34, planeHeight = width * (height / W);
    if (this.mesh) { this.root.remove(this.mesh); this.mesh.geometry.dispose(); this.mesh.material.dispose(); }
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, planeHeight), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true, depthTest: false }));
    this.mesh.renderOrder = 21;
    this.mesh.userData = { kind: 'choicemenu', panel: this };
    this.mesh.add(makeHalo(width, planeHeight, HOLO.cyan, 0.45));
    this.root.add(this.mesh);
    const eye = camera.getWorldPosition(new THREE.Vector3());
    anchor.getWorldPosition(this.root.position);
    const toEye = eye.clone().sub(this.root.position).normalize();
    this.root.position.addScaledVector(toEye, 0.08);
    this.root.position.y -= (planeHeight / 2) * this.textScale - 0.03;
    this.root.scale.setScalar(this.textScale);
    this.root.lookAt(eye);
    this.root.visible = true;
    this.draw();
  }

  close() { this.root.visible = false; }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * this.canvas.height;
    this.regions.find((r) => x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h)?.action();
  }

  setOpacity(value) { if (this.mesh) this.mesh.material.opacity = value; }

  draw() {
    const ctx = this.ctx, H = this.canvas.height;
    this.regions = [];
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 22);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.94)'; ctx.fill();
    ctx.strokeStyle = HOLO.cyanCss; ctx.lineWidth = 3; ctx.stroke();
    ctx.font = `700 26px ${HOLO.mono}`; ctx.fillStyle = HOLO.cyanCss;
    ctx.fillText(t(this.title) + (this.onTitle ? ' ▸' : ''), 28, 60, W - 56);
    if (this.onTitle) this.regions.push({ x: 20, y: 16, w: W - 40, h: 72, action: () => { this.close(); this.onTitle(); } });
    const button = (y, h, label, sub, active, action, color = HOLO.cyanCss) => {
      ctx.beginPath(); ctx.roundRect(20, y + 3, W - 40, h - 6, 12);
      ctx.fillStyle = active ? color : SURFACE.buttonFill; ctx.fill();
      ctx.lineWidth = 2; ctx.strokeStyle = color; ctx.stroke();
      ctx.fillStyle = active ? HOLO.ink : HOLO.ice;
      ctx.font = '600 28px system-ui, sans-serif';
      ctx.fillText(t(label), 40, y + (sub ? 36 : h / 2 + 10), W - 80);
      if (sub) { ctx.font = `19px ${HOLO.mono}`; ctx.fillStyle = active ? HOLO.ink : HOLO.dim; ctx.fillText(t(sub), 40, y + 64, W - 80); }
      this.regions.push({ x: 20, y, w: W - 40, h, action });
    };
    this.options.forEach((option, i) => button(96 + i * ROW, ROW, option.label, option.sub, option.active, () => { this.close(); this.onPick(option.id); }));
    // "Cancel", not "Close": in a verdict menu "Close" read as closing the alert.
    button(H - 92, 76, 'Cancel', '', false, () => this.close(), HOLO.quiet);
    this.texture.needsUpdate = true;
  }
}
