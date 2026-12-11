// A floating virtual keyboard: a separate window that opens below and in front of you, tilted
// like a keyboard on a desk, sized for pressing keys with the index fingertip (or the ray). It
// types into whichever window opened it: the remote desktop, the hunt shell, or a hunt lookup.

import * as THREE from '../three.js';
import { HOLO, SURFACE } from './theme.js';
import { makeHalo } from './holo.js';

const W = 1280, H = 560;
const LETTERS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
const SYMBOLS = ['!@#$%^&*()', '-_=+[]{}\\|', ';:\'",.<>/?', '`~'];

export class VirtualKeyboard {
  constructor(parent) {
    this.width = 0.62;
    this.height = this.width * (H / W);
    this.root = new THREE.Group();
    this.root.name = 'keyboard';
    this.root.visible = false;
    parent.add(this.root);
    this.canvas = document.createElement('canvas');
    this.canvas.width = W;
    this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.texture.anisotropy = 4;
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(this.width, this.height), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true }));
    this.mesh.userData = { kind: 'keyboard', panel: this };
    this.root.add(this.mesh);
    this.mesh.add(makeHalo(this.width, this.height, HOLO.cyan, 0.3));
    this.bar = new THREE.Mesh(new THREE.PlaneGeometry(this.width * 0.6, this.height * (56 / H)), new THREE.MeshBasicMaterial({ visible: false }));
    this.bar.position.set(-this.width * 0.18, this.height / 2 - this.height * (28 / H), 0.004);
    this.bar.userData = { kind: 'keyboardBar', window: 'keyboard' };
    this.root.add(this.bar);
    this.target = null; // { label, send(key), keys: { arrows, ctrl } }
    this.shift = false;
    this.symbols = false;
    this.ctrl = false;
    this.flash = null;
    this.placed = false;
    this.regions = [];
    this.draw();
  }

  get opened() { return this.root.visible; }
  get targets() { return this.root.visible ? [this.mesh, this.bar] : []; }

  /** Open for a target; unless the analyst moved it, place it below and in front of the eyes. */
  open(target, camera) {
    this.target = target;
    if (!this.placed && camera) {
      const eye = camera.getWorldPosition(new THREE.Vector3());
      const forward = new THREE.Vector3();
      camera.getWorldDirection(forward); forward.y = 0; forward.normalize();
      const world = eye.clone().addScaledVector(forward, 0.42); world.y -= 0.34;
      this.root.position.copy(this.root.parent.worldToLocal(world));
      this.root.lookAt(eye); // tilts it toward you, like a keyboard on a desk
    }
    this.root.visible = true;
    this.draw();
  }

  close() { this.root.visible = false; this.target = null; }

  toggle(target, camera) { if (this.opened && this.target?.label === target.label) this.close(); else this.open(target, camera); }

  press(key) {
    if (key === 'Shift') { this.shift = !this.shift; return this.draw(); }
    if (key === 'Symbols') { this.symbols = !this.symbols; return this.draw(); }
    if (key === 'Ctrl') { this.ctrl = !this.ctrl; return this.draw(); }
    if (key === 'Hide') return this.close();
    const value = key === 'Space' ? ' ' : key.length === 1 && this.shift ? key.toUpperCase() : key;
    this.target?.send(value, { ctrl: this.ctrl });
    this.flash = { key, until: performance.now() + 140 };
    if (this.shift || this.ctrl) { this.shift = false; this.ctrl = false; }
    this.draw();
  }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * H;
    this.regions.find((r) => x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h)?.action();
  }

  setOpacity(value) { this.mesh.material.opacity = Math.max(0.4, value); }

  update() { if (this.flash && performance.now() > this.flash.until) { this.flash = null; this.draw(); } }

  key(x, y, w, h, label, value, { active = false, color = HOLO.cyanCss } = {}) {
    const ctx = this.ctx;
    const lit = active || this.flash?.key === value;
    ctx.beginPath();
    ctx.roundRect(x + 3, y + 3, w - 6, h - 6, 10);
    ctx.fillStyle = lit ? color : SURFACE.buttonFill;
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = lit ? HOLO.ink : HOLO.ice;
    ctx.font = `600 ${label.length > 2 ? 24 : 34}px ${HOLO.mono}`;
    ctx.textAlign = 'center';
    ctx.fillText(label, x + w / 2, y + h / 2 + (label.length > 2 ? 9 : 12), w - 10);
    ctx.textAlign = 'left';
    this.regions.push({ x, y, w, h, action: () => this.press(value) });
  }

  draw() {
    const ctx = this.ctx;
    this.regions = [];
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 22);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.92)'; ctx.fill();
    ctx.strokeStyle = HOLO.cyanCss; ctx.lineWidth = 3; ctx.stroke();
    ctx.font = `600 22px ${HOLO.mono}`; ctx.fillStyle = HOLO.cyanCss;
    ctx.fillText(`⌨ TYPING INTO: ${(this.target?.label || '—').toUpperCase()}`, 28, 40);
    this.key(W - 170, 8, 158, 48, 'Hide', 'Hide', { color: HOLO.quiet });
    const rows = this.symbols ? SYMBOLS : LETTERS;
    const kw = (W - 40) / 10, kh = 82, top = 64;
    rows.forEach((row, r) => {
      const offset = 20 + ((10 - row.length) * kw) / 2;
      [...row].forEach((k, i) => this.key(offset + i * kw, top + r * kh, kw, kh, this.shift ? k.toUpperCase() : k, k));
    });
    const keys = this.target?.keys || {};
    const bottom = [['Shift', 1.2, 'Shift'], [this.symbols ? 'abc' : '#+=', 1.1, 'Symbols'], ...(keys.ctrl ? [['Ctrl', 1, 'Ctrl']] : []), ['Esc', 0.9, 'Escape'], ['Tab', 0.9, 'Tab'], ['Space', 2.6, 'Space'], ['⌫', 1.1, 'Backspace'], ['⏎', 1.3, 'Enter'],
      ...(keys.arrows ? [['←', 0.8, 'ArrowLeft'], ['↑', 0.8, 'ArrowUp'], ['↓', 0.8, 'ArrowDown'], ['→', 0.8, 'ArrowRight']] : [])];
    const total = bottom.reduce((sum, [, w]) => sum + w, 0);
    let x = 20;
    for (const [label, w, value] of bottom) {
      const width = ((W - 40) * w) / total;
      this.key(x, top + 4 * kh, width, kh, label, value, { active: (value === 'Shift' && this.shift) || (value === 'Ctrl' && this.ctrl) || (value === 'Symbols' && this.symbols) });
      x += width;
    }
    this.texture.needsUpdate = true;
  }
}
