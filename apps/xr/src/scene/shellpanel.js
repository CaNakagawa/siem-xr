// The hunt shell window: a terminal (terminal.js) above an on-panel keyboard, talking to the
// gateway's preconfigured shell (services/gateway/src/shell.mjs). Grab the title bar to move
// it, pull its corner to resize, pin it. Keys can be pressed with the index finger, the ray,
// or, in the desktop preview, the real keyboard.

import * as THREE from '../three.js';
import { api } from '../api.js';
import { Terminal, keyBytes } from '../terminal.js';
import { HOLO, SURFACE } from './theme.js';
import { makeHalo } from './holo.js';

const W = 1280, H = 1120;
const TOP = 70, CELL_H = 26, FONT_PX = 20;
const ROWS_KEYS = ['1234567890-=', 'qwertyuiop[]', "asdfghjkl;'", 'zxcvbnm,./\\'];
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class ShellPanel {
  constructor(parent) {
    this.width = 1.1;
    this.height = this.width * (H / W);
    this.root = new THREE.Group();
    this.root.name = 'shell';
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
    this.mesh.userData = { kind: 'shell', panel: this };
    this.root.add(this.mesh);
    this.mesh.add(makeHalo(this.width, this.height, HOLO.violet, 0.35));
    this.bar = new THREE.Mesh(new THREE.PlaneGeometry(this.width * (760 / W), this.height * (60 / H)), new THREE.MeshBasicMaterial({ visible: false }));
    this.bar.position.set(this.width * (380 / W - 0.5), this.height / 2 - this.height * (30 / H), 0.004);
    this.bar.userData = { kind: 'shellBar', window: 'shell' };
    this.root.add(this.bar);
    this.term = new Terminal(96, 28);
    this.regions = [];
    this.message = '';
    this.id = null;
    this.generation = 0;
    this.ctrl = false;
    this.shift = false;
    this.placed = false;
    this.onKeyboard = null; // set by the room: opens the floating keyboard
    this.queue = Promise.resolve();
    this.draw();
  }

  get opened() { return this.root.visible; }
  get targets() { return this.root.visible ? [this.bar, this.mesh] : []; }

  /** Show the panel (in front of the camera unless the analyst moved it) and connect. */
  async open(camera) {
    if (!this.placed && camera) {
      const forward = new THREE.Vector3(), eye = camera.getWorldPosition(new THREE.Vector3());
      camera.getWorldDirection(forward); forward.y = 0; forward.normalize();
      const world = eye.clone().addScaledVector(forward, 0.8); world.y -= 0.15;
      this.root.position.copy(this.root.parent.worldToLocal(world));
      this.root.lookAt(eye);
    }
    this.root.visible = true;
    if (this.id) return;
    const ticket = ++this.generation;
    this.term.reset();
    this.status('Opening the shell…');
    try {
      const info = await api.shellInfo();
      if (!info.allowed) return this.status('This device has no host access. On the gateway: npm run pair -- --name quest --rdp');
      if (!info.ready) return this.status('The shell is off. The gateway owner can turn it on with SIEMXR_SHELL=1 in .env, then restart.');
      const session = await api.openShell();
      if (ticket !== this.generation) return;
      this.id = session.id;
      this.status('');
      this.poll(ticket, session.id);
    } catch (error) {
      if (ticket === this.generation) this.status(error.message);
    }
  }

  async poll(ticket, id) {
    let after = 0;
    while (ticket === this.generation && this.id === id) {
      try {
        const out = await api.shellOutput(id, after);
        if (out.text) this.term.write(out.text);
        after = out.next;
      } catch {
        if (ticket === this.generation) { this.id = null; this.status('The shell has ended. Press Reconnect to open a new one.'); }
        return;
      }
      await pause(160);
    }
  }

  close() {
    this.generation += 1;
    const id = this.id;
    this.id = null;
    this.root.visible = false;
    if (id) api.closeShell(id).catch(() => {});
  }

  status(text) { this.message = text; this.draw(); }

  send(data) {
    const id = this.id;
    if (!id || !data) return;
    this.queue = this.queue.then(() => api.shellInput(id, data)).catch(() => {});
  }

  /** Desktop keyboard: returns true when the key went to the shell. */
  keydown(event) {
    if (!this.opened || !this.id) return false;
    const bytes = keyBytes(event.key, { ctrl: event.ctrlKey });
    if (!bytes) return false;
    this.send(bytes);
    return true;
  }

  press(key) {
    if (key === 'Ctrl') { this.ctrl = !this.ctrl; this.draw(); return; }
    if (key === 'Shift') { this.shift = !this.shift; this.draw(); return; }
    const char = key.length === 1 && this.shift ? key.toUpperCase() : key;
    this.send(keyBytes(key === 'Space' ? ' ' : char, { ctrl: this.ctrl }));
    if (this.ctrl || this.shift) { this.ctrl = false; this.shift = false; this.draw(); }
  }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * H;
    this.regions.find((r) => x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h)?.action();
  }

  setOpacity(value) { this.mesh.material.opacity = Math.max(0.35, value); }

  update() { if (this.term.dirty && this.root.visible) this.draw(); }

  // ---- drawing -----------------------------------------------------------------------------

  key(x, y, w, h, label, action, { active = false, color = HOLO.violet } = {}) {
    const ctx = this.ctx;
    ctx.beginPath();
    ctx.roundRect(x + 2, y + 2, w - 4, h - 4, 8);
    ctx.fillStyle = active ? color : SURFACE.buttonFill;
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    ctx.stroke();
    ctx.fillStyle = active ? HOLO.ink : HOLO.ice;
    ctx.font = `600 22px ${HOLO.mono}`;
    ctx.textAlign = 'center';
    ctx.fillText(label, x + w / 2, y + h / 2 + 8, w - 8);
    ctx.textAlign = 'left';
    this.regions.push({ x, y, w, h, action });
  }

  draw() {
    const ctx = this.ctx;
    this.regions = [];
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 22);
    ctx.fillStyle = 'rgba(6, 4, 16, 0.94)'; ctx.fill();
    ctx.strokeStyle = HOLO.violet; ctx.lineWidth = 3; ctx.stroke();
    ctx.font = `700 26px ${HOLO.mono}`; ctx.fillStyle = '#e6d6ff';
    ctx.fillText('HUNT SHELL', 28, 44);
    ctx.font = `20px ${HOLO.mono}`; ctx.fillStyle = HOLO.disabled;
    ctx.fillText('drag to move', 230, 43);
    this.key(W - 488, 10, 150, 50, '⌨ Keyboard', () => this.onKeyboard?.());
    this.key(W - 330, 10, 150, 50, this.id ? 'Reconnect' : 'Connect', () => { this.close(); this.open(null); });
    this.key(W - 172, 10, 160, 50, '✕ End shell', () => this.close(), { color: HOLO.quiet }); // ends the session
    // Terminal.
    ctx.fillStyle = '#05030c';
    ctx.fillRect(20, TOP - 6, W - 40, this.term.rows * CELL_H + 12);
    if (this.message) {
      ctx.font = `24px ${HOLO.mono}`; ctx.fillStyle = HOLO.body;
      String(this.message).match(/.{1,84}(\s|$)/g)?.forEach((line, i) => ctx.fillText(line.trim(), 36, TOP + 40 + i * 34));
    } else {
      const cw = (W - 72) / this.term.cols;
      for (let y = 0; y < this.term.rows; y++) {
        const row = this.term.grid[y];
        let x = 0;
        while (x < this.term.cols) { // draw runs of the same style together
          const { fg, bold } = row[x];
          let text = '';
          const start = x;
          while (x < this.term.cols && row[x].fg === fg && row[x].bold === bold) { text += row[x].ch; x += 1; }
          if (text.trim()) {
            ctx.font = `${bold ? 700 : 400} ${FONT_PX}px ${HOLO.mono}`;
            ctx.fillStyle = fg;
            for (let i = 0; i < text.length; i++) if (text[i] !== ' ') ctx.fillText(text[i], 36 + (start + i) * cw, TOP + 18 + y * CELL_H);
          }
        }
      }
      if (this.id) { ctx.fillStyle = 'rgba(176, 124, 255, 0.75)'; ctx.fillRect(36 + this.term.x * cw, TOP + y0(this.term.y), cw, CELL_H - 4); }
    }
    // Keyboard.
    const ky = TOP + this.term.rows * CELL_H + 18;
    const kh = 52;
    ROWS_KEYS.forEach((row, r) => {
      const kw = (W - 40) / 12;
      const offset = 20 + ((12 - row.length) * kw) / 2;
      [...row].forEach((k, i) => this.key(offset + i * kw, ky + r * kh, kw, kh, this.shift ? k.toUpperCase() : k, () => this.press(k)));
    });
    const specials = [['Ctrl', 1.3], ['Shift', 1.3], ['Esc', 1], ['Tab', 1], ['Space', 2.6], ['⌫', 1.1], ['⏎', 1.3], ['←', 0.85], ['↑', 0.85], ['↓', 0.85], ['→', 0.85]];
    const total = specials.reduce((sum, [, w]) => sum + w, 0);
    let sx = 20;
    const map = { '⌫': 'Backspace', '⏎': 'Enter', Esc: 'Escape', '←': 'ArrowLeft', '↑': 'ArrowUp', '↓': 'ArrowDown', '→': 'ArrowRight' };
    for (const [label, w] of specials) {
      const width = ((W - 40) * w) / total;
      this.key(sx, ky + 4 * kh, width, kh, label, () => this.press(map[label] || label), { active: (label === 'Ctrl' && this.ctrl) || (label === 'Shift' && this.shift) });
      sx += width;
    }
    this.term.dirty = false;
    this.texture.needsUpdate = true;
  }
}

function y0(row) { return row * CELL_H; }
