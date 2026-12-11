// AI assistant panel (0.9.2): a window with the question, the answer and four buttons
// (Ask by voice, Type, Send, Close). Which provider answers and whether the open alert or case
// is shared are set in Room controls → Mixed reality (rows "AI" and "AI sees"), and shown on the
// panel's status line. The answer is advisory text drawn on a canvas, never HTML.

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';
import { makeHalo } from './holo.js';

const W = 1024, H = 1240;
const BUTTONS = [
  { action: 'voice', label: '🎙 Ask by voice', x: 24, w: 300 },
  { action: 'type', label: '⌨ Type', x: 340, w: 200 },
  { action: 'send', label: 'Send ▶', x: 556, w: 200 },
  { action: 'close', label: '✕ Hide', x: 772, w: 228 },
];
const BUTTON_Y = 1140, BUTTON_H = 80;

/** Break text into lines that fit `width` pixels, keeping paragraph breaks. */
export function wrapLines(ctx, text, width) {
  const out = [];
  for (const paragraph of String(text || '').split('\n')) {
    if (!paragraph.trim()) { out.push(''); continue; }
    let line = '';
    for (const word of paragraph.split(/\s+/)) {
      const next = line ? `${line} ${word}` : word;
      if (ctx.measureText(next).width <= width || !line) line = next;
      else { out.push(line); line = word; }
    }
    if (line) out.push(line);
  }
  return out;
}

export class AiPanel {
  constructor(parent, { width = 0.7 } = {}) {
    this.width = width;
    this.height = width * (H / W);
    this.root = new THREE.Group();
    this.root.name = 'ai-panel';
    this.root.visible = false;
    parent.add(this.root);
    this.canvas = document.createElement('canvas');
    this.canvas.width = W; this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.texture.anisotropy = 4;
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(this.width, this.height), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true }));
    this.mesh.userData = { kind: 'aipanel', panel: this };
    this.root.add(this.mesh);
    this.mesh.add(makeHalo(this.width, this.height, 0xb07cff, 0.35));
    this.bar = new THREE.Mesh(new THREE.PlaneGeometry(this.width * 0.7, this.height * 0.07), new THREE.MeshBasicMaterial({ visible: false }));
    this.bar.position.set(0, this.height / 2 - this.height * 0.04, 0.002);
    this.bar.userData = { kind: 'aiBar', panel: this };
    this.root.add(this.bar);
    this.targets = [this.mesh, this.bar];
    this.draft = '';
    this.question = '';
    this.answer = '';
    this.status = 'No AI provider configured on the gateway';
    this.busy = false;
    this.listening = false;
    this.scroll = 0;
    this.on = {}; // voice(), type(), send(), close()
    this.draw();
  }

  get opened() { return this.root.visible; }

  /** A key from the floating keyboard or the desktop keyboard. */
  key(value) {
    if (value === 'Enter') return this.on.send?.();
    if (value === 'Backspace') this.draft = this.draft.slice(0, -1);
    else if (typeof value === 'string' && value.length === 1 && this.draft.length < 2000) this.draft += value;
    this.draw();
  }

  /** Map a tap (texture coordinates) to a button, or scroll the answer. */
  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * H;
    const hit = BUTTONS.find((b) => x >= b.x && x <= b.x + b.w && y >= BUTTON_Y && y <= BUTTON_Y + BUTTON_H);
    if (hit) return this.on[hit.action]?.();
    if (y > 400 && y < BUTTON_Y - 10) { this.scroll += y > (400 + BUTTON_Y) / 2 ? 6 : -6; this.scroll = Math.max(0, this.scroll); this.draw(); }
  }

  set(fields) { Object.assign(this, fields); if ('answer' in fields) this.scroll = 0; this.draw(); }

  setOpacity(value) { this.mesh.material.opacity = value; }

  draw() {
    const { ctx } = this;
    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = HOLO.glass; ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 26); ctx.fill();
    ctx.strokeStyle = 'rgba(176, 124, 255, 0.55)'; ctx.lineWidth = 4; ctx.stroke();
    ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = HOLO.ice; ctx.font = `bold 46px ${FONT}`;
    ctx.fillText('✦ AI ASSISTANT', 32, 66);
    ctx.font = `500 26px ${HOLO.mono}`; ctx.fillStyle = HOLO.dim;
    ctx.fillText(this.status, 32, 108, W - 64);
    ctx.fillStyle = HOLO.middle; ctx.font = `600 28px ${HOLO.mono}`;
    ctx.fillText('ADVISORY ONLY · IT CANNOT ACT ON SYSTEMS', 32, 146);

    // Question (the draft while typing).
    ctx.fillStyle = 'rgba(8, 38, 66, 0.92)'; ctx.beginPath(); ctx.roundRect(24, 170, W - 48, 210, 16); ctx.fill();
    ctx.font = `30px ${FONT}`;
    const shown = this.listening ? '🎙 Listening… ask your question' : this.draft || this.question || 'Ask by voice, or Type a question. Example: "what should I check next on this host?"';
    ctx.fillStyle = this.draft || this.listening ? HOLO.ice : this.question ? HOLO.middle : HOLO.dim;
    wrapLines(ctx, shown + (this.draft ? '▌' : ''), W - 96).slice(-5).forEach((line, i) => ctx.fillText(line, 48, 216 + i * 38));

    // Answer.
    ctx.font = `30px ${FONT}`;
    const lines = this.busy ? ['Thinking…'] : wrapLines(ctx, this.answer || '', W - 72);
    const visible = Math.floor((BUTTON_Y - 440) / 38);
    this.scroll = Math.min(this.scroll, Math.max(0, lines.length - visible));
    ctx.fillStyle = HOLO.body;
    lines.slice(this.scroll, this.scroll + visible).forEach((line, i) => {
      ctx.fillStyle = /^\s*(```|SPL|ES\|QL|KQL|index=|FROM |\|)/.test(line) ? HOLO.cyanCss : HOLO.body;
      ctx.fillText(line, 36, 440 + i * 38, W - 72);
    });
    if (lines.length > visible) {
      ctx.fillStyle = HOLO.dim; ctx.font = `24px ${HOLO.mono}`;
      ctx.fillText(`${this.scroll + 1}-${Math.min(lines.length, this.scroll + visible)} / ${lines.length} · tap the lower half to scroll down, upper half to scroll up`, 36, BUTTON_Y - 14, W - 72);
    }

    for (const b of BUTTONS) {
      const disabled = this.busy && (b.action === 'send' || b.action === 'voice');
      const active = (b.action === 'voice' && this.listening);
      ctx.fillStyle = active ? 'rgba(176, 124, 255, 0.35)' : 'rgba(10, 30, 52, 0.95)';
      ctx.beginPath(); ctx.roundRect(b.x, BUTTON_Y, b.w, BUTTON_H, 18); ctx.fill();
      ctx.strokeStyle = disabled ? HOLO.disabled : b.action === 'send' ? HOLO.accent : '#b07cff'; ctx.lineWidth = 3; ctx.stroke();
      ctx.fillStyle = disabled ? HOLO.disabled : HOLO.ice; ctx.font = `600 32px ${FONT}`; ctx.textAlign = 'center';
      ctx.fillText(b.label, b.x + b.w / 2, BUTTON_Y + 52, b.w - 16);
      ctx.textAlign = 'left';
    }
    this.texture.needsUpdate = true;
  }
}
