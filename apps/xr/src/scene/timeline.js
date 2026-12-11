// Case timeline: a wide strip with the case's events in time order, one lane per kind (alerts,
// telemetry events from hunts, hunts run, notes). Tapping a marker selects it, shows its details
// on the strip, and highlights its indicators in the graph (the caller does that in onPick).
// Drawn on a canvas like the other windows; it never renders SIEM data as HTML.

import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { HOLO, FONT, SEVERITY_COLORS } from './theme.js';
import { makeHalo } from './holo.js';
import { LANES, timelineLayout, nearestItem, tickLabel } from './timeline-math.js';

const W = 2048, H = 420;
const TOP = 96, LANE_H = 52, AXIS = TOP + LANES.length * LANE_H + 8;
const COLORS = { alert: '#ff7989', event: HOLO.cyanCss, hunt: HOLO.violet, note: HOLO.accent, action: HOLO.dim, playbook: HOLO.accent, context: HOLO.violet };
const LABELS = { alert: 'ALERTS', event: 'EVENTS', hunt: 'HUNTS', note: 'STEPS' };
const LEFT = 150; // lane titles

export class TimelinePanel {
  constructor(parent) {
    this.width = 1.5;
    this.height = this.width * (H / W);
    this.root = new THREE.Group();
    this.root.name = 'timeline';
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
    this.mesh.userData = { kind: 'timeline', panel: this };
    this.root.add(this.mesh);
    this.mesh.add(makeHalo(this.width, this.height, HOLO.violet, 0.35));
    this.bar = new THREE.Mesh(new THREE.PlaneGeometry(this.width * 0.5, this.height * 0.16), new THREE.MeshBasicMaterial({ visible: false }));
    this.bar.position.set(-this.width * 0.2, this.height * 0.41, 0.004);
    this.bar.userData = { kind: 'timelineBar' };
    this.root.add(this.bar);
    this.events = [];
    this.layout = { items: [] };
    this.selected = null;
    this.title = '';
    this.onPick = null;
    this.draw();
  }

  get opened() { return this.root.visible; }
  get targets() { return this.root.visible ? [this.bar, this.mesh] : []; }

  setEvents(events, title = '') {
    this.events = events || [];
    this.title = title;
    if (this.selected && !this.events.includes(this.selected)) this.selected = null;
    this.draw();
  }

  show(visible) { this.root.visible = visible; }

  setOpacity(value) { this.mesh.material.opacity = value; }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * H;
    if (y > H - 70 && x > W - 220) { this.show(false); return; } // ✕ Hide
    const lane = Math.floor((y - TOP) / LANE_H);
    const item = nearestItem(this.layout.items, x - LEFT, lane, 40);
    if (!item) return;
    this.selected = item.event;
    this.draw();
    this.onPick?.(item.event);
  }

  draw() {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 26);
    ctx.fillStyle = 'rgba(6, 4, 22, 0.86)'; ctx.fill();
    ctx.lineWidth = 3; ctx.strokeStyle = HOLO.violet; ctx.stroke();
    ctx.textAlign = 'left';
    ctx.font = `600 26px ${HOLO.mono}`; ctx.fillStyle = HOLO.violet;
    const eyebrow = t('// CASE TIMELINE');
    ctx.fillText(eyebrow, 40, 56);
    const titleX = Math.max(360, 40 + ctx.measureText(eyebrow).width + 28); // a longer eyebrow (pt-BR) pushes the title right
    ctx.font = `700 34px ${FONT}`; ctx.fillStyle = HOLO.ice;
    ctx.fillText(t(this.title || 'No case open'), titleX, 58, W - 540 - titleX);
    ctx.font = `20px ${HOLO.mono}`; ctx.fillStyle = HOLO.disabled; ctx.textAlign = 'right';
    ctx.fillText(t(`${this.events.length} event(s) · drag the title to move`), W - 40, 56);
    ctx.textAlign = 'left';

    const stripW = W - LEFT - 40;
    this.layout = timelineLayout(this.events, stripW);
    LANES.forEach((lane, i) => {
      const y = TOP + i * LANE_H;
      ctx.fillStyle = i % 2 ? 'rgba(255,255,255,0.025)' : 'rgba(255,255,255,0.05)';
      ctx.fillRect(LEFT, y, stripW, LANE_H);
      ctx.font = `700 18px ${HOLO.mono}`; ctx.fillStyle = COLORS[lane];
      ctx.fillText(t(LABELS[lane]), 40, y + LANE_H / 2 + 6);
    });
    if (!this.layout.items.length) {
      ctx.font = `26px ${FONT}`; ctx.fillStyle = HOLO.dim;
      ctx.fillText(t('Open or create a case in the Hunt mode console; its alerts, hunts and notes appear here in time order.'), LEFT + 20, TOP + 2 * LANE_H);
    } else {
      const span = Date.parse(this.layout.end) - Date.parse(this.layout.start);
      ctx.strokeStyle = 'rgba(180, 160, 255, 0.35)'; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(LEFT, AXIS); ctx.lineTo(LEFT + stripW, AXIS); ctx.stroke();
      ctx.font = `18px ${HOLO.mono}`; ctx.fillStyle = HOLO.dim; ctx.textAlign = 'center';
      for (const tick of this.layout.ticks) {
        ctx.fillRect(LEFT + tick.x - 1, AXIS - 6, 2, 12);
        ctx.fillText(tickLabel(tick.time, span), LEFT + tick.x, AXIS + 30);
      }
      ctx.textAlign = 'left';
      for (const item of this.layout.items) {
        const x = LEFT + item.x, y = TOP + item.lane * LANE_H + LANE_H / 2;
        const color = item.event.kind === 'alert' ? (SEVERITY_COLORS[item.event.severity] || COLORS.alert) : COLORS[item.event.kind];
        const chosen = item.event === this.selected;
        ctx.fillStyle = color;
        ctx.beginPath();
        if (item.event.kind === 'alert') { ctx.moveTo(x, y - 14); ctx.lineTo(x + 12, y); ctx.lineTo(x, y + 14); ctx.lineTo(x - 12, y); ctx.closePath(); }
        else if (item.event.kind === 'note') ctx.rect(x - 10, y - 10, 20, 20);
        else ctx.arc(x, y, item.event.kind === 'hunt' ? 11 : 8, 0, Math.PI * 2);
        ctx.fill();
        if (chosen) { ctx.lineWidth = 4; ctx.strokeStyle = HOLO.ice; ctx.beginPath(); ctx.arc(x, y, 20, 0, Math.PI * 2); ctx.stroke(); }
      }
    }
    // Selected event, or a hint.
    const e = this.selected;
    ctx.font = `600 26px ${FONT}`; ctx.fillStyle = e ? HOLO.ice : HOLO.dim;
    const line = e ? `${e.time.replace('T', ' ').slice(0, 19)}  ·  ${e.kind.toUpperCase()}  ·  ${e.title}` : 'Tap a marker: its details appear here and its indicators light up in the graph.';
    ctx.fillText(t(line), 40, H - 52, W - 320);
    if (e?.detail) { ctx.font = `20px ${HOLO.mono}`; ctx.fillStyle = HOLO.dim; ctx.fillText(e.detail, 40, H - 22, W - 320); }
    ctx.beginPath(); ctx.roundRect(W - 210, H - 74, 170, 56, 12);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.7)'; ctx.fill(); ctx.strokeStyle = HOLO.quiet; ctx.lineWidth = 2; ctx.stroke();
    ctx.font = `600 24px ${FONT}`; ctx.fillStyle = HOLO.ice; ctx.textAlign = 'center';
    ctx.fillText(t('✕ Hide'), W - 125, H - 38); // a window hides; "Close" is for alerts and cases
    ctx.textAlign = 'left';
    this.texture.needsUpdate = true;
  }
}
