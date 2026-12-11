// Source tabs (0.9.0): a bar above the header with ALL, then only the configured sources (ELASTIC,
// SPLUNK, WAZUH, SENTINEL, OTHERS) and, in training mode, EXAMPLES (source-filter.js availableTabs). Each tab has an icon,
// the number of open alerts from that source and a status dot for its connector. Tapping or
// pressing a tab filters the alert wall. The bar is part of the header window, so it moves,
// scales and hides with it (Hunt mode hides it).

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';
import { SOURCE_TABS, sourceHealth } from '../source-filter.js';

const TAB_W = 0.3;
const TAB_H = 0.07;
const GAP = 0.018;
const PX = 600; // canvas width per tab
const PY = Math.round(PX * (TAB_H / TAB_W));
const COLORS = { all: HOLO.cyanCss, elastic: '#3ec9b0', splunk: '#ff9f43', wazuh: '#4f9dff', sentinel: '#5fb3ff', others: '#b07cff', examples: '#9aa4b2' };

/** Generic glyphs, not product logos: stacked layers, a hexagon, a chevron, a shield, a cloud, three dots, a dashed square. */
function icon(ctx, id, x, y, r, color) {
  ctx.save();
  ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = r * 0.22; ctx.lineJoin = 'round';
  ctx.beginPath();
  if (id === 'all') {
    for (let i = 0; i < 3; i++) {
      const cy = y - r * 0.55 + i * r * 0.55;
      ctx.moveTo(x - r, cy); ctx.lineTo(x, cy - r * 0.4); ctx.lineTo(x + r, cy); ctx.lineTo(x, cy + r * 0.4); ctx.closePath();
    }
    ctx.stroke();
  } else if (id === 'elastic') {
    for (let i = 0; i < 6; i++) { const a = Math.PI / 6 + i * Math.PI / 3; const px = x + r * Math.cos(a), py = y + r * Math.sin(a); if (i) ctx.lineTo(px, py); else ctx.moveTo(px, py); }
    ctx.closePath(); ctx.stroke();
    ctx.beginPath(); ctx.arc(x, y, r * 0.32, 0, Math.PI * 2); ctx.fill();
  } else if (id === 'splunk') {
    ctx.moveTo(x - r * 0.7, y - r); ctx.lineTo(x + r * 0.7, y); ctx.lineTo(x - r * 0.7, y + r); ctx.stroke();
  } else if (id === 'wazuh') {
    ctx.moveTo(x, y - r); ctx.lineTo(x + r * 0.85, y - r * 0.6); ctx.lineTo(x + r * 0.7, y + r * 0.35);
    ctx.lineTo(x, y + r); ctx.lineTo(x - r * 0.7, y + r * 0.35); ctx.lineTo(x - r * 0.85, y - r * 0.6); ctx.closePath(); ctx.stroke();
  } else if (id === 'sentinel') {
    ctx.arc(x - r * 0.4, y + r * 0.1, r * 0.45, Math.PI * 0.5, Math.PI * 1.5);
    ctx.arc(x + r * 0.05, y - r * 0.25, r * 0.55, Math.PI, Math.PI * 1.9);
    ctx.arc(x + r * 0.5, y + r * 0.15, r * 0.4, Math.PI * 1.5, Math.PI * 0.5);
    ctx.closePath(); ctx.stroke();
  } else if (id === 'examples') {
    ctx.setLineDash([r * 0.35, r * 0.25]);
    ctx.strokeRect(x - r * 0.8, y - r * 0.8, r * 1.6, r * 1.6);
    ctx.setLineDash([]);
  } else {
    for (let i = -1; i <= 1; i++) { ctx.moveTo(x + i * r * 0.75 + r * 0.24, y); ctx.arc(x + i * r * 0.75, y, r * 0.24, 0, Math.PI * 2); }
    ctx.fill();
  }
  ctx.restore();
}

export class SourceTabs {
  /** @param {THREE.Object3D} parent the header mesh; `y` is the bar's centre below it. */
  constructor(parent, y, tabs = SOURCE_TABS.filter((tab) => tab.id === 'all')) {
    this.root = new THREE.Group();
    this.root.position.set(0, y, 0.002);
    parent.add(this.root);
    this.active = 'all';
    this.counts = Object.fromEntries(SOURCE_TABS.map((tab) => [tab.id, 0]));
    this.sources = [];
    this.hovered = null;
    this.targets = [];
    this.tabs = [];
    this.opacity = 1;
    this.setTabs(tabs);
  }

  /** Rebuild the bar for another set of tabs (a source configured or removed, training mode). */
  setTabs(tabs) {
    const ids = tabs.map((tab) => tab.id).join(',');
    if (ids === this.tabs.map((tab) => tab.id).join(',')) return false;
    for (const tab of this.tabs) { this.root.remove(tab.mesh); tab.mesh.geometry.dispose(); tab.mesh.material.dispose(); tab.texture.dispose(); }
    this.targets.length = 0; // the array is shared with the pointer targets, so keep its identity
    if (this.hovered && !tabs.some((tab) => tab.id === this.hovered.userData.source)) this.hovered = null;
    this.tabs = tabs.map((tab, i) => {
      const canvas = document.createElement('canvas');
      canvas.width = PX; canvas.height = PY;
      const texture = new THREE.CanvasTexture(canvas);
      texture.colorSpace = THREE.SRGBColorSpace;
      texture.anisotropy = 4;
      const mesh = new THREE.Mesh(new THREE.PlaneGeometry(TAB_W, TAB_H), new THREE.MeshBasicMaterial({ map: texture, transparent: true, opacity: this.opacity }));
      mesh.position.x = (i - (tabs.length - 1) / 2) * (TAB_W + GAP);
      mesh.userData = { kind: 'source', source: tab.id };
      this.root.add(mesh);
      this.targets.push(mesh);
      return { ...tab, mesh, canvas, ctx: canvas.getContext('2d'), texture };
    });
    this.draw();
    return true;
  }

  update(active, counts, sources) {
    this.active = active; this.counts = counts; this.sources = sources;
    this.draw();
  }

  setHover(mesh) {
    const next = mesh?.userData.kind === 'source' ? mesh : null;
    if (next === this.hovered) return;
    this.hovered = next;
    this.draw();
  }

  setOpacity(value) { this.opacity = value; for (const tab of this.tabs) tab.mesh.material.opacity = value; }

  draw() {
    for (const tab of this.tabs) {
      const { ctx } = tab;
      const on = tab.id === this.active, hover = this.hovered === tab.mesh, color = COLORS[tab.id];
      ctx.clearRect(0, 0, PX, PY);
      ctx.fillStyle = on ? HOLO.glassSelected : HOLO.glass;
      ctx.beginPath(); ctx.roundRect(3, 3, PX - 6, PY - 6, 20); ctx.fill();
      ctx.strokeStyle = on ? color : hover ? HOLO.edge : 'rgba(63, 216, 255, 0.25)';
      ctx.lineWidth = on ? 6 : 3; ctx.stroke();
      icon(ctx, tab.id, 52, PY / 2, 26, color);
      ctx.fillStyle = on ? HOLO.ice : HOLO.middle;
      ctx.font = `600 50px ${FONT}`; ctx.textBaseline = 'middle';
      ctx.fillText(tab.label, 102, PY / 2 + 2, PX - 102 - 150);
      ctx.textAlign = 'right';
      ctx.fillStyle = on ? color : HOLO.dim;
      ctx.font = `bold 54px ${FONT}`;
      ctx.fillText(String(this.counts[tab.id] ?? 0), PX - 62, PY / 2 + 2);
      const health = sourceHealth(this.sources, tab.id);
      ctx.fillStyle = health ? '#68d391' : health === false ? '#ff7989' : HOLO.disabled;
      ctx.beginPath(); ctx.arc(PX - 32, PY / 2, 9, 0, Math.PI * 2); ctx.fill();
      ctx.textAlign = 'left';
      tab.texture.needsUpdate = true;
    }
  }
}
