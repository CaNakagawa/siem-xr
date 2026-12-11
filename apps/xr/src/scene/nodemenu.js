// The hunt menu beside an indicator: tapping a node in the graph opens this small panel next to
// it. First Indicator details (what the SIEMs know, drawn next to the node), then the hunt options
// in the order an analyst asks them (indicator-guide.js), each with the question it answers, then
// Remove from graph and Close. Answers appear beside the node and in the results panel.

import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { api } from '../api.js';
import { HOLO, SURFACE, ENTITY_COLORS } from './theme.js';
import { drawBadge, iconKind } from './icons.js';
import { makeHalo } from './holo.js';
import { orderPivots, pivotSub, ipScope } from '../indicator-guide.js';

const W = 640, H = 980;

const NEAR_M = 0.82; // desktop page: how far the menu may open from the eye, metres (1.05 m still left rows at 6.5 px on 1280x720 and 1440x860, third QA pass)

export class NodeMenu {
  constructor(scene) {
    this.width = 0.32;
    this.height = this.width * (H / W);
    this.root = new THREE.Group();
    this.root.name = 'node-menu';
    this.root.visible = false;
    scene.add(this.root);
    this.canvas = document.createElement('canvas');
    this.canvas.width = W;
    this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(this.width, this.height), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true, depthTest: false }));
    this.mesh.renderOrder = 20; // stays readable in front of the graph it belongs to
    this.mesh.userData = { kind: 'nodemenu', panel: this };
    this.root.add(this.mesh);
    this.mesh.add(makeHalo(this.width, this.height, HOLO.cyan, 0.45));
    this.regions = [];
    this.entity = null;
    this.pivots = null;
    this.ticket = 0;
    this.handlers = {};
    this.tmp = { eye: new THREE.Vector3(), right: new THREE.Vector3(), up: new THREE.Vector3(0, 1, 0) };
  }

  get opened() { return this.root.visible; }
  get targets() { return this.root.visible ? [this.mesh] : []; }

  /** Open beside `anchor` (the node's object) for `entity`. handlers: { details(), run(pivot), remove(), close(), related?: { count, open() } } */
  async open(entity, anchor, camera, handlers) {
    this.entity = entity;
    this.handlers = handlers;
    this.pivots = null;
    this.scope = '';
    this.error = '';
    const { eye, right, up } = this.tmp;
    camera.getWorldPosition(eye);
    anchor.getWorldPosition(this.root.position);
    right.subVectors(this.root.position, eye).cross(up).normalize(); // to the right as seen by the viewer
    this.root.position.addScaledVector(right, (this.width / 2) * (this.textScale || 1) + 0.07);
    this.root.position.addScaledVector(this.root.position.clone().sub(eye).normalize(), -0.06);
    // On a screen (near: set by the page) the menu comes closer, at most NEAR_M away: beside a node
    // 1.8 m off its rows were about 6 px tall at 1920×1080 (analyst profiles 2026-12-11).
    const away = this.root.position.distanceTo(eye);
    if (this.near && away > NEAR_M) this.root.position.lerpVectors(eye, this.root.position, NEAR_M / away);
    this.root.scale.setScalar(this.textScale || 1);
    this.root.lookAt(eye);
    this.root.visible = true;
    this.draw();
    const ticket = ++this.ticket;
    try {
      const catalog = await api.huntPivots(entity.type, entity.value);
      if (ticket === this.ticket) { this.scope = entity.type === 'ip' ? ipScope(catalog.pivots) : ''; this.pivots = orderPivots(entity.type, catalog.pivots, this.scope); this.draw(); }
    } catch (error) {
      if (ticket === this.ticket) { this.error = error.message; this.pivots = []; this.draw(); }
    }
  }

  close() { this.root.visible = false; this.entity = null; this.ticket += 1; }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * W, y = (1 - uv.y) * H;
    this.regions.find((r) => !r.disabled && x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h)?.action();
  }

  setOpacity(value) { this.mesh.material.opacity = value; }

  button(y, h, label, action, { sub, color = HOLO.cyanCss, disabled = false } = {}) {
    const ctx = this.ctx;
    ctx.beginPath(); ctx.roundRect(22, y + 3, W - 44, h - 6, 12);
    ctx.fillStyle = disabled ? 'rgba(20, 32, 44, 0.6)' : SURFACE.buttonFill; ctx.fill();
    ctx.lineWidth = 2; ctx.strokeStyle = disabled ? HOLO.disabled : color; ctx.stroke();
    ctx.fillStyle = disabled ? HOLO.disabled : HOLO.ice;
    ctx.font = `600 26px system-ui, sans-serif`;
    ctx.fillText(t(label), 40, y + (sub ? h / 2 : h / 2 + 9), W - 80);
    if (sub) { ctx.font = `20px ${HOLO.mono}`; ctx.fillStyle = HOLO.dim; ctx.fillText(t(sub), 40, y + h / 2 + 28, W - 80); }
    this.regions.push({ x: 22, y, w: W - 44, h, action, disabled });
  }

  draw() {
    const ctx = this.ctx;
    this.regions = [];
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 22);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.94)'; ctx.fill();
    const entity = this.entity;
    if (!entity) return;
    const color = ENTITY_COLORS[entity.type] || HOLO.cyanCss;
    ctx.strokeStyle = color; ctx.lineWidth = 3; ctx.stroke();
    drawBadge(ctx, iconKind(entity.type, entity.value), 62, 66, 36, color);
    ctx.font = `700 20px ${HOLO.mono}`; ctx.fillStyle = color;
    ctx.fillText(`${entity.type.toUpperCase()}${this.scope ? ` · ${this.scope.toUpperCase()}` : ''}`, 112, 52);
    ctx.font = `600 26px ${HOLO.mono}`; ctx.fillStyle = HOLO.ice;
    ctx.fillText(entity.value, 112, 88, W - 136);
    let y = 122;
    if (this.handlers.details) {
      this.button(y, 80, 'ⓘ Indicator details', () => this.handlers.details(), { sub: 'what the SIEMs know, next to it', color: HOLO.violet });
      y += 90;
    }
    if (!this.pivots) {
      ctx.font = `24px system-ui, sans-serif`; ctx.fillStyle = HOLO.dim;
      ctx.fillText(t('Loading hunt options…'), 30, y + 40);
    } else if (this.error) {
      ctx.font = `22px system-ui, sans-serif`; ctx.fillStyle = HOLO.body;
      ctx.fillText(this.error, 30, y + 40, W - 60);
    } else {
      for (const pivot of this.pivots.slice(0, this.handlers.related ? 6 : 7)) {
        const sub = pivotSub(pivot);
        this.button(y, sub ? 80 : 66, pivot.label, () => this.handlers.run?.(pivot), { sub, disabled: !pivot.available, color: pivot.external ? HOLO.accent : HOLO.cyanCss });
        y += sub ? 82 : 68;
      }
    }
    // Investigation: the same indicator is in other open alerts (dashed line in the graph).
    const related = this.handlers.related;
    if (related) this.button(H - 222, 66, `⚠ In ${related.count} other alert${related.count > 1 ? 's' : ''} · investigate`, () => related.open(), { color: HOLO.cyanCss });
    this.button(H - 152, 66, '− Remove from graph', () => this.handlers.remove?.(), { color: HOLO.quiet });
    this.button(H - 82, 66, 'Cancel', () => { this.close(); this.handlers.close?.(); }, { color: HOLO.quiet });
    this.texture.needsUpdate = true;
  }
}
