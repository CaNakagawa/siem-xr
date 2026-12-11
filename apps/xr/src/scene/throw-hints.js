// While an alert card is carried, its throw directions around it: up and right Escalate…, left
// Take it, down Close…. The direction a release would pick lights up as soon as the hand is fast
// enough (Gestures.throwPreview, the same rule as the release), so a throw is never a surprise.
// Before 2026-12-10 the throws worked but nothing on screen said which direction did what.

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';
import { CARD_W, CARD_H } from './cards.js';

const GAP = 0.03; // metres between the card's edge and a label
// Label height, metres: its text is the size of the card's title (34 px on a 512 px, 0.5 m card),
// since it is read while the hand is moving. 0.042 m (the first try) read smaller than the metadata.
const LABEL_H = 0.07;
const H = 96; // label canvas height; the width follows the text

/** The labels: status, text, and where around the card (unit offsets). */
export const THROW_LABELS = [
  { status: 'escalated', text: '↑ Escalate…', at: [0, 1] },
  { status: 'escalated', text: 'Escalate… →', at: [1, 0] },
  { status: 'acknowledged', text: '← Take it', at: [-1, 0] },
  { status: 'closed', text: '↓ Close…', at: [0, -1] },
];

const FONT_SPEC = () => `700 46px ${FONT}`;

function labelWidth(text) {
  const ctx = document.createElement('canvas').getContext('2d');
  ctx.font = FONT_SPEC();
  return Math.ceil(ctx.measureText(text).width + 64);
}

function labelTexture(text, lit, W) {
  const canvas = document.createElement('canvas');
  canvas.width = W; canvas.height = H;
  const ctx = canvas.getContext('2d');
  ctx.font = FONT_SPEC();
  ctx.beginPath(); ctx.roundRect(4, 6, W - 8, H - 12, (H - 12) / 2);
  ctx.fillStyle = lit ? HOLO.cyanCss : 'rgba(2, 10, 22, 0.82)';
  ctx.fill();
  ctx.lineWidth = 4; ctx.strokeStyle = HOLO.cyanCss; ctx.stroke();
  ctx.fillStyle = lit ? HOLO.ink : HOLO.ice;
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillText(text, W / 2, H / 2 + 2, W - 40);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

export class ThrowHints {
  constructor() {
    this.group = new THREE.Group();
    this.group.visible = false;
    this.labels = THROW_LABELS.map(({ status, text, at: [ax, ay] }) => {
      const W = labelWidth(text), width = LABEL_H * (W / H);
      const dim = labelTexture(text, false, W), lit = labelTexture(text, true, W);
      const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, LABEL_H), new THREE.MeshBasicMaterial({ map: dim, transparent: true, depthWrite: false, depthTest: false }));
      // Beside the left and right edges, above and below the top and bottom ones.
      mesh.position.set(ax * (CARD_W / 2 + GAP + width / 2), ay * (CARD_H / 2 + GAP + LABEL_H / 2), 0.012);
      mesh.renderOrder = 22;
      mesh.raycast = () => {}; // never in the way of a pick
      this.group.add(mesh);
      return { status, mesh, dim, lit };
    });
    this.status = undefined;
  }

  /** Show the labels around `card` (a card mesh) while it is carried. */
  attach(card) {
    card.add(this.group);
    this.group.visible = true;
    this.light(null);
  }

  detach() {
    this.group.removeFromParent();
    this.group.visible = false;
  }

  /** Light the labels of `status` (what a release now would do), or none. */
  light(status) {
    if (status === this.status) return;
    this.status = status;
    for (const label of this.labels) {
      const on = label.status === status;
      label.mesh.material.map = on ? label.lit : label.dim;
      label.mesh.material.opacity = status && !on ? 0.45 : 0.9;
      label.mesh.scale.setScalar(on ? 1.15 : 1);
      label.mesh.material.needsUpdate = true;
    }
  }
}
