// A short message in front of the analyst, so a gesture that worked is visible at once
// ("◀ Back", "Zoom 130 % · Graph"). It follows the head and fades after a moment.

import * as THREE from '../three.js';
import { HOLO, FONT } from './theme.js';

const W = 768, H = 128;

export class Toast {
  constructor(scene) {
    this.canvas = document.createElement('canvas');
    this.canvas.width = W;
    this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: this.texture, transparent: true, depthTest: false, depthWrite: false }));
    this.sprite.scale.set(0.36, 0.36 * (H / W), 1);
    this.sprite.renderOrder = 97;
    this.sprite.visible = false;
    this.sprite.raycast = () => {};
    scene.add(this.sprite);
    this.until = 0;
    this.text = '';
    this.tmp = { eye: new THREE.Vector3(), forward: new THREE.Vector3(), down: new THREE.Vector3() };
  }

  /** Show `text` for `seconds`. Redrawing the same text only extends it. */
  show(text, now, seconds = 1.3) {
    this.until = now + seconds;
    this.sprite.visible = true;
    if (text === this.text) return;
    this.text = text;
    const ctx = this.ctx;
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(6, 6, W - 12, H - 12, 40);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.88)'; ctx.fill();
    ctx.lineWidth = 4; ctx.strokeStyle = HOLO.cyanCss; ctx.stroke();
    ctx.fillStyle = HOLO.ice; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.font = `600 52px ${FONT}`;
    ctx.fillText(text, W / 2, H / 2 + 2, W - 60);
    this.texture.needsUpdate = true;
  }

  /** Call every frame: keep it 0.7 m ahead, a little below eye level, and fade out at the end. */
  update(now, camera) {
    if (!this.sprite.visible) return;
    const left = this.until - now;
    if (left <= 0) { this.sprite.visible = false; return; }
    const { eye, forward } = this.tmp;
    camera.getWorldPosition(eye);
    camera.getWorldDirection(forward);
    this.sprite.position.copy(eye).addScaledVector(forward, 0.7);
    this.sprite.position.y -= 0.16;
    this.sprite.material.opacity = Math.min(1, left / 0.3);
  }
}
