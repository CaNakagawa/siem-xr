// Performance readout inside the headset (menu → Performance): frames per second over the last
// half second, the slowest frame of the last ten seconds, draw calls, triangles, textures and
// the effects level. Green at the Quest 3's 72 fps target or better, amber below, red under 60.
// It follows the head, up and to the left, and costs one small canvas update twice a second.

import * as THREE from '../three.js';
import { HOLO } from './theme.js';
import { FPS_TARGET, frameStats } from './perf-math.js';

const W = 640, H = 168;
export class PerfHud {
  constructor(scene) {
    this.canvas = document.createElement('canvas');
    this.canvas.width = W;
    this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: this.texture, transparent: true, depthTest: false, depthWrite: false }));
    this.sprite.scale.set(0.2, 0.2 * (H / W), 1);
    this.sprite.renderOrder = 98;
    this.sprite.visible = false;
    this.sprite.raycast = () => {};
    scene.add(this.sprite);
    this.recent = []; // intervals in the current half second
    this.window = []; // { at, ms } for the last ten seconds
    this.last = 0;
    this.drawnAt = 0;
    this.tmp = { eye: new THREE.Vector3(), offset: new THREE.Vector3() };
  }

  get on() { return this.sprite.visible; }
  toggle() { this.sprite.visible = !this.sprite.visible; this.recent.length = 0; this.window.length = 0; this.last = 0; return this.sprite.visible; }

  /** Call once per frame with performance.now() (ms). */
  update(now, camera, renderer, quality) {
    if (!this.sprite.visible) return;
    if (this.last) {
      const ms = now - this.last;
      this.recent.push(ms);
      this.window.push({ at: now, ms });
      while (this.window.length && now - this.window[0].at > 10_000) this.window.shift();
    }
    this.last = now;
    camera.getWorldPosition(this.tmp.eye);
    this.tmp.offset.set(-0.17, 0.13, -0.6).applyQuaternion(camera.getWorldQuaternion(new THREE.Quaternion()));
    this.sprite.position.copy(this.tmp.eye).add(this.tmp.offset);
    if (now - this.drawnAt < 500 || !this.recent.length) return;
    this.drawnAt = now;
    const { fps } = frameStats(this.recent);
    const { worstMs } = frameStats(this.window.map((item) => item.ms));
    this.recent.length = 0;
    const { render, memory } = renderer.info;
    const color = fps >= FPS_TARGET - 1 ? '#68d391' : fps >= 60 ? '#ffc94d' : '#ff6b7a';
    const ctx = this.ctx;
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath(); ctx.roundRect(4, 4, W - 8, H - 8, 22);
    ctx.fillStyle = 'rgba(2, 10, 22, 0.86)'; ctx.fill();
    ctx.lineWidth = 3; ctx.strokeStyle = color; ctx.stroke();
    ctx.fillStyle = color; ctx.font = `700 58px ${HOLO.mono}`;
    ctx.fillText(`${fps.toFixed(0)} fps`, 26, 76);
    ctx.font = `24px ${HOLO.mono}`; ctx.fillStyle = HOLO.ice;
    ctx.fillText(`worst ${worstMs.toFixed(0)} ms / 10 s · target ${FPS_TARGET}`, 280, 50, W - 300);
    ctx.fillText(`${render.calls} calls · ${(render.triangles / 1000).toFixed(1)}k tris`, 280, 84, W - 300);
    ctx.fillStyle = HOLO.dim;
    ctx.fillText(`${memory.textures} textures · ${memory.geometries} geometries · effects ${quality}`, 26, 132, W - 52);
    this.texture.needsUpdate = true;
  }
}
