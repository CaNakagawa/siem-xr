// Holographic look: glow textures, panel halos, the floor grid and drifting dust, and a
// projector ring. Glow is done with additive sprites and planes instead of post-processing
// bloom, which is too expensive to hold 72-90 fps on a standalone headset.

import { frameMaterial } from './holomaterial.js';
import * as THREE from '../three.js';

import { SURFACE, HOLO } from './theme.js';
export { HOLO };

const cache = {};

function cachedCanvasTexture(name, size, draw) {
  if (cache[name]) return cache[name];
  const canvas = document.createElement('canvas');
  canvas.width = size[0];
  canvas.height = size[1];
  draw(canvas.getContext('2d'), size[0], size[1]);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  cache[name] = texture;
  return texture;
}

/** Soft round dot, white; tint it with the material colour. */
export function glowTexture() {
  return cachedCanvasTexture('glow', [128, 128], (ctx, w) => {
    const gradient = ctx.createRadialGradient(w / 2, w / 2, 0, w / 2, w / 2, w / 2);
    gradient.addColorStop(0, 'white');
    gradient.addColorStop(0.2, SURFACE.glowMiddle);
    gradient.addColorStop(0.5, SURFACE.glowEdge);
    gradient.addColorStop(1, SURFACE.transparentWhite);
    ctx.fillStyle = gradient;
    ctx.fillRect(0, 0, w, w);
  });
}

// The halo texture is a glowing rounded outline inset by HALO_INSET on each side, so a plane
// HALO_SCALE times the panel size puts the outline exactly on the panel's edge.
const HALO_INSET = 0.11;
const HALO_SCALE = 1 / (1 - 2 * HALO_INSET);

/** A glowing outline for a panel of size w x h metres, to add as a child just behind it. */
export function makeHalo(w, h, color = HOLO.cyan, opacity = 0.35) {
  const halo = new THREE.Mesh(
    new THREE.PlaneGeometry(w * HALO_SCALE, h * HALO_SCALE),
    frameMaterial(color, opacity),
  );
  halo.position.z = -0.002;
  halo.renderOrder = -1;
  halo.raycast = () => {}; // never a pick target
  return halo;
}

/** A glow sprite of the given colour and diameter (metres). */
export function makeGlow(color, size, opacity = 0.6) {
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial({
    map: glowTexture(),
    color,
    transparent: true,
    opacity,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  }));
  sprite.scale.setScalar(size);
  sprite.raycast = () => {};
  return sprite;
}

/** Two rotating rings under a floating object, like a projector base. */
export class ProjectorBase {
  constructor(parent, radius, y) {
    this.group = new THREE.Group();
    this.group.position.y = y;
    parent.add(this.group);
    this.rings = [
      [radius, 0.008, Math.PI * 2, 0.55],
      [radius * 0.82, 0.004, Math.PI * 1.3, 0.45],
      [radius * 1.08, 0.003, Math.PI * 0.7, 0.35],
    ].map(([r, width, arc, opacity]) => {
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(r, r + width, 96, 1, 0, arc),
        new THREE.MeshBasicMaterial({ color: HOLO.cyan, transparent: true, opacity, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }),
      );
      ring.rotation.x = -Math.PI / 2;
      ring.raycast = () => {};
      this.group.add(ring);
      return ring;
    });
    const disc = new THREE.Mesh(
      new THREE.PlaneGeometry(radius * 2.6, radius * 2.6),
      new THREE.MeshBasicMaterial({ map: glowTexture(), color: HOLO.cyan, transparent: true, opacity: 0.18, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide }),
    );
    disc.rotation.x = -Math.PI / 2;
    disc.raycast = () => {};
    this.group.add(disc);
    this.disc = disc;
    this.baseOpacity = this.rings.map((ring) => ring.material.opacity);
    this.opacity = 1;
  }

  setOpacity(value) {
    this.opacity = value;
    this.rings.forEach((ring, i) => { ring.material.opacity = this.baseOpacity[i] * value; });
  }

  update(time) {
    this.rings[1].rotation.z = time * 0.4;
    this.rings[2].rotation.z = -time * 0.25;
    this.disc.material.opacity = (0.14 + 0.05 * Math.sin(time * 2)) * this.opacity;
  }
}
