// Light links between related things in the room. Selecting an alert card draws an arc from
// the card to each of its entities in the graph (and to the detail panel in the headset);
// selecting a graph node draws arcs from the node to the cards that mention it. The arcs grow
// out of the selection in about half a second and carry a few sparks. Each arc is a ribbon a
// few millimetres wide that turns to face the viewer (WebGL draws plain lines one pixel wide,
// which vanish in the headset). Two draw calls in all.
//
// Ends are resolved by id every frame, so the links follow cards and nodes as they move, and
// survive the graph being rebuilt when new alerts arrive.

import * as THREE from '../three.js';
import { glowTexture } from './holo.js';
import { arcLift, quadraticPoint } from './link-math.js';
import { ease } from './theme.js';

const SEGMENTS = 24;
const SPARKS = 4; // the first one marks the landing point; the rest travel along the arc
const MAX_LINKS = 12;
const GROW = 0.45; // seconds
const HALF_WIDTH = 0.005; // metres

/** Soft stripe across the ribbon: bright core, fading edges (white; tinted by vertex colour). */
function stripeTexture() {
  const canvas = document.createElement('canvas');
  canvas.width = 4;
  canvas.height = 64;
  const ctx = canvas.getContext('2d');
  const gradient = ctx.createLinearGradient(0, 0, 0, 64);
  gradient.addColorStop(0, 'rgba(255,255,255,0)');
  gradient.addColorStop(0.35, 'rgba(255,255,255,0.45)');
  gradient.addColorStop(0.5, 'rgba(255,255,255,1)');
  gradient.addColorStop(0.65, 'rgba(255,255,255,0.45)');
  gradient.addColorStop(1, 'rgba(255,255,255,0)');
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, 4, 64);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  return texture;
}

export class LinkBeams {
  /** resolve(kind, id) returns the Object3D for an end, or null when it is not in the room. */
  constructor(scene, resolve) {
    this.resolve = resolve;
    this.group = new THREE.Group();
    this.group.name = 'link-beams';
    scene.add(this.group);

    // Ribbon strips: SEGMENTS + 1 points per link, two vertices (one per edge) per point.
    const vertices = MAX_LINKS * (SEGMENTS + 1) * 2;
    const lineGeometry = new THREE.BufferGeometry();
    lineGeometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(vertices * 3), 3));
    lineGeometry.setAttribute('color', new THREE.BufferAttribute(new Float32Array(vertices * 3), 3));
    const uvs = new Float32Array(vertices * 2);
    const index = [];
    for (let link = 0; link < MAX_LINKS; link++) {
      for (let i = 0; i <= SEGMENTS; i++) {
        const v = (link * (SEGMENTS + 1) + i) * 2;
        uvs.set([i / SEGMENTS, 0, i / SEGMENTS, 1], v * 2);
        if (i < SEGMENTS) index.push(v, v + 1, v + 2, v + 1, v + 3, v + 2);
      }
    }
    lineGeometry.setAttribute('uv', new THREE.BufferAttribute(uvs, 2));
    lineGeometry.setIndex(index);
    this.lines = new THREE.Mesh(lineGeometry, new THREE.MeshBasicMaterial({
      map: stripeTexture(), vertexColors: true, transparent: true, blending: THREE.AdditiveBlending,
      depthWrite: false, side: THREE.DoubleSide,
    }));

    const sparkGeometry = new THREE.BufferGeometry();
    sparkGeometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(MAX_LINKS * SPARKS * 3), 3));
    sparkGeometry.setAttribute('color', new THREE.BufferAttribute(new Float32Array(MAX_LINKS * SPARKS * 3), 3));
    this.sparks = new THREE.Points(sparkGeometry, new THREE.PointsMaterial({
      size: 0.034, map: glowTexture(), vertexColors: true, transparent: true,
      blending: THREE.AdditiveBlending, depthWrite: false,
    }));
    for (const object of [this.lines, this.sparks]) {
      object.frustumCulled = false;
      object.raycast = () => {};
      this.group.add(object);
    }
    this.group.visible = false;
    this.source = null;
    this.targets = [];
    this.age = 0;
    this.a = new THREE.Vector3();
    this.b = new THREE.Vector3();
    this.c = new THREE.Vector3();
    this.p = new THREE.Vector3();
    this.next = new THREE.Vector3();
    this.eye = new THREE.Vector3();
    this.side = new THREE.Vector3();
    this.toEye = new THREE.Vector3();
    this.color = new THREE.Color();
  }

  /** source: {kind, id}; targets: [{kind, id, color}] (CSS colours). Empty targets clear. */
  set(source, targets) {
    this.source = targets.length ? source : null;
    this.targets = targets.slice(0, MAX_LINKS).map((target) => ({ ...target, rgb: new THREE.Color(target.color) }));
    this.age = 0;
    this.group.visible = Boolean(this.source);
  }

  clear() { this.set(null, []); }

  update(dt, time, { opacity = 1, quality = 'High', reduceMotion = false, camera } = {}) {
    if (!this.source) return;
    const from = this.resolve(this.source.kind, this.source.id);
    if (!from) { this.group.visible = false; return; }
    this.group.visible = true;
    this.age += dt;
    const grow = reduceMotion ? 1 : ease.outCubic(Math.min(1, this.age / GROW));
    from.getWorldPosition(this.a);
    if (camera) camera.getWorldPosition(this.eye);
    const lines = this.lines.geometry.attributes;
    const sparks = this.sparks.geometry.attributes;
    let drawn = 0;
    for (const target of this.targets) {
      const to = this.resolve(target.kind, target.id);
      if (!to) continue;
      to.getWorldPosition(this.b);
      this.c.copy(this.a).add(this.b).multiplyScalar(0.5);
      this.c.y += arcLift(this.a.distanceTo(this.b));
      for (let i = 0; i <= SEGMENTS; i++) {
        const t = (i / SEGMENTS) * grow;
        quadraticPoint(this.a, this.c, this.b, t, this.p);
        quadraticPoint(this.a, this.c, this.b, Math.min(1, t + 0.01), this.next);
        // Edge direction: across the curve and across the line of sight.
        this.next.sub(this.p);
        if (this.next.lengthSq() < 1e-10) this.next.set(1, 0, 0);
        this.toEye.copy(this.eye).sub(this.p);
        this.side.crossVectors(this.next, this.toEye);
        if (this.side.lengthSq() < 1e-10) this.side.set(0, 1, 0);
        this.side.normalize().multiplyScalar(HALF_WIDTH * (1 + 0.6 * Math.sin(Math.PI * t)));
        const vertex = (drawn * (SEGMENTS + 1) + i) * 2;
        lines.position.setXYZ(vertex, this.p.x - this.side.x, this.p.y - this.side.y, this.p.z - this.side.z);
        lines.position.setXYZ(vertex + 1, this.p.x + this.side.x, this.p.y + this.side.y, this.p.z + this.side.z);
        // Brighter toward the target, so the eye follows the link to where it leads.
        this.color.copy(target.rgb).multiplyScalar(0.55 + 0.45 * t);
        lines.color.setXYZ(vertex, this.color.r, this.color.g, this.color.b);
        lines.color.setXYZ(vertex + 1, this.color.r, this.color.g, this.color.b);
      }
      for (let s = 0; s < SPARKS; s++) {
        // Low quality and Reduce motion keep only still points: the landing point, or evenly spaced.
        const still = quality === 'Low' || s === 0;
        const phase = still ? 1 : reduceMotion ? s / SPARKS : (s / SPARKS + time * 0.55 + drawn * 0.13) % 1;
        quadraticPoint(this.a, this.c, this.b, phase * grow, this.p);
        const index = drawn * SPARKS + s;
        sparks.position.setXYZ(index, this.p.x, this.p.y, this.p.z);
        sparks.color.setXYZ(index, target.rgb.r, target.rgb.g, target.rgb.b);
      }
      drawn += 1;
    }
    this.lines.geometry.setDrawRange(0, drawn * SEGMENTS * 6);
    this.sparks.geometry.setDrawRange(0, drawn * SPARKS);
    lines.position.needsUpdate = lines.color.needsUpdate = true;
    sparks.position.needsUpdate = sparks.color.needsUpdate = true;
    this.lines.material.opacity = 0.85 * opacity;
    this.sparks.material.opacity = opacity;
  }
}
