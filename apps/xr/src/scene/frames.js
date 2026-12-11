// Window furniture: a resize handle on the lower-right corner of each movable window, and the
// helper that turns a window to face the analyst (yaw and pitch, never roll).
//
// A handle is a glowing corner bracket parented to the window, so it moves and scales with it.
// Dragging it away from the window's centre makes the window bigger; toward it, smaller.

import * as THREE from '../three.js';
import { HOLO } from './theme.js';

const HANDLE = 0.09; // metres

let cornerMap = null;
function cornerTexture() {
  if (cornerMap) return cornerMap;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 128;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = 'rgba(2, 10, 22, 0.55)';
  ctx.beginPath();
  ctx.arc(64, 64, 58, 0, Math.PI * 2);
  ctx.fill();
  ctx.strokeStyle = HOLO.cyanCss;
  ctx.shadowColor = HOLO.cyanCss;
  ctx.shadowBlur = 12;
  ctx.lineWidth = 9;
  ctx.lineCap = 'round';
  // Corner bracket plus a diagonal grip: "pull this corner".
  ctx.beginPath();
  ctx.moveTo(92, 40); ctx.lineTo(92, 92); ctx.lineTo(40, 92);
  ctx.moveTo(44, 44); ctx.lineTo(80, 80);
  ctx.stroke();
  cornerMap = new THREE.CanvasTexture(canvas);
  cornerMap.colorSpace = THREE.SRGBColorSpace;
  return cornerMap;
}

/** True when the object and all its parents are visible (raycasting ignores visibility). */
export function shown(object) {
  for (let o = object; o; o = o.parent) if (!o.visible) return false;
  return true;
}

const eye = new THREE.Vector3();
/** Turn a window root to face the camera: yaw and pitch toward the eye, no roll. */
export function faceViewer(root, camera) {
  camera.getWorldPosition(eye);
  root.lookAt(eye);
}

const here = new THREE.Vector3();
/**
 * Turn a root toward the camera around the vertical axis only, so it faces the analyst but
 * stays upright relative to the floor (used for the graph, whose layout stands on the floor).
 */
export function faceViewerLevel(root, camera) {
  camera.getWorldPosition(eye);
  root.getWorldPosition(here);
  if (Math.hypot(eye.x - here.x, eye.z - here.z) < 0.05) return; // directly above or below: keep the heading
  root.lookAt(eye.x, here.y, eye.z);
}

export class ResizeHandles {
  constructor() {
    this.handles = [];
    this.hovered = null;
    this.visible = [];
  }

  /** Add a handle at (x, y) in the window root's own coordinates. */
  add(name, root, x, y) {
    const handle = new THREE.Mesh(
      new THREE.PlaneGeometry(HANDLE, HANDLE),
      new THREE.MeshBasicMaterial({ map: cornerTexture(), transparent: true, depthWrite: false }),
    );
    handle.position.set(x, y, 0.006);
    handle.renderOrder = 5;
    handle.userData = { kind: 'resize', window: name, root };
    root.add(handle);
    this.handles.push(handle);
    return handle;
  }

  setHover(handle) { this.hovered = handle; }

  /** opacityFor(name) gives the window's effective opacity. */
  update(opacityFor) {
    for (const handle of this.handles) {
      const lit = handle === this.hovered || handle.userData.pressed;
      handle.material.opacity = (lit ? 1 : 0.7) * opacityFor(handle.userData.window);
      handle.scale.setScalar(lit ? 1.3 : 1);
    }
  }

  get targets() {
    this.visible.length = 0;
    for (const handle of this.handles) if (shown(handle)) this.visible.push(handle);
    return this.visible;
  }
}

const pinMaps = {};
/**
 * A push pin, as editors draw it: cap, body, collar and needle. Unpinned, it lies tilted 45°
 * in outline (resting, not stuck in); pinned, it stands upright and filled on the accent disc
 * (stuck in place). The 0.9.0 drawing (a circle over a cross bar and a line) read as a cross.
 * `size` is the canvas side; the drawing is in a 128-unit box.
 */
export function drawPin(ctx, size, pinned, { ink = pinned ? HOLO.ink : HOLO.cyanCss, disc = pinned ? HOLO.accent : 'rgba(2, 10, 22, 0.55)' } = {}) {
  const k = size / 128;
  ctx.save();
  ctx.scale(k, k);
  ctx.fillStyle = disc;
  ctx.beginPath();
  ctx.arc(64, 64, 58, 0, Math.PI * 2);
  ctx.fill();
  ctx.translate(64, 64);
  if (!pinned) ctx.rotate(Math.PI / 4); // tilted: resting, not stuck in
  ctx.strokeStyle = ink;
  ctx.fillStyle = ink;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  // Cap, body and collar as one outline (needle down, centred so the tilt stays in the disc).
  const body = new Path2D();
  body.moveTo(-17, -40); body.lineTo(17, -40); // cap
  body.lineTo(17, -32); body.lineTo(10, -32);
  body.lineTo(10, -10); // body
  body.lineTo(22, 0); body.lineTo(22, 6); body.lineTo(-22, 6); body.lineTo(-22, 0); // collar
  body.lineTo(-10, -10); body.lineTo(-10, -32);
  body.lineTo(-17, -32); body.closePath();
  if (pinned) ctx.fill(body);
  else { ctx.lineWidth = 6; ctx.stroke(body); }
  ctx.lineWidth = 6;
  ctx.beginPath(); ctx.moveTo(0, 8); ctx.lineTo(0, 42); ctx.stroke(); // needle
  ctx.restore();
}

function pinTexture(pinned) {
  const key = pinned ? 'on' : 'off';
  if (pinMaps[key]) return pinMaps[key];
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 128;
  drawPin(canvas.getContext('2d'), 128, pinned);
  pinMaps[key] = new THREE.CanvasTexture(canvas);
  pinMaps[key].colorSpace = THREE.SRGBColorSpace;
  return pinMaps[key];
}

/**
 * A pin button on the upper-right corner of each window. A pinned window stays at its place
 * in the room (Recenter and the layouts leave it alone) and cannot be moved or resized by
 * accident until it is unpinned. The owner of the windows does the reparenting.
 */
export class PinButtons {
  constructor() {
    this.buttons = new Map(); // window name -> button mesh
    this.hovered = null;
    this.visible = [];
  }

  add(name, root, x, y) {
    const button = new THREE.Mesh(
      new THREE.PlaneGeometry(HANDLE, HANDLE),
      new THREE.MeshBasicMaterial({ map: pinTexture(false), transparent: true, depthWrite: false }),
    );
    button.position.set(x, y, 0.006);
    button.renderOrder = 5;
    button.userData = { kind: 'pin', window: name, root, pinned: false };
    root.add(button);
    this.buttons.set(name, button);
    return button;
  }

  isPinned(name) { return this.buttons.get(name)?.userData.pinned === true; }

  set(name, pinned) {
    const button = this.buttons.get(name);
    if (!button) return;
    button.userData.pinned = pinned;
    button.material.map = pinTexture(pinned);
    button.material.needsUpdate = true;
  }

  get pinnedNames() { return [...this.buttons.keys()].filter((name) => this.isPinned(name)); }

  setHover(button) { this.hovered = button; }

  update(opacityFor) {
    for (const button of this.buttons.values()) {
      const lit = button === this.hovered;
      button.material.opacity = (lit || button.userData.pinned ? 1 : 0.7) * opacityFor(button.userData.window);
      button.scale.setScalar(lit ? 1.3 : 1);
    }
  }

  get targets() {
    this.visible.length = 0;
    for (const button of this.buttons.values()) if (shown(button)) this.visible.push(button);
    return this.visible;
  }
}
