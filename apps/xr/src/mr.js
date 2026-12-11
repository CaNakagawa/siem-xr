// Mixed reality: work in the SOC room while seeing the place you are in.
//
// - Workspace: every window (wall, graph, detail panel, header) lives in one group, so the whole
//   room can be recentred on you, shrunk onto a desk, or placed on a real wall or table.
// - Immersion: 0 shows only your real surroundings behind the windows (passthrough); 1 covers
//   them with a virtual backdrop. In between, the backdrop is partly see-through.
// - Opacity: one global value times one value per window.
// - Surface placement: with WebXR hit-test, look at a real wall or table and pinch to put the
//   triage wall there.
//
// View settings are remembered per browser (so per headset). Placement is not: WebXR's
// local-floor origin moves every session, so the room starts in front of you each time.

import * as THREE from './three.js';
import { MIN_OPACITY, windowOpacity } from './interaction-rules.js';
import { HOLO, glowTexture } from './scene/holo.js';
import { motionChoice, reducedMotion, toggleMotion } from './scene/quality.js';

const SETTINGS_KEY = 'siemxr.view.v1';
export const WINDOWS = ['wall', 'graph', 'detail', 'header', 'ring'];
export const WINDOW_LABELS = { wall: 'Alert wall', graph: 'Entity graph', detail: 'Detail panel', header: 'Header', ring:'Ring opacity' };
const PRESETS = {
  room: { scale: 1, drop: 0 }, // full size, 2 m away
  desk: { scale: 0.55, drop: 0.12 }, // same apparent size, within arm's reach, a little lower
};
const EYE_HEIGHT = 1.6; // the layout is designed around eyes 1.6 m above the floor
const WALL_CENTRE = new THREE.Vector3(0, 1.4, -2); // local centre of the triage wall
const WALL_BOTTOM = new THREE.Vector3(0, 0.77, -2); // local bottom edge of the wall's lowest row
const STEP = 0.1;

const clamp = (value, min, max) => Math.min(max, Math.max(min, Math.round(value * 100) / 100));

// Readability: text size (windows and cards grow; the wall shows fewer columns) and typeface.
export const TEXT_SCALES = [1, 1.25, 1.5, 1.75, 2];
export const FONTS = ['Sans', 'Legible', 'Mono'];

function defaults() {
  return { immersion: 0, global: 1, windows: { wall: 1, graph: 1, detail: 1, header: 1, ring:1 }, ring:false, audio:false, effects:'Auto', reduceMotion:'system', preset: 'room', textScale: 1, font: 'Sans' };
}

function loadSettings() {
  const settings = defaults();
  try {
    const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY)) || {};
    settings.reduceMotion = motionChoice(saved.reduceMotion); // see quality.js
    settings.audio = saved.audio === true;
    settings.ring = saved.ring === true;
    if (Number.isFinite(saved.immersion)) settings.immersion = clamp(saved.immersion, 0, 1);
    if (Number.isFinite(saved.global)) settings.global = clamp(saved.global, MIN_OPACITY, 1);
    for (const name of WINDOWS) {
      if (Number.isFinite(saved.windows?.[name])) settings.windows[name] = clamp(saved.windows[name], MIN_OPACITY, 1);
    }
    if (['Low','Medium','High','Auto'].includes(saved.effects)) settings.effects=saved.effects;
    if (PRESETS[saved.preset]) settings.preset = saved.preset;
    if (TEXT_SCALES.includes(saved.textScale)) settings.textScale = saved.textScale;
    if (FONTS.includes(saved.font)) settings.font = saved.font;
  } catch { /* storage unavailable or corrupt: use defaults */ }
  return settings;
}

/** A sphere around the analyst with a vertical gradient: the virtual backdrop. */
function makeBackdrop() {
  const geometry = new THREE.SphereGeometry(40, 32, 16);
  const colors = [];
  const top = new THREE.Color(HOLO.sky);
  const horizon = new THREE.Color(HOLO.horizon);
  const position = geometry.attributes.position;
  for (let i = 0; i < position.count; i += 1) {
    const t = Math.abs(position.getY(i) / 40); // 0 at the horizon, 1 at the poles
    colors.push(...horizon.clone().lerp(top, Math.min(1, t * 1.6)).toArray());
  }
  geometry.setAttribute('color', new THREE.Float32BufferAttribute(colors, 3));
  const sphere = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({
    vertexColors: true, side: THREE.BackSide, transparent: true, depthWrite: false, fog: false,
  }));
  sphere.renderOrder = -10;
  sphere.raycast = () => {};
  return sphere;
}

function makeReticle() {
  const group = new THREE.Group();
  group.matrixAutoUpdate = false;
  group.visible = false;
  const material = (opacity) => new THREE.MeshBasicMaterial({ color: HOLO.cyan, transparent: true, opacity, blending: THREE.AdditiveBlending, depthWrite: false, depthTest: false, side: THREE.DoubleSide });
  const ring = new THREE.Mesh(new THREE.RingGeometry(0.07, 0.085, 48).rotateX(-Math.PI / 2), material(0.9));
  const dot = new THREE.Mesh(new THREE.PlaneGeometry(0.12, 0.12).rotateX(-Math.PI / 2), material(0.5));
  dot.material.map = glowTexture();
  group.add(ring, dot);
  group.renderOrder = 10;
  return group;
}

export class MixedReality {
  constructor(scene) {
    this.scene = scene;
    this.workspace = new THREE.Group();
    this.workspace.name = 'workspace';
    scene.add(this.workspace);
    this.backdrop = makeBackdrop();
    scene.add(this.backdrop);
    this.reticle = makeReticle();
    scene.add(this.reticle);
    this.settings = loadSettings();
    this.systemReduce = false; // prefers-reduced-motion, kept current by the app
    this.mode = 'desktop'; // 'desktop' | 'immersive-ar' | 'immersive-vr'
    this.windows = {};
    this.hitTestSource = null;
    this.poseBuffer={position:new THREE.Vector3(),normal:new THREE.Vector3()};
    this.hitPose = null; // { position, normal } of the current hit on a real surface
    this.placing = false;
    this.tmp = { head: new THREE.Vector3(), dir: new THREE.Vector3(), q: new THREE.Quaternion(), v: new THREE.Vector3() };
  }

  /** windows: { wall, graph, detail, header } each with setOpacity(); ambient: Ambient; fog: FogExp2 */
  attach({ windows, ambient, fog }) {
    this.windows = windows;
    this.ambient = ambient;
    this.fog = fog;
    this.applyPreset(null);
    this.apply();
  }

  get immersionLocked() { return this.mode === 'immersive-vr'; }
  get canPlace() { return Boolean(this.hitTestSource); }
  get immersion() { return this.immersionLocked ? 1 : this.settings.immersion; }

  /** True when animations should stop: the analyst's choice, or the system's when there is none. */
  reducedMotion(systemReduce = this.systemReduce) { return reducedMotion(this.settings.reduceMotion, systemReduce); }

  /** Push the current settings to the scene. */
  apply() {
    this.onGlobalOpacity?.(this.settings.global);
    const immersion = this.immersion;
    this.backdrop.material.opacity = immersion;
    this.backdrop.visible = immersion > 0.01;
    this.ambient?.setImmersion(immersion);
    if (this.fog) this.fog.density = 0.11 * immersion; // fog would tint holograms over the real room
    for (const name of WINDOWS) this.windows[name]?.setOpacity(this.opacity(name));
  }

  opacity(name) {
    return windowOpacity(this.settings.global, this.settings.windows[name] ?? 1);
  }

  save() {
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(this.settings)); } catch { /* storage unavailable */ }
  }

  /** Handle a view-panel action such as 'immersion:+', 'opacity:graph:-', 'preset:desk'. */
  run(action, camera) {
    const [what, a, b] = action.split(':');
    if (what === 'immersion' && !this.immersionLocked) {
      this.settings.immersion = clamp(this.settings.immersion + (a === '+' ? STEP : -STEP), 0, 1);
    } else if (what === 'effects' && ['Low','Medium','High','Auto'].includes(a)) {
      this.settings.effects=a;
    } else if (what === 'motion') {
      this.settings.reduceMotion = toggleMotion(this.settings.reduceMotion, this.systemReduce);
    } else if (what === 'audio') {
      this.settings.audio=!this.settings.audio;
    } else if (what === 'text') {
      this.settings.textScale = TEXT_SCALES[(TEXT_SCALES.indexOf(this.settings.textScale) + 1) % TEXT_SCALES.length];
    } else if (what === 'font') {
      this.settings.font = FONTS[(FONTS.indexOf(this.settings.font) + 1) % FONTS.length];
    } else if (what === 'ring') {
      this.settings.ring = !this.settings.ring;
    } else if (what === 'opacity') {
      const delta = b === '+' ? STEP : -STEP;
      if (a === 'all') this.settings.global = clamp(this.settings.global + delta, MIN_OPACITY, 1);
      else if (WINDOWS.includes(a)) this.settings.windows[a] = clamp(this.settings.windows[a] + delta, MIN_OPACITY, 1);
    } else if (what === 'opacity-reset') {
      const fresh = defaults();
      this.settings.global = fresh.global;
      this.settings.windows = fresh.windows;
    } else if (what === 'preset' && PRESETS[a]) {
      this.settings.preset = a;
      this.applyPreset(camera);
    } else if (what === 'recenter') {
      this.applyPreset(camera);
    } else if (what === 'place') {
      this.placing = this.canPlace && !this.placing;
    }
    this.apply();
    this.save();
  }

  /**
   * Put the workspace in front of the viewer at the current preset's scale, with the layout's
   * eye height on the viewer's eyes. Without a camera, use the default standing spot.
   */
  applyPreset(camera) {
    this.contactY=0;
    const { scale, drop } = PRESETS[this.settings.preset];
    let yaw = 0;
    const head = this.tmp.head.set(0, EYE_HEIGHT, 0);
    if (camera) {
      camera.getWorldPosition(head);
      camera.getWorldDirection(this.tmp.dir);
      yaw = Math.atan2(-this.tmp.dir.x, -this.tmp.dir.z); // turn the workspace's -Z toward the gaze
    }
    this.workspace.scale.setScalar(scale);
    this.workspace.rotation.set(0, yaw, 0);
    this.workspace.position.set(head.x, head.y - EYE_HEIGHT * scale - drop, head.z);
  }

  // ---- Surface placement (WebXR hit-test) ------------------------------------------------

  async startSession(session, mode) {
    this.session = session;
    this.mode = mode;
    this.placing = false;
    this.apply();
    if (mode !== 'immersive-ar' || !session.requestHitTestSource) return;
    try {
      const viewer = await session.requestReferenceSpace('viewer');
      const source = await session.requestHitTestSource({ space: viewer });
      if (this.session === session) this.hitTestSource = source;
      else source.cancel();
    } catch {
      if (this.session === session) this.hitTestSource = null; // hit-test not granted: placement stays unavailable
    }
  }

  endSession() {
    this.session = null;
    this.hitTestSource?.cancel?.();
    this.hitTestSource = null;
    this.hitPose = null;
    this.placing = false;
    this.reticle.visible = false;
    this.mode = 'desktop';
    this.apply();
  }

  /** Per XR frame: find where the gaze meets a real surface, and show the reticle while placing. */
  update(frame, referenceSpace) {
    this.hitPose = null;
    if (this.hitTestSource && frame && referenceSpace) {
      const hit = frame.getHitTestResults(this.hitTestSource)[0];
      const pose = hit?.getPose(referenceSpace);
      if (pose) {
        this.reticle.matrix.fromArray(pose.transform.matrix);
        this.poseBuffer.position.setFromMatrixPosition(this.reticle.matrix);
        // The hit pose's +Y axis is the surface normal.
        this.poseBuffer.normal.set(0,1,0).transformDirection(this.reticle.matrix);
        this.hitPose = this.poseBuffer;
      }
    }
    this.reticle.visible = this.placing && Boolean(this.hitPose);
  }

  /**
   * Put the triage wall on the surface under the gaze: its centre on a wall, its bottom edge on
   * a table or the floor. The workspace turns so the wall faces the viewer. Returns true if placed.
   */
  confirmPlace(camera) {
    if (!this.placing) return false;
    if (!this.hitPose) return true; // keep placing until the gaze finds a surface; swallow the tap
    const { position, normal } = this.hitPose;
    const horizontal = Math.abs(normal.y) > 0.7;
    this.contactY=horizontal ? WALL_BOTTOM.y : 0;
    camera.getWorldPosition(this.tmp.head);
    const toViewer = this.tmp.dir.subVectors(this.tmp.head, position).setY(0).normalize();
    const yaw = Math.atan2(toViewer.x, toViewer.z); // the workspace's +Z (the wall's front) points at the viewer
    const scale = this.workspace.scale.x;
    const anchor = (horizontal ? WALL_BOTTOM : WALL_CENTRE).clone().multiplyScalar(scale);
    anchor.applyQuaternion(this.tmp.q.setFromAxisAngle(new THREE.Vector3(0, 1, 0), yaw));
    const target = position.clone();
    if (!horizontal) target.addScaledVector(normal, 0.03); // stand just off the wall
    this.workspace.rotation.set(0, yaw, 0);
    this.workspace.position.copy(target.sub(anchor));
    this.placing = false;
    this.reticle.visible = false;
    return true;
  }

  /** State for the view panel. */
  get state() {
    return {
      immersion: this.immersion,
      immersionLocked: this.immersionLocked,
      global: this.settings.global,
      windows: { ...this.settings.windows },
      effects:this.settings.effects, reduceMotion:this.settings.reduceMotion, textScale: this.settings.textScale, font: this.settings.font,
      ring:this.settings.ring, audio:this.settings.audio,
      preset: this.settings.preset,
      placing: this.placing,
      canPlace: this.canPlace,
      mode: this.mode,
    };
  }
}
