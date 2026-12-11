import { controlMaterial } from './controls.js';
import { SIZES } from './theme.js';
// Filter menu. On the headset it floats above the left palm when you turn the palm toward
// your face (or appears at the left controller when you squeeze it). In the desktop preview
// the M key shows it in front of the camera.

import * as THREE from '../three.js';
import { buttonTexture, labelTexture, titleTexture } from './textures.js';
import { HOLO, makeHalo } from './holo.js';

const BUTTON_W = 0.1;
const BUTTON_H = 0.034;
const GAP = SIZES.menuGap;
const COLORS = { filter: HOLO.cyanCss, action: HOLO.accent, view: HOLO.violet, exit: '#ff7989' };

// [action, label, kind, page, feature]. `kind` decides the colour and whether the button shows an
// on state. `page` is basic (what a first-time analyst needs) or advanced (extra interaction modes).
// A button with a `feature` appears only when /api/me says this headset may use it (V1 profile:
// no AI and no voice; remote desktop and the shell only on a device paired with that access).
export const BUTTONS = [
  ['severity:all', 'All', 'filter', 'basic'], ['severity:high', 'High+', 'filter', 'basic'], ['severity:critical', 'Critical', 'filter', 'basic'],
  ['closed:toggle', 'Closed', 'filter', 'basic'], ['undo', 'Undo', 'action', 'basic'], ['reset', 'Reset', 'action', 'basic'],
  ['page:prev', '◀ Prev', 'action', 'basic'], [null, '', 'page', 'basic'], ['page:next', 'Next ▶', 'action', 'basic'],
  ['hunt', 'Hunt mode', 'view', 'basic'], ['cases', 'Cases', 'view', 'basic'], ['view', 'Mixed reality', 'view', 'basic'],
  ['guide:skip', 'Skip guide', 'action', 'basic', 'guide'], ['desktop', 'Remote desktop', 'view', 'basic', 'desktop'], ['shell', 'Hunt shell', 'view', 'basic', 'shell'], ['keyboard', 'Keyboard', 'view', 'basic', 'keyboard'],
  ['alerts:toggle', 'Hide alerts', 'filter', 'advanced'], ['constellation', 'Constellation 360', 'view', 'advanced'], ['perf:toggle', 'Performance', 'filter', 'advanced'],
  ['dials:toggle', 'Wrist dials', 'filter', 'advanced'], ['floor:toggle', 'Floor areas', 'filter', 'advanced'], ['voice:toggle', 'Voice', 'filter', 'advanced', 'voice'],
  ['layout:save', 'Save layout', 'action', 'advanced'], ['layout:original', 'Original layout', 'action', 'advanced'], ['ai', 'AI assistant', 'view', 'advanced', 'ai'],
];
const COLUMNS = 3;

/**
 * The rows of one menu page: the buttons this headset may use, three to a row, with the switch to
 * the other page last. Without features (old gateway) every button is shown, as before.
 * In immersion (`immersive`), both pages end with **Exit room**, which ends the WebXR session and
 * goes back to the browser page, so the analyst does not need the browser's own exit gesture.
 */
export function menuRows(page, features = null, { immersive = false } = {}) {
  const allowed = (feature) => {
    if (!feature) return true;
    if (feature === 'guide') return Boolean(features?.guide); // only while the first-run guide runs
    if (!features) return true;
    return feature === 'keyboard' ? Boolean(features.desktop || features.shell) : Boolean(features[feature]);
  };
  const items = BUTTONS.filter(([, , , where, feature]) => where === page && allowed(feature)).map(([action, label, kind]) => [action, label, kind]);
  items.push(page === 'basic' ? ['menu:advanced', 'More ▸', 'action'] : ['menu:basic', '◀ Back', 'action']);
  if (immersive) items.push(['xr:exit', 'Exit room', 'exit']);
  const rows = [];
  for (let i = 0; i < items.length; i += COLUMNS) rows.push(items.slice(i, i + COLUMNS));
  return rows;
}

export class Menu {
  constructor(scene) {
    this.root = new THREE.Group();
    this.root.name = 'menu';
    this.root.visible = false;
    scene.add(this.root);
    this.page = 'basic';
    this.features = null;
    this.immersive = false;
    this.buttons = [];
    this.hovered = null;
    this.state = { severity: 'all', hideClosed: false, page: { index: 0, count: 1 }, canUndo: false };
    this.build();
  }

  /** What this headset may use (from /api/me). Rebuilds the current page. */
  setFeatures(features) {
    this.features = features || null;
    this.build();
  }

  /** In or out of the immersive session: Exit room is offered only inside it. */
  setImmersive(on) {
    if (this.immersive === Boolean(on)) return;
    this.immersive = Boolean(on);
    this.build();
  }

  /** basic or advanced. */
  showPage(page) {
    this.page = page === 'advanced' ? 'advanced' : 'basic';
    this.build();
  }

  build() {
    for (const child of [...this.root.children]) {
      this.root.remove(child);
      child.traverse((object) => { object.geometry?.dispose(); object.material?.map?.dispose(); object.material?.dispose(); });
    }
    const layout = menuRows(this.page, this.features, { immersive: this.immersive });
    const width = BUTTON_W * COLUMNS + GAP * (COLUMNS - 1);
    const height = BUTTON_H * layout.length + GAP * (layout.length - 1) + 0.03;
    const backing = new THREE.Mesh(
      new THREE.PlaneGeometry(width + 0.03, height + 0.03),
      // Solid (owner request, 0.7.3): the room never shows through the palm menu.
      new THREE.MeshBasicMaterial({ color: HOLO.panel, transparent: false, opacity: 1 }),
    );
    backing.position.set(0, -0.004, -0.002);
    backing.raycast = () => {};
    backing.add(makeHalo(width + 0.03, height + 0.03, HOLO.cyan, 0.5));
    this.root.add(backing);
    const title = new THREE.Mesh(
      new THREE.PlaneGeometry(width, width * (58 / 512)),
      new THREE.MeshBasicMaterial({ map: titleTexture(this.page === 'advanced' ? 'More controls' : 'Room controls'), transparent: true, depthWrite: false }),
    );
    title.position.set(0, height / 2 - 0.008, 0);
    title.raycast = () => {};
    title.renderOrder = 2; // draw over the backing
    this.root.add(title);

    this.buttons = [];
    layout.forEach((row, r) => row.forEach(([action, label, kind], c) => {
      const mesh = new THREE.Mesh(
        new THREE.PlaneGeometry(BUTTON_W, BUTTON_H),
        action ? controlMaterial() : new THREE.MeshBasicMaterial({transparent:true}),
      );
      mesh.position.set((c - 1) * (BUTTON_W + GAP), height / 2 - 0.05 - r * (BUTTON_H + GAP), 0.001);
      mesh.userData = { kind: action ? 'menu' : 'menu-label', action, label, style: kind };
      if (!action) mesh.raycast = () => {};
      mesh.renderOrder = 1;
      this.root.add(mesh);
      this.buttons.push(mesh);
    }));
    // Controls float close to the eyes: draw them over everything else in the room.
    this.root.traverse((object) => {
      if (!object.material) return;
      object.material.depthTest = false;
      object.renderOrder += 10;
    });
    this.hovered = null;
    this.setState(this.state);
  }

  setState(state) {
    this.state = state;
    for (const mesh of this.buttons) {
      const { action, label, style } = mesh.userData;
      let text = label;
      let active = false;
      if (action?.startsWith('severity:')) active = state.severity === action.split(':')[1];
      if (action === 'closed:toggle') { text = state.hideClosed ? 'Closed: hide' : 'Closed: show'; active = state.hideClosed; }
      if (action === 'alerts:toggle') { text = state.alertsHidden ? 'Show alerts' : 'Hide alerts'; active = Boolean(state.alertsHidden); }
      if (action === 'perf:toggle') active = Boolean(state.perf);
      if (action === 'dials:toggle') { active = Boolean(state.dials); text = state.dials ? 'Wrist dials: on' : 'Wrist dials'; }
      if (action === 'layout:save') text = state.layoutSaved ? 'Save layout ✓' : 'Save layout';
      if (action === 'reset') text = state.layoutSaved ? 'Reset to saved' : 'Reset';
      if (action === 'floor:toggle') { active = Boolean(state.floor); text = state.floor ? 'Floor areas: on' : 'Floor areas: off'; }
      if (action === 'voice:toggle') { active = Boolean(state.voice); text = state.voice ? 'Voice: on' : state.voiceAvailable === false ? 'Voice: n/a' : 'Voice'; }
      const disabled = (action === 'undo' && !state.canUndo)
        || (action === 'voice:toggle' && state.voiceAvailable === false)
        || (action === 'page:prev' && state.page.index === 0)
        || (action === 'page:next' && state.page.index >= state.page.count - 1);
      const old = mesh.material.map;
      if (action === 'view') active = Boolean(state.viewOpen);
      mesh.material.map = style === 'page'
        ? labelTexture(`${state.page.index + 1} / ${state.page.count}`, { size: 34, width: 320, background: null, mono: true, color: HOLO.cyanCss })
        : buttonTexture(text, disabled ? HOLO.disabled : COLORS[style], { active, width: 320, height: 108, size: 30 });
      mesh.material.needsUpdate = true;
      old?.dispose();
      mesh.userData.disabled = disabled;
    }
    this.pickList=this.buttons.filter(item=>item.userData.action && !item.userData.disabled);
  }

  setHover(mesh) {
    this.hovered = mesh;
    for (const button of this.buttons) button.scale.setScalar(button === mesh && !button.userData.disabled ? 1.1 : 1);
  }

  /** Place the menu at a pose from the hand (MenuFollower), so head movement does not move it. */
  placePose(position, quaternion, scale = 1) {
    this.root.position.copy(position);
    this.root.quaternion.copy(quaternion);
    this.root.scale.setScalar(scale);
  }

  /** Float the menu at `position`, turned toward `viewer`. */
  placeAt(position, viewer, scale = 1) {
    this.root.position.copy(position);
    this.root.scale.setScalar(scale);
    this.root.lookAt(viewer);
  }

  get targets() { return this.root.visible ? this.pickList : EMPTY; }
}
const EMPTY=[];
