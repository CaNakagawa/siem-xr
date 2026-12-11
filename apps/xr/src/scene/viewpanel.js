import { VIEW_ACTION_ROWS, viewStepDisabled } from './viewpanel-layout.js';
import { controlMaterial } from './controls.js';
import { SIZES } from './theme.js';
// View panel ("Mixed reality"): immersion, global and per-window opacity, layout presets,
// recentre, and placing the wall on a real surface. Steppers of 10% instead of sliders: a
// pinch on a small button is far more reliable than dragging a thin slider in mid-air.

import * as THREE from '../three.js';
import { buttonTexture, labelTexture, titleTexture } from './textures.js';
import { HOLO, makeHalo } from './holo.js';
import { WINDOWS, WINDOW_LABELS } from '../mr.js';

const ROW_H = 0.036;
const GAP = SIZES.panelGap;
const LABEL_W = 0.2;
const STEP_W = 0.04;
const VALUE_W = 0.07;
const WIDTH = LABEL_W + STEP_W * 2 + VALUE_W + GAP * 3;
const COLORS = { step: HOLO.cyanCss, action: HOLO.accent, off: HOLO.disabled };

const ROWS = [
  { kind: 'section', text: 'Real room visibility' },
  { kind: 'hint', key: 'roomHint' },
  { key: 'immersion', label: 'Immersion' },
  { kind: 'section', text: 'Window transparency' },
  { kind: 'hint', key: 'windowHint' },
  { key: 'all', label: 'All windows' },
  ...WINDOWS.map((name) => ({ key: name, label: WINDOW_LABELS[name] })),
];

const percent = (value) => `${Math.round(value * 100)}%`;

export class ViewPanel {
  constructor(scene) {
    this.root = new THREE.Group();
    this.root.name = 'view-panel';
    this.root.visible = false;
    scene.add(this.root);

    const rows = ROWS.length + VIEW_ACTION_ROWS.length;
    const height = 0.05 + rows * (ROW_H + GAP);
    const backing = new THREE.Mesh(
      new THREE.PlaneGeometry(WIDTH + 0.03, height + 0.02),
      new THREE.MeshBasicMaterial({ color: HOLO.panel, transparent: true, opacity: 0.96 }),
    );
    backing.position.set(0, -height / 2 + 0.02, -0.002);
    backing.raycast = () => {};
    backing.add(makeHalo(WIDTH + 0.03, height + 0.02, HOLO.cyan, 0.5));
    this.root.add(backing);

    const title = new THREE.Mesh(
      new THREE.PlaneGeometry(WIDTH, WIDTH * (58 / 512)),
      new THREE.MeshBasicMaterial({ map: titleTexture('Mixed reality'), transparent: true, depthWrite: false }),
    );
    title.position.set(0, 0.008, 0);
    title.renderOrder = 2;
    title.raycast = () => {};
    this.root.add(title);

    this.items = [];
    const left = -WIDTH / 2;
    const rowY = (index) => -0.035 - index * (ROW_H + GAP);
    ROWS.forEach((row, index) => {
      const y = rowY(index);
      if (row.kind === 'section' || row.kind === 'hint') {
        this.add({ kind: row.kind, key: row.key, text: row.text }, 0, y, WIDTH);
        return;
      }
      let x = left;
      this.add({ kind: 'label', key: row.key, text: row.label }, x + LABEL_W / 2, y, LABEL_W);
      x += LABEL_W + GAP;
      this.add({ kind: 'step', key: row.key, delta: '-' }, x + STEP_W / 2, y, STEP_W);
      x += STEP_W + GAP;
      this.add({ kind: 'value', key: row.key }, x + VALUE_W / 2, y, VALUE_W);
      x += VALUE_W + GAP;
      this.add({ kind: 'step', key: row.key, delta: '+' }, x + STEP_W / 2, y, STEP_W);
    });
    const actionStart = ROWS.length;
    VIEW_ACTION_ROWS.forEach((row, index) => {
      const width = (WIDTH - GAP * (row.length - 1)) / row.length;
      row.forEach(([action, text], column) => {
        const x = left + width / 2 + column * (width + GAP);
        this.add({ kind: action ? 'action' : 'label', action, text }, x, rowY(actionStart + index), width);
      });
    });
    // Non-interactive labels share one plane. Preserve each button as a ray target.
    this.atlasHeight=height+.02;
    const atlas=document.createElement('canvas');
    atlas.width=1024;atlas.height=Math.ceil(1024*this.atlasHeight/WIDTH);
    this.atlasCtx=atlas.getContext('2d');
    this.atlasMap=new THREE.CanvasTexture(atlas);this.atlasMap.colorSpace=THREE.SRGBColorSpace;
    this.atlasMap.anisotropy=4;
    const labels=new THREE.Mesh(new THREE.PlaneGeometry(WIDTH,this.atlasHeight),
      new THREE.MeshBasicMaterial({map:this.atlasMap,transparent:true,depthWrite:false}));
    labels.position.set(0,.03-this.atlasHeight/2,.001);
    labels.renderOrder=1;labels.raycast=()=>{};this.root.add(labels);
    // Controls float close to the eyes: draw them over everything else in the room.
    this.root.traverse((object) => {
      if (!object.material) return;
      object.material.depthTest = false;
      object.renderOrder += 10;
    });
    this.hovered = null;
  }

  add(spec, x, y, width) {
    const clickable = spec.kind === 'step' || spec.kind === 'action';
    const mesh = new THREE.Mesh(
      new THREE.PlaneGeometry(width, ROW_H),
      clickable ? controlMaterial() : new THREE.MeshBasicMaterial({ transparent: true, depthWrite: false }),
    );
    mesh.position.set(x, y, 0.001);
    mesh.renderOrder = 1;
    if (!clickable) mesh.raycast = () => {};
    mesh.userData = { ...spec, width, kind: clickable ? 'view' : 'view-label', renderKind: spec.kind };
    if (spec.kind === 'step') mesh.userData.action = spec.key === 'immersion' ? `immersion:${spec.delta}` : `opacity:${spec.key}:${spec.delta}`;
    if(clickable)this.root.add(mesh);
    this.items.push(mesh);
    return mesh;
  }

  /** Redraw from the mixed-reality state (see MixedReality.state). */
  setState(state) {
    const ctx=this.atlasCtx;
    ctx.clearRect(0,0,ctx.canvas.width,ctx.canvas.height);
    for (const mesh of this.items) {
      const data = mesh.userData;
      const pxWidth = Math.round((data.width / ROW_H) * 100);
      let texture;
      let disabled = false;
      if (data.kind === 'view-label' && data.renderKind === 'section') {
        texture = labelTexture(data.text, { size: 62, width: pxWidth, background: null, color: HOLO.accent });
      } else if (data.kind === 'view-label' && data.renderKind === 'hint') {
        const text = data.key === 'roomHint'
          ? state.placing ? 'Look at a wall or table, then pinch'
            : state.immersionLocked ? 'VR fixes the backdrop at 100%'
              : 'More backdrop = less room'
          : 'Less window opacity = more room';
        texture = labelTexture(text, { size: 58, width: pxWidth, background: null, color: state.placing && data.key === 'roomHint' ? HOLO.accent : HOLO.dim });
      } else if (data.kind === 'view-label' && data.renderKind === 'value') {
        const value = data.key === 'immersion' ? state.immersion : data.key === 'all' ? state.global : state.windows[data.key];
        texture = labelTexture(percent(value), { size: 62, width: pxWidth, background: null, mono: true, color: HOLO.cyanCss, bar:value });
      } else if (data.kind === 'view-label') {
        texture = labelTexture(data.text || '', { size: 58, width: pxWidth, background: null, color: HOLO.ice });
      } else if (data.action?.startsWith('immersion') || data.action?.startsWith('opacity')) {
        disabled = viewStepDisabled(data.key, data.delta, state);
        texture = buttonTexture(data.delta === '+' ? '+' : '−', disabled ? COLORS.off : COLORS.step, { width: pxWidth, height: 100, size: 52 });
      } else {
        const active = (data.action === `preset:${state.preset}`) || (data.action === 'place' && state.placing) || (data.action === 'ring' && state.ring) || (data.action === 'audio' && state.audio) || (data.action === 'motion' && state.reduceMotion) || (data.action === 'floor' && state.floor) || (data.action === 'dials' && state.dials) || data.action==='effects:'+state.effects;
        disabled = (data.action === 'place' && !state.canPlace) || (data.action?.startsWith('ai:') && !state.aiLabel);
        const text = data.action === 'place' && state.placing ? 'Cancel' : data.action === 'text' ? `Text ${Math.round((state.textScale || 1) * 100)}% ▸` : data.action === 'font' ? `Font: ${state.font || 'Sans'} ▸`
          : data.action === 'motion' ? `Reduce motion: ${state.reduceMotion ? 'On' : 'Off'}${state.motionChoice === 'system' && state.systemMotion ? ' (system)' : ''}` : data.action === 'ai:provider' ? `AI: ${state.aiLabel || 'not set up'} ▸` : data.action === 'ai:context' ? `AI sees: ${state.aiContext === 'case' ? 'alert + case' : 'question only'} ▸` : data.text;
        texture = buttonTexture(text, disabled ? COLORS.off : data.action.startsWith('preset') ? COLORS.step : COLORS.action, { active, width: pxWidth, height: 100, size: data.action.startsWith("effects:")?36:44 });
      }
      if(data.kind==='view-label'){
        const sx=ctx.canvas.width/WIDTH,sy=ctx.canvas.height/this.atlasHeight;
        ctx.drawImage(texture.image,(mesh.position.x+WIDTH/2-data.width/2)*sx,
          (.03-mesh.position.y-ROW_H/2)*sy,data.width*sx,ROW_H*sy);
        texture.dispose();
        continue;
      }
      const old = mesh.material.map;
      mesh.material.map = texture;
      mesh.material.needsUpdate = true;
      old?.dispose();
      data.disabled = disabled;
    }
    this.atlasMap.needsUpdate=true;
    this.pickList=this.items.filter(item=>item.userData.kind === 'view' && !item.userData.disabled);
  }

  setHover(mesh) {
    this.hovered = mesh;
    for (const item of this.items) item.scale.setScalar(item === mesh && !item.userData.disabled ? 1.1 : 1);
  }

  placeAt(position, viewer, scale = 1) {
    this.root.position.copy(position);
    this.root.scale.setScalar(scale);
    this.root.lookAt(viewer);
  }

  get targets() { return this.root.visible ? this.pickList : EMPTY; }
}
const EMPTY=[];
