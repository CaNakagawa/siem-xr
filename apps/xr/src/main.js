// SIEM XR client: pairing screen, then a holographic mixed-reality room with the triage wall
// in front, the entity graph on the left, and alert details on the right. Works as a desktop
// preview in any browser and as an immersive-ar (passthrough) or immersive-vr session.
//
// Interaction is the same for hands, controllers, and the mouse (gestures.js): tap to select,
// grab to move, throw a card to triage it, two hands to scale and turn the graph, and a palm
// menu for filters. Every status change can be undone from the menu.
//
// Mixed reality (mr.js): the windows float in your real room. The view panel sets how much of
// the room shows through (immersion), the opacity of all windows and of each one, desk or room
// layout, recentring, and placing the wall on a real surface.

import * as THREE from './three.js';
import { createTriageActions } from './triage-actions.js';
import { api, subscribe } from './api.js';
import { CardWall, CARD_H } from './scene/cards.js';
import { EntityGraph, GRAPH_HOME } from './scene/graph.js';
import { Ribbon, CommandRing } from './scene/ribbon.js';
import { DetailPanel } from './scene/panels.js';
import { Menu } from './scene/menu.js';
import { ViewPanel } from './scene/viewpanel.js';
import { MixedReality } from './mr.js';
import { Environment, WindowBeams } from './scene/environment.js';
import { HOLO, glowTexture } from './scene/holo.js';
import { tick } from './scene/anim.js';
import { Gestures } from './gestures.js';
import { showInspector, inspectorFeedback, setInspectorUndo } from './inspector.js';
import { gradientRay, TargetReticle } from './scene/pointer.js';
import { spatialDesktop } from './scene/desktop.js';
import { Hands } from './hands.js';
import { createXrWatchdog, XR_STALL_MESSAGE } from './xr-watchdog.js';
import { legendLabel, toggleKind } from './scene/icon-kind.js';
import { tickSound, updateControls } from './scene/controls.js';
import { AutoQuality, TRANSITION_STEP } from './scene/quality.js';
import { setHoloTime } from './scene/holomaterial.js';
import { frameMeter } from './scene/debug.js';
import { LinkBeams } from './scene/links.js';
import { MenuFollower } from './scene/menu-follow.js';
import { relatedAlerts } from './scene/related.js';
import { ResizeHandles, PinButtons, faceViewer, faceViewerLevel, shown } from './scene/frames.js';
import { REMOTE_W, REMOTE_H } from './scene/desktop.js';
import { resizeScale, wheelScale } from './scene/window-math.js';
import { DETAIL_W, DETAIL_H } from './scene/panels.js';
import { FingerPoke } from './poke.js';
import { HuntPanel } from './scene/huntpanel.js';
import { HuntRoom } from './scene/huntroom.js';
import { createHuntController } from './hunting.js';
import { createGuide } from './firstrun.js';
import { createFeatureGate } from './features.js';
import { ShellPanel } from './scene/shellpanel.js';
import { VirtualKeyboard } from './scene/keyboard.js';
import { keyBytes } from './terminal.js';
import { NodeMenu } from './scene/nodemenu.js';
import { orderPivots, ipScope, alertsWith, neighbours as graphNeighbours } from './indicator-guide.js';
import { VERDICTS, reasonsFor } from './triage-reasons.js';
import { groupRepeats, membersOf } from './alert-groups.js';
import { oldestUntaken, waitText } from './scene/kpi.js';
import { alsoOn, scopeText } from './alert-facts.js';
import { askVerdict, setupTriageLog } from './triage-dialog.js';
import { setFont } from './scene/theme.js';
import { SwipeDetector, HeadTurn, swipeCommand } from './swipe.js';
import { Toast } from './scene/toast.js';
import { TimelinePanel } from './scene/timeline.js';
import { PerfHud } from './scene/perfhud.js';
import { createVoice } from './voice.js';
import { ChoiceMenu } from './scene/choicemenu.js';
import { ThrowHints } from './scene/throw-hints.js';
import { SORT_MODES } from './scene/graph-layout.js';
import { priorityQueue } from './scene/link-math.js';
import { SourceTabs } from './scene/sourcetabs.js';
import { AiPanel } from './scene/aipanel.js';
import { FloorPads } from './scene/floorpads.js';
import { WristRings, FocusMarker } from './scene/wristdials.js';
import { DIAL, DialTracker, readingOrder, stepIndex, holdDistance, chooseScope } from './dial.js';
import { FLOOR, floorPoint, clampAround } from './floor-math.js';
import { availableTabs, filterGraph, forMode, matchesSource, sourceCounts, sourceTab } from './source-filter.js';
import { PREFS_EVENT, readPrefs } from './prefs.js';
import { ENTITY_COLORS, SEVERITY_COLORS, SIZES } from './scene/theme.js';

const $ = (id) => document.getElementById(id);
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const STATUS_ORDER = { escalated: 0, open: 1, acknowledged: 2, closed: 3 };
const SEVERITY_FLOOR = { all: 1, high: 3, critical: 4 };
// H only opens Hunt mode: inside it the keyboard types into the lookup box, and Escape leaves.
const HUNT_TITLE = { closed: 'Hunt mode (H opens and closes it). With an alert selected, investigates it. Escape also leaves.', open: 'Exit Hunt mode (H or Escape)' };
// The graph's start place on the desktop page: below and left of the wall, a little smaller.
const GRAPH_DESKTOP = new THREE.Vector3(-1.18, 0.95, -0.85), GRAPH_DESKTOP_SCALE = 0.72;
const ROOM_TEXT = { 100: 1, 115: 1.25, 130: 1.5 }; // Settings ▸ Text size (page %) → the room's text scale
const LAYOUT_KEY = 'siemxr.layout.v1';

// Layout of the movable panels, remembered per browser (so per headset). Best effort only.
function loadLayout() {
  try { return JSON.parse(localStorage.getItem(LAYOUT_KEY)) || {}; } catch { return {}; }
}
function saveLayout(layout) {
  try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout)); } catch { /* storage unavailable */ }
}
function clearLayout() {
  try { localStorage.removeItem(LAYOUT_KEY); } catch { /* storage unavailable */ }
}
const snapshot = (root) => ({ p: root.position.toArray(), q: root.quaternion.toArray(), s: root.scale.x });
function restore(root, saved) {
  if (!saved || !Array.isArray(saved.p) || !Array.isArray(saved.q)) return;
  if (![...saved.p, ...saved.q, saved.s].every(Number.isFinite)) return;
  root.position.fromArray(saved.p);
  root.quaternion.fromArray(saved.q);
  root.scale.setScalar(THREE.MathUtils.clamp(saved.s, 0.4, 3));
}

export function startRoom(ready,desktop) {
  $('toolbar').hidden = false;
  $('hint').hidden = false;

  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.setSize(window.innerWidth, window.innerHeight);
  renderer.xr.enabled = true;
  renderer.xr.setReferenceSpaceType('local-floor');
  document.body.prepend(renderer.domElement);

  new ResizeObserver(() => {
    document.documentElement.style.setProperty('--toolbar-height', `${$('toolbar').offsetHeight}px`);
  }).observe($('toolbar'));

  const scene = new THREE.Scene();
  // No scene background: the canvas is transparent, so passthrough (or, on the desktop, the
  // simulated room behind the canvas) shows wherever the backdrop sphere lets it.
  const fog = new THREE.FogExp2(HOLO.deep, 0.11);
  scene.fog = fog;
  renderer.setClearColor(HOLO.clear, 0);
  const camera = new THREE.PerspectiveCamera(70, window.innerWidth / window.innerHeight, 0.05, 50);
  camera.position.set(0, 1.6, 0.4);
  scene.add(camera);

  const remote = spatialDesktop(scene, desktop);
  const ambient = new Environment(scene);
  const mr = new MixedReality(scene);
  setFont(mr.settings.font); // before any text is drawn
  const wall = new CardWall(mr.workspace);
  wall.textScale = mr.settings.textScale;
  const graph = new EntityGraph(mr.workspace);
  graph.labelScale = mr.settings.textScale;
  const detail = new DetailPanel(mr.workspace);
  // Light links from a selected card to its entities (and the panel), or from a node to its cards.
  const links = new LinkBeams(scene, (kind, id) => {
    if (kind === 'card') { const card = wall.meshes.get(id); return card?.visible ? card : null; }
    if (kind === 'node') return graph.root.visible ? graph.nodeMeshes.get(id) || null : null;
    return detail.root.visible ? detail.panel : null;
  });
  const header = new Ribbon(mr.workspace);
  header.mesh.userData.kind = 'header'; // the ribbon is a window: grab to move, corner to resize
  const HEADER_HOME = header.mesh.position.clone();
  const HEADER_TURN = header.mesh.quaternion.clone();
  // ALL and the configured sources above the header (0.9.0): filters the wall by alert source.
  const sourceTabs = new SourceTabs(header.mesh, 0.22);
  { const setHeaderOpacity = header.setOpacity.bind(header); header.setOpacity = (value) => { setHeaderOpacity(value); sourceTabs.setOpacity(value); }; }
  // Resize handles on the lower-right corner of each movable window.
  const handles = new ResizeHandles();
  handles.add('graph', graph.root, SIZES.graphRadius + 0.06, -SIZES.graphRadius - 0.06);
  handles.add('detail', detail.root, DETAIL_W / 2 + 0.06, -DETAIL_H / 2 - 0.02);
  handles.add('header', header.mesh, 1.11, -0.2);
  handles.add('remote', remote.root, REMOTE_W / 2 + 0.05, -REMOTE_H / 2 + 0.02);
  // Hunt panels: one under the wall (indicators, hunt options, results), and a results panel
  // that only Hunt mode uses. The room around them changes in Hunt mode (huntroom.js).
  const huntPanel = new HuntPanel(mr.workspace, 'hunt');
  const HUNT_HOME = new THREE.Vector3(0, 0.86, -1.3);
  huntPanel.root.position.copy(HUNT_HOME);
  huntPanel.root.lookAt(0, 1.6, 0);
  const huntResults = new HuntPanel(mr.workspace, 'results');
  huntResults.root.visible = false;
  // Investigation (0.8.0): the alert in focus and the history of related alerts (IOC and IOA).
  const huntRelated = new HuntPanel(mr.workspace, 'related');
  huntRelated.root.visible = false;
  // Playbook workflow (2026-12-08): the whole playbook as a flowchart, wide, in an investigation.
  const huntWorkflow = new HuntPanel(mr.workspace, 'workflow');
  huntWorkflow.setWide(true);
  huntWorkflow.root.visible = false;
  huntPanel.desk = huntResults.desk = true; // desktop page until a headset session starts: no on-screen keyboard on the console
  const workflowWidth = huntWorkflow.width * huntWorkflow.mesh.scale.x;
  // Indicator details (2026-12-10): beside the tapped indicator, what the SIEMs know about it and
  // the rows of a hunt run from its menu, so the answer appears where the analyst is looking.
  const nodeInfo = new HuntPanel(scene, 'nodeinfo', { width: 0.6 });
  nodeInfo.root.visible = false;
  const huntRoom = new HuntRoom(mr.workspace);
  // AI assistant (0.9.2): advisory answers from the provider chosen in Mixed reality settings.
  const aiPanel = new AiPanel(mr.workspace);
  aiPanel.root.position.set(1.05, 1.35, -0.8);
  aiPanel.root.lookAt(0, 1.4, 0);
  // Provider and sharing choice are per device (Mixed reality → AI / AI sees); nothing is shared by default.
  const readPref = (key, fallback) => { try { return localStorage.getItem(key) || fallback; } catch { return fallback; } };
  const writePref = (key, value) => { try { localStorage.setItem(key, value); } catch { /* per-device only */ } };
  // First-run guide (firstrun.js): three steps the first time this headset enters the room.
  const guide = createGuide({
    storage: (() => { try { return localStorage; } catch { return null; } })(),
    show: (text) => feedback(`🧭 ${text}`, 9),
    done: () => featureGate.apply(),
  });
  const ai = { providers: [], provider: readPref('siemxr.ai.provider', ''), context: readPref('siemxr.ai.context', 'question') === 'case' ? 'case' : 'question' };
  // Floor areas and wrist dials (0.9.3), per device; declared early because the menu reads them.
  const floorPads = new FloorPads(scene);
  floorPads.enabled = readPref('siemxr.floor', 'on') !== 'off';
  const dials = { on: readPref('siemxr.dials', 'off') === 'on', focus: null, scope: null, hold: null, trackers: { right: new DialTracker(), left: new DialTracker() }, events: { right: null, left: null } };
  const aiProvider = () => ai.providers.find((p) => p.id === ai.provider) || ai.providers.find((p) => p.id === ai.default) || ai.providers[0] || null;
  const nodeMenu = new NodeMenu(scene); // hunt options beside a tapped indicator
  nodeMenu.textScale = mr.settings.textScale;
  const choiceMenu = new ChoiceMenu(scene); // e.g. the graph's arrangements
  const throwHints = new ThrowHints(); // around a carried card: what each throw direction does
  choiceMenu.textScale = mr.settings.textScale;
  // A menu that asks for a decision, or a node's hunt menu, opens beside what it is about, which
  // can be out of view on a screen.
  { // the playbook list opens on the console, which can be out of view when "Choose a playbook" is pressed on another window
    const show = huntPanel.show.bind(huntPanel);
    huntPanel.show = (view) => { const result = show(view); if (view?.kind === 'playbooks') revealOnDesktop(huntPanel.root); return result; };
  }
  for (const menuPanel of [choiceMenu, nodeMenu]) {
    const open = menuPanel.open.bind(menuPanel);
    menuPanel.open = (...args) => {
      // A node's menu replaces a choice menu left open (P06 had both open, one over the other).
      if (menuPanel === nodeMenu) choiceMenu.close();
      const result = open(...args); revealOnDesktop(menuPanel.root); return result;
    };
  }
  // Text size grows the windows that carry text (keeping any resizing you did) and the cards;
  // a font change redraws every canvas.
  let appliedText = mr.settings.textScale, appliedFont = mr.settings.font;
  function applyReadability() {
    const { textScale, font } = mr.settings;
    if (textScale !== appliedText) {
      const factor = textScale / appliedText;
      const headerWas = header.mesh.scale.x;
      for (const root of [detail.root, header.mesh, huntPanel.root, huntResults.root, huntRelated.root, huntWorkflow.root, shellPanel.root, keyboard.root, remote.root]) {
        root.scale.setScalar(THREE.MathUtils.clamp(root.scale.x * factor, 0.4, 3));
      }
      // Larger text raises the wall's first row and grows the header about its centre: lift the
      // header by both, or it covered the first row (S07 at 130 %, 1920x1080, third QA pass).
      if (!pins.isPinned('header')) header.mesh.position.y += (header.mesh.scale.x - headerWas) * (0.346 / 2) + (textScale - appliedText) * (0.25 + CARD_H / 2);
      // The same for the windows beside the wall: the idle hunt panel below it grows down, the
      // detail panel (the queue) on its right grows outward, instead of over the cards.
      if (!hunt?.mode && !pins.isPinned('hunt')) huntPanel.root.position.y -= huntPanel.height * huntPanel.root.scale.x * (1 - 1 / factor) / 2;
      if (!pins.isPinned('detail')) detail.root.translateX(detail.panel.geometry.parameters.width * detail.root.scale.x * (1 - 1 / factor) / 2);
      appliedText = textScale;
      wall.textScale = textScale;
      wall.page = 0;
      graph.labelScale = textScale;
      nodeMenu.textScale = textScale;
      choiceMenu.textScale = textScale;
    }
    if (font !== appliedFont) { setFont(font); appliedFont = font; }
    nodeMenu.close();
    for (const mesh of wall.meshes.values()) wall.paint(mesh);
    refreshWall();
    detail.show(detail.alert);
    huntPanel.draw();
    huntResults.draw();
    graph.setGraph(graph.source || graph.graph);
    persistLayout();
  }
  // Hide the alert wall when you do not want to see it (the menu button toggles it back).
  let alertsHidden = false;
  function setAlertsHidden(hidden) {
    alertsHidden = hidden;
    wall.group.visible = !hidden && !hunt.mode;
    if (hidden) links.clear();
    state.message = hidden ? 'Alerts hidden (menu → Show alerts)' : 'Alerts shown';
    refreshHeader();
  }
  // The floating keyboard types into the window you used last that takes text.
  let typingTarget = 'lookup';
  const shellPanel = new ShellPanel(mr.workspace); // preconfigured hunt shell (opt-in on the gateway)
  handles.add('shell', shellPanel.root, shellPanel.width / 2 + 0.05, -shellPanel.height / 2 + 0.02);
  // Floating keyboard for the remote desktop, the shell, and hunt lookups.
  const keyboard = new VirtualKeyboard(mr.workspace);
  handles.add('keyboard', keyboard.root, keyboard.width / 2 + 0.05, -keyboard.height / 2 + 0.02);
  const keyTargets = {
    remote: { label: 'Linux desktop', send: (value) => desktop.key(value), keys: {} },
    shell: { label: 'Hunt shell', send: (value, { ctrl }) => shellPanel.send(keyBytes(value, { ctrl })), keys: { arrows: true, ctrl: true } },
    lookup: { label: 'Hunt lookup', send: (value) => hunt.keyInput(value), keys: {} },
    ai: { label: 'AI question', send: (value) => aiPanel.key(value), keys: {} },
  };
  remote.onKeyboard = () => keyboard.toggle(keyTargets.remote, viewerCamera());
  function openKeyboard() {
    let name = typingTarget;
    if (name === 'remote' && !desktop.opened) name = shellPanel.opened ? 'shell' : 'lookup';
    if (name === 'shell' && !shellPanel.opened) name = desktop.opened ? 'remote' : 'lookup';
    if (name === 'lookup' && !hunt.mode) hunt.addView(); // gives the typing somewhere visible to land
    keyboard.toggle(keyTargets[name], viewerCamera());
  }
  shellPanel.onKeyboard = () => keyboard.toggle(keyTargets.shell, viewerCamera());
  // Case timeline (Hunt mode): tapping a marker lights up its indicators in the graph.
  const timeline = new TimelinePanel(mr.workspace);
  timeline.onPick = (event) => {
    const ids = (event.entities || []).map((entity) => `${entity.type}:${entity.value}`);
    graph.setHighlight(ids.length ? ids : null);
    state.message = `${event.kind}: ${event.title}`;
    refreshHeader();
  };
  const hunt = createHuntController({
    panel: huntPanel, results: huntResults, graph, room: huntRoom, timeline, training: () => state.training,
    chooseCase: (cases, pick) => choiceMenu.open('OPEN A CASE', cases.map((item) => ({ id: item.id, label: item.title, sub: `${item.status} · ${item.counts.hunts} hunts · ${item.counts.notes} notes · ${item.updatedAt.slice(0, 16).replace('T', ' ')}` })), huntPanel.mesh, viewerCamera(), pick),
    finishCase: (item) => finishCase(item),
    // The decision row under a triage: the same verdict and reason menus as the detail panel.
    onDecide: (alert, status) => decideStatus(alert, status, huntPanel.mesh),
    onAlert: (id) => { const alert = modeAlerts().find((item) => item.id === id); if (alert) selectAlert(alert); },
    onEnter: enterHuntRoom, onExit: exitHuntRoom,
    onResult: () => { guide.notify('hunt'); revealOnDesktop(huntResults.root); },
    onAddIndicator: (entity) => { graph.addIndicator(entity); persistLayout(); },
    onGraph: () => refreshRelated(),
    message: (text) => { state.message = text; refreshHeader(); },
    canPlaybooks: () => featureGate?.current?.playbooks !== false,
    workflow: {
      show: (view) => {
        const first = !huntWorkflow.root.visible;
        huntWorkflow.root.visible = true;
        huntWorkflow.show(view);
        if (first && !pins.isPinned('workflow')) faceViewer(huntWorkflow.root, viewerCamera());
        if (first) revealOnDesktop(huntWorkflow.root);
      },
      hide: () => { huntWorkflow.root.visible = false; },
    },
  });
  // ?debug=1 (the preview harness): expose the hunt controller to scripted checks. Nothing here
  // reaches data the page could not already fetch with its own session.
  if (new URLSearchParams(location.search).get('debug') === '1') window.siemxrDebug = { hunt, timeline, graph, choiceMenu, camera: () => viewerCamera(), state: () => state, sourceTabs, setSource: (id) => setSource(id), wall: () => wall, toggleConstellation: (on) => toggleConstellation(on), runMenu: (a) => runMenu(a), runView: (a) => runView(a), aiPanel, decideStatus: (alert, status) => decideStatus(alert, status, huntPanel.mesh), finishCase: (item) => finishCase(item) };
  let alertGraph = { nodes: [], edges: [] };
  // Hunt mode with an alert selected investigates that alert: the analysts who pressed it after
  // picking an alert expected to work on it, and the old toggle dropped the selection.
  function openHunt() {
    if (!hunt.mode && detail.alert && !renderer.xr.isPresenting) { const alert = detail.alert; showInspector(null); hunt.investigate(alert); return; }
    hunt.toggle();
  }
  $('open-hunt').addEventListener('click', (event) => { event.currentTarget.blur(); openHunt(); });
  // Hunt mode bar (desktop page): the same actions as the console's buttons, readable at any size.
  const caseBar = {
    'case-note': () => { hunt.note(); revealOnDesktop.to = null; revealOnDesktop(huntPanel.root); },
    'case-report': () => hunt.saveReport(),
    'case-timeline': () => { if (hunt.showTimeline()) { revealOnDesktop.to = null; revealOnDesktop(timeline.root); } },
    'case-playbook': () => { hunt.choosePlaybook(hunt.focus[0]); },
    'case-history': () => { if (!hunt.focus.length) { state.message = 'Investigate an alert first: its alert history opens beside the graph'; refreshHeader(); return; } showAlertHistory(); },
    'case-close': () => { if (!hunt.caseId) { state.message = 'Open or create a case first'; refreshHeader(); return; } hunt.closeCase(); },
    'case-console': () => showConsole(),
    'case-clear': () => hunt.clearGraph(),
  };
  for (const [id, action] of Object.entries(caseBar)) {
    $(id).addEventListener('click', (event) => {
      event.currentTarget.blur();
      if (!hunt.mode) return;
      revealOnDesktop.quietUntil = 0; // asked for now: the quiet start of an investigation does not hold it back
      action();
    });
  }
  $('open-shell').addEventListener('click', (event) => { event.currentTarget.blur(); if (shellPanel.opened) shellPanel.close(); else shellPanel.open(viewerCamera()); });
  let roomBeforeHunt = null; // where the graph and the hunt panel were before Hunt mode
  // Hunt mode: hide the alert wall, header and detail panel, put the graph in front of you with
  // the console on the left and results on the right, inside the violet hunt room.
  function enterHuntRoom() {
    clearSelection();
    roomBeforeHunt = { graph: snapshot(graph.root), hunt: snapshot(huntPanel.root) };
    wall.group.visible = false;
    header.mesh.visible = false;
    detail.root.visible = false;
    ring.root.visible = false;
    links.clear();
    const place = (name, root, x, y, z, scale) => { if (pins.isPinned(name)) return; root.position.set(x, y, z); root.scale.setScalar(scale); };
    place('graph', graph.root, 0, 1.42, -1.45, 1.15);
    if (!pins.isPinned('graph')) graph.root.rotation.set(0, 0, 0);
    // Headset, investigation: the alert and its related-alert history take the console's place on
    // the left; the console moves further out to the left.
    // Desktop page: the screen shows about 100 degrees of that arc, so the console (the next
    // searches) keeps its place in view and the investigation goes out to the left, where the
    // Alert history button turns the view (A01, A02, A07 had to look around for the searches).
    // It is drawn larger there: it is read alone, from a laptop screen.
    const investigating = hunt.focus.length > 0;
    const desk = !renderer.xr.isPresenting;
    const consoleOut = investigating && !desk;
    place('hunt', huntPanel.root, consoleOut ? -1.75 : -1.0, 1.3, consoleOut ? -0.25 : -0.95, 1);
    place('results', huntResults.root, 1.0, 1.3, -0.95, 1);
    huntResults.root.visible = true;
    if (desk && investigating) {
      place('related', huntRelated.root, -1.75, 1.3, -0.25, 1.5);
      if (!pins.isPinned('related')) faceViewer(huntRelated.root, viewerCamera()); // it may still be hidden: alignToViewer skips it
    }
    else place('related', huntRelated.root, -1.0, 1.3, -0.95, 1);
    // The workflow mirrors the console: out to the right, turned toward you.
    place('workflow', huntWorkflow.root, 1.95, 1.3, -0.15, 1);
    place('timeline', timeline.root, 0, 0.74, -1.15, 1);
    // Headset: tilted up toward the eye. Desktop page: upright, because a tilted strip turned into a
    // slanted line across the view as soon as the view turned toward a side window (review point 4).
    const timelineAt = timeline.root.getWorldPosition(new THREE.Vector3());
    timeline.root.lookAt(0, renderer.xr.isPresenting ? 1.6 : timelineAt.y, 0.4);
    timeline.show(Boolean(hunt.caseId));
    huntRoom.show(true, wall.reduceMotion);
    fitDesktopView();
    alignToViewer();
    revealOnDesktop.quietUntil = performance.now() + 3000;
    if (!renderer.xr.isPresenting) revealOnDesktop.home = camera.rotation.y; // the desktop view's heading (YXZ: y is the yaw), to come back to
    document.body.classList.add('hunt-mode');
    $('open-hunt').textContent = 'Exit Hunt mode';
    $('open-hunt').title = HUNT_TITLE.open;
    $('case-bar').hidden = renderer.xr.isPresenting; // desktop page: the case's actions as page buttons
  }
  function exitHuntRoom() {
    closeDetails();
    nodeMenu.close(); // a node's hunt menu belongs to Hunt mode: do not leave it floating in the room
    // Desktop: face the wall again as before Hunt mode. A view turned toward a side window (the
    // console, the playbook) left alerts at the wall's ends out of view (S03 in the rerun).
    if (!renderer.xr.isPresenting && revealOnDesktop.home != null) revealOnDesktop.to = revealOnDesktop.home;
    revealOnDesktop.home = null;
    wall.group.visible = !alertsHidden;
    header.mesh.visible = true;
    huntResults.root.visible = false;
    huntRelated.root.visible = false;
    huntWorkflow.root.visible = false;
    graph.setRelated(null);
    timeline.show(false);
    huntRoom.show(false, wall.reduceMotion);
    desktopView.looked = false; // back at the wall: it fits the window again
    fitDesktopView();
    if (roomBeforeHunt) {
      if (!pins.isPinned('graph')) restore(graph.root, roomBeforeHunt.graph);
      if (!pins.isPinned('hunt')) restore(huntPanel.root, roomBeforeHunt.hunt);
    }
    graph.setGraph(alertGraphForSource());
    showDetail(null);
    document.body.classList.remove('hunt-mode');
    $('open-hunt').textContent = 'Hunt mode';
    $('open-hunt').title = HUNT_TITLE.closed;
    $('case-bar').hidden = true;
  }
  for (const panel of [huntPanel, huntResults, huntRelated]) handles.add(panel.name, panel.root, panel.width / 2 + 0.05, -panel.height / 2 + 0.02);
  handles.add('workflow', huntWorkflow.root, workflowWidth / 2 + 0.05, -huntWorkflow.height / 2 + 0.02);
  // Pin buttons on the upper-right corner: a pinned window stays put in the room.
  const pins = new PinButtons();
  pins.add('graph', graph.root, SIZES.graphRadius + 0.06, SIZES.graphRadius + 0.2);
  pins.add('detail', detail.root, DETAIL_W / 2 + 0.06, DETAIL_H / 2 - 0.03);
  pins.add('header', header.mesh, 1.11, 0.12);
  pins.add('remote', remote.root, REMOTE_W / 2 + 0.05, REMOTE_H / 2 - 0.03);
  for (const panel of [huntPanel, huntResults, huntRelated]) pins.add(panel.name, panel.root, panel.width / 2 + 0.05, panel.height / 2 - 0.03);
  pins.add('workflow', huntWorkflow.root, workflowWidth / 2 + 0.05, huntWorkflow.height / 2 - 0.03);
  pins.add('shell', shellPanel.root, shellPanel.width / 2 + 0.05, shellPanel.height / 2 - 0.03);
  pins.add('keyboard', keyboard.root, keyboard.width / 2 + 0.05, keyboard.height / 2 - 0.03);
  pins.add('timeline', timeline.root, timeline.width / 2 + 0.05, timeline.height / 2 - 0.03);
  handles.add('timeline', timeline.root, timeline.width / 2 + 0.05, -timeline.height / 2 + 0.02);
  const ring = new CommandRing(scene);
  ring.anchor(camera);
  const beams = new WindowBeams(mr.workspace,wall,graph,detail,header,glowTexture());
  const menu = new Menu(scene);
  // What this headset may use (V1 profile, device grants): the menu and toolbar show only these.
  const featureGate = createFeatureGate({
    fetchMe: api.me, menu, guide,
    toolbar: { desktop: $('open-desktop'), shell: $('open-shell') },
    onChange: () => refreshMenu(),
  });
  featureGate.load();
  const view = new ViewPanel(scene);
  mr.onGlobalOpacity=value=>{
    // The palm menu stays solid at any global opacity (0.7.3); the view panel follows the setting.
    for(const panel of [view])panel.root.traverse(object=>{
      if(!object.material)return;
      object.userData.baseOpacity ??= object.material.opacity;
      object.material.opacity=object.userData.baseOpacity*value;
    });
  };
  mr.attach({ windows: { wall, graph, detail, header, ring }, ambient, fog });
  const hands = new Hands(renderer, scene);
  const poke = new FingerPoke(); // press buttons with the index fingertip
  const swipes = [new SwipeDetector(), new SwipeDetector()];
  const headTurn = new HeadTurn(), swipeFront = new THREE.Vector3(), swipeTo = new THREE.Vector3();
  const swipeRight = new THREE.Vector3(), swipeQuat = new THREE.Quaternion();
  // Hand swipes: right hand right-to-left goes back, left hand left-to-right goes forward.

  const layout = loadLayout();
  restore(graph.root, layout.graph);
  if (!layout.graph) graphToDesktopHome();
  restore(detail.root, layout.detail);
  restore(header.mesh, layout.header);
  graph.restorePins(layout.nodes);
  graph.restoreEdits(layout.graphEdits);
  if (SORT_MODES.some((mode) => mode.id === layout.graphSort)) { graph.sortMode = layout.graphSort; graph.paintSort(); }
  // Movable windows by name. A pinned window lives in the room (scene) instead of the workspace,
  // so Recenter and the Room and Desk layouts do not carry it along.
  const windowRoots = { graph: graph.root, detail: detail.root, header: header.mesh, remote: remote.root, hunt: huntPanel.root, results: huntResults.root, related: huntRelated.root, workflow: huntWorkflow.root, ai: aiPanel.root, shell: shellPanel.root, keyboard: keyboard.root, timeline: timeline.root };
  // Floor areas (0.9.3): each window marks its area on the floor; drag the area to move the window.
  floorPads.add('graph', graph.root, 'graph', SIZES.graphRadius * 2 + 0.1, SIZES.graphRadius * 2 + 0.1, true);
  floorPads.add('detail', detail.root, 'alert details', DETAIL_W, 0.34);
  floorPads.add('header', header.mesh, 'header', 2.2, 0.3);
  floorPads.add('remote', remote.root, 'remote desktop', REMOTE_W, 0.36);
  floorPads.add('hunt', huntPanel.root, 'hunt console', huntPanel.width, 0.3);
  floorPads.add('results', huntResults.root, 'hunt results', huntResults.width, 0.3);
  floorPads.add('related', huntRelated.root, 'investigation', huntRelated.width, 0.3);
  floorPads.add('workflow', huntWorkflow.root, 'playbook workflow', workflowWidth, 0.3);
  floorPads.add('ai', aiPanel.root, 'AI assistant', aiPanel.width, 0.3);
  floorPads.add('shell', shellPanel.root, 'shell', shellPanel.width, 0.3);
  floorPads.add('keyboard', keyboard.root, 'keyboard', keyboard.width, 0.26);
  floorPads.add('timeline', timeline.root, 'timeline', timeline.width, 0.3);
  function setPinned(name, pinned) {
    const root = windowRoots[name];
    if (!root) return;
    (pinned ? scene : mr.workspace).attach(root);
    pins.set(name, pinned);
    const handle = handles.handles.find((item) => item.userData.window === name);
    if (handle) handle.visible = !pinned;
    if (name === 'remote') remote.placed = remote.placed || pinned;
    if (name === 'shell') shellPanel.placed = shellPanel.placed || pinned;
    if (name === 'keyboard') keyboard.placed = keyboard.placed || pinned;
  }
  if (layout.remote) { restore(remote.root, layout.remote); remote.placed = true; }
  restore(huntPanel.root, layout.hunt);
  // 0.9.3: the AI, shell and keyboard panels keep their place too once you have placed them.
  for (const [name, panel] of [['ai', aiPanel], ['shell', shellPanel], ['keyboard', keyboard]]) if (layout[name] && !(layout.pinned || []).includes(name)) { restore(panel.root, layout[name]); panel.placed = true; }
  for (const name of Array.isArray(layout.pinned) ? layout.pinned : []) if (windowRoots[name]) {
    const root = windowRoots[name];
    (root.parent || scene).remove(root);
    scene.add(root); // saved transforms of pinned windows are room (world) coordinates
    restore(root, layout[name]);
    setPinned(name, true);
  }
  // Old layouts may contain the pitch and roll from facing the headset.
  graph.level();
  // Windows that open where you look until you place them; a saved layout counts as placed (0.9.3).
  const placedFlags = { remote, shell: shellPanel, keyboard, ai: aiPanel };
  /** Everything a layout keeps: every placed window (unpinned in workspace, pinned in room coordinates), node pins, graph edits and arrangement. */
  function layoutSnapshot() {
    const out = { nodes: graph.pins, graphEdits: graph.edits, graphSort: graph.sortMode, pinned: pins.pinnedNames };
    for (const [name, root] of Object.entries(windowRoots)) {
      if (placedFlags[name] && !placedFlags[name].placed) continue;
      if (hunt?.mode && ['graph', 'hunt', 'results', 'related'].includes(name)) continue; // Hunt mode arranges these itself
      if (['results', 'related', 'timeline'].includes(name) && !pins.isPinned(name)) continue; // they open beside their content
      out[name] = snapshot(root);
    }
    if (hunt?.mode && roomBeforeHunt) Object.assign(out, roomBeforeHunt); // where the graph and console were before Hunt mode
    return out;
  }
  const persistLayout = () => saveLayout(layoutSnapshot());
  // Turn the windows and the cards to face the analyst after the room moves: yaw and pitch for
  // panels, yaw only for the graph.
  const eyeLocal = new THREE.Vector3();
  function alignToViewer() {
    const viewer = viewerCamera();
    viewer.updateMatrixWorld();
    mr.workspace.updateMatrixWorld(true);
    wall.viewer = mr.workspace.worldToLocal(viewer.getWorldPosition(eyeLocal)).clone();
    wall.relayout();
    for (const [name, root] of Object.entries(windowRoots)) if (name !== 'graph' && !pins.isPinned(name) && root.visible) faceViewer(root, viewer);
    // The graph turns toward the analyst horizontally only and stays upright to the floor.
    if (!pins.isPinned('graph') && graph.root.visible) faceViewerLevel(graph.root, viewer);
  }

  const state = {
    alerts: [], // everything from the gateway, sorted
    sources: [],
    connection: 'connecting',
    message: '',
    selectedId: null,
    severity: 'all',
    hideClosed: false,
    source: 'all',
  };
  // Settings (prefs.js): mode, starting tab and severity floor, per device. Training mode is the
  // only one with the example alerts; the tab bar offers only the configured sources.
  const startPrefs = readPrefs((() => { try { return localStorage; } catch { return null; } })());
  state.training = startPrefs.mode === 'training';
  state.severity = startPrefs.severity;
  state.wantedSource = startPrefs.source; // applied once the gateway says which sources exist
  const modeAlerts = () => forMode(state.alerts, state.training);
  /** Rebuild the tab bar for the configured sources and mode; fall back to ALL when the tab went away. */
  function syncTabs() {
    const tabs = availableTabs(state.sources, { training: state.training });
    sourceTabs.setTabs(tabs);
    const wanted = state.wantedSource ?? state.source;
    if (state.sources.length) state.wantedSource = null;
    state.source = sourceTab(wanted, tabs);
  }

  const sortAlerts = (alerts) => [...alerts].sort((a, b) => (STATUS_ORDER[a.status] ?? 1) - (STATUS_ORDER[b.status] ?? 1)
    || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.time.localeCompare(a.time));
  const visibleAlerts = () => modeAlerts().filter((alert) => SEVERITY_RANK[alert.severity] >= SEVERITY_FLOOR[state.severity]
    && !(state.hideClosed && alert.status === 'closed') && matchesSource(alert, state.source));

  /** The alert graph cut to the chosen source tab (0.9.2), so it thins out with the wall. */
  function alertGraphForSource() {
    return filterGraph(alertGraph, modeAlerts().filter((alert) => matchesSource(alert, state.source)), state.source);
  }

  function setSource(id) {
    state.source = sourceTab(id, availableTabs(state.sources, { training: state.training }));
    if (!hunt.mode && alertGraph) graph.setGraph(alertGraphForSource());
    try { localStorage.setItem('siemxr.source', state.source); } catch { /* per-device convenience only */ }
    wall.setPage?.(0);
    state.message = state.source === 'all' ? 'Showing alerts from every source' : `Showing ${state.source.toUpperCase()} alerts only`;
    refreshWall();
  }

  const triage = createTriageActions({
    // Triage inside an open case also goes in the case's journal (the gateway checks the alert is linked).
    // The triage log says where the decision was made: in the headset or in a browser.
    write: (id, status, expected, details = {}) => api.setStatus(id, status, expected, hunt?.caseId, { ...details, via: renderer.xr.isPresenting ? 'headset' : 'browser' }).then((result) => { guide.notify('status'); return result; }),
    apply: applyAlertUpdate,
    notify(message) { state.message = message; refreshHeader(); },
  });
  const { setStatus, undo } = triage;
  /** A status for a card: every alert of a group of repeats, or the one alert. */
  function applyStatus(card, status, details) {
    const members = membersOf(card, state.alerts);
    if (members.length > 1) return triage.setStatusMany(members, status, details);
    return setStatus(members[0] || card, status, details);
  }
  /** The card on the wall for an alert id (a group of repeats keeps its count), else the alert. */
  const cardFor = (id) => wall.all?.find((card) => card.id === id || card.groupIds?.includes(id)) || state.alerts.find((alert) => alert.id === id);

  /**
   * Close and Escalate in the headset: pick a verdict, then a ready-made reason, so nothing has to
   * be typed. "Later" leaves it for the triage log page in the browser. Acknowledge is immediate.
   */
  function decideStatus(alert, status, anchor) {
    if (!alert) return;
    if (status !== 'closed' && status !== 'escalated') return applyStatus(alert, status);
    const reasonStep = (verdict) => {
      const reasons = reasonsFor(status, verdict);
      choiceMenu.open(status === 'closed' ? 'WHY? (READY-MADE REASONS)' : 'ESCALATE: WHY?', [
        ...reasons.map((reason) => ({ id: reason, label: reason })),
        { id: '', label: 'No reason now', sub: 'add it later in the triage log (browser)' },
      ], anchor, viewerCamera(), (reason) => applyStatus(alert, status, { ...(verdict ? { verdict } : {}), ...(reason ? { reason } : {}) }));
    };
    if (status === 'escalated') return reasonStep(null);
    const many = alert.groupCount > 1 ? ` (${alert.groupCount} ALERTS)` : '';
    choiceMenu.open(`CLOSE AS…${many}`, [
      ...VERDICTS.map((verdict) => ({ id: verdict.id, label: verdict.label, sub: verdict.sub })),
      { id: '', label: 'Close now, verdict later', sub: 'complete it in the triage log (browser)' },
    ], anchor, viewerCamera(), (verdict) => (verdict ? reasonStep(verdict) : applyStatus(alert, status)));
  }

  /**
   * Closing a case in the headset: close its open alerts too (verdict and reason picked, nothing
   * typed), close only the case, or put it away. Resolves { action, closed } or null.
   */
  function finishCase(item) {
    const open = state.alerts.filter((alert) => item.alertIds?.includes(alert.id) && alert.status !== 'closed');
    const anchor = huntPanel.mesh;
    return new Promise((resolve) => {
      const closeAll = (details) => triage.setStatusMany(open, 'closed', details).then(() => resolve({ action: 'close', closed: open.length }), () => resolve({ action: 'close', closed: 0 }));
      const reasonStep = (verdict) => choiceMenu.open('WHY? (READY-MADE REASONS)', [
        ...reasonsFor('closed', verdict).map((reason) => ({ id: reason, label: reason })),
        { id: '', label: 'No reason now', sub: 'add it later in the triage log (browser)' },
      ], anchor, viewerCamera(), (reason) => closeAll({ verdict, ...(reason ? { reason } : {}) }));
      choiceMenu.open(`CLOSE CASE: ${item.title.slice(0, 40)}`, [
        ...(open.length ? [{ id: 'all', label: `Close the case and its ${open.length} open alert${open.length === 1 ? '' : 's'}`, sub: 'pick the verdict next' }] : []),
        { id: 'case', label: open.length ? 'Close the case only' : 'Close the case', sub: open.length ? 'its alerts keep their status' : 'it has no open alerts' },
        { id: 'away', label: 'Keep it open, put it away', sub: 'reopen it later from Cases' },
      ], anchor, viewerCamera(), (choice) => {
        if (choice === 'away') return resolve({ action: 'away' });
        if (choice === 'case') return resolve({ action: 'close', closed: 0 });
        choiceMenu.open(`CLOSE ${open.length} ALERT${open.length === 1 ? '' : 'S'} AS…`, VERDICTS.map((verdict) => ({ id: verdict.id, label: verdict.label, sub: verdict.sub })), anchor, viewerCamera(), reasonStep);
      });
    });
  }

  function refreshMenu() {
    menu.setState({
      severity: state.severity,
      hideClosed: state.hideClosed,
      page: { index: wall.page, count: wall.pageCount },
      canUndo: triage.canUndo,
      viewOpen: view.root.visible,
      perf: perfHud.on,
      voice: voiceOn(),
      voiceAvailable: voiceAvailable(),
      alertsHidden,
      layoutSaved: Boolean(defaultLayout),
      dials: dials.on,
      floor: floorPads.enabled,
    });
  }

  function refreshHeader() {
    // Header totals are the ALL view: the labeled example alerts count only under their own tab,
    // so on that tab (training) the header counts them, and never shows 0 beside 3 open cards.
    const live = state.alerts.filter((alert) => matchesSource(alert, state.source === 'examples' ? 'examples' : 'all'));
    const bySeverity = {};
    for (const alert of live) if (alert.status !== 'closed') bySeverity[alert.severity] = (bySeverity[alert.severity] || 0) + 1;
    const info = {
      total: live.filter((alert) => alert.status !== 'closed').length,
      bySeverity,
      sources: state.sources,
      training: state.training,
      connection: state.connection,
      message: state.message || presenceLine(),
      page: { index: wall.page, count: wall.pageCount },
      filter: state.severity,
    };
    info.updated=state.updated;
    header.update(info,live,Date.now());
    sourceTabs.update(state.source, sourceCounts(modeAlerts()), state.sources);
    ring.update(bySeverity,state.newCritical);
    inspectorFeedback(state.message);
    setInspectorUndo(triage.canUndo);
    pageToast(state.message);
    const filter = (state.severity === 'all' && !state.hideClosed ? '' : ` · filter: ${state.severity}${state.hideClosed ? ', closed hidden' : ''}`) + (state.source === 'all' ? '' : ` · source: ${state.source}`);
    const waiting = oldestUntaken(live);
    $('toolbar-status').textContent = `${state.training ? 'Training · ' : ''}${info.total} open alerts${waiting ? ` · oldest untaken ${waitText(waiting.minutes)}` : ''}${filter} · ${state.sources.filter((s) => state.training || s.name !== 'examples').map((s) => `${s.name}: ${s.ok ? 'ok' : s.ok === false ? 'error' : '…'}`).join(', ')} · ${state.connection}`;
    $('toolbar-status').title = $('toolbar-status').textContent; // one line on a narrow window: the whole text on hover
    refreshMenu();
  }

  function refreshWall() {
    wall.setAlerts(groupRepeats(visibleAlerts())); // repeats of one rule on one host: one card, "x N"
    detail.setQueue(priorityQueue(modeAlerts().filter((alert) => matchesSource(alert, state.source))));
    refreshHeader();
  }

  async function loadAll() {
    const [{ alerts }, graphData, { sources }] = await Promise.all([api.alerts(), api.graph(), api.sources()]);
    // A status event may have arrived while this snapshot was in flight.
    const current = new Map(state.alerts.map((item) => [item.id, item]));
    state.alerts = sortAlerts(alerts.map((item) => {
      const local = current.get(item.id);
      return (local?.statusRevision ?? 0) > (item.statusRevision ?? 0) ? local : item;
    }));
    state.sources = sources;
    state.updated = Date.now();
    syncTabs();
    alertGraph = graphData;
    if (!hunt.mode) graph.setGraph(alertGraphForSource()); // Hunt mode keeps its own investigation graph
    else refreshRelated(); // new alerts may share indicators with the investigation
    refreshWall();
    if (state.selectedId) {
      const selected = cardFor(state.selectedId);
      if (selected) showDetail(selected);
      else clearSelection();
    }
  }

  function showDetail(alert) {
    detail.root.visible = !alert || renderer.xr.isPresenting;
    // Other open alerts on the same host or user: the first sign it is not alone.
    const context = alert ? { alsoOn: alsoOn(modeAlerts(), alert) } : {};
    detail.show(alert, context);
    showInspector(renderer.xr.isPresenting ? null : alert, context);
  }

  const returnToQueue = () => {
    clearSelection();
    $('toolbar-status').focus({ preventScroll: true });
  };
  $('inspect-dismiss').addEventListener('click', returnToQueue);
  $('inspect-back').addEventListener('click', returnToQueue);
  $('inspect-undo').addEventListener('click', (event) => { event.currentTarget.blur(); undo(); });
  // On the desktop page, what an action did shows at the bottom of the window for a few seconds
  // (the room's header is hidden in Hunt mode, and a 3D line can be out of view). The detail panel
  // has its own line, so the toast waits while it is open.
  function pageToast(message) { // hoisted: refreshHeader may run before this line, so no outer let
    const toast = $('page-toast');
    if (!toast || message === pageToast.last) return;
    pageToast.last = message;
    if (!message || renderer.xr.isPresenting || !$('inspector').hidden) return;
    toast.textContent = message;
    toast.hidden = false;
    clearTimeout(pageToast.timer);
    pageToast.timer = setTimeout(() => { toast.hidden = true; }, 7000);
  }
  // A click on the toast dismisses it and, in Hunt mode, turns the view to the search results it
  // is about (analysts clicked "Sign-ins: 3 row(s)" and nothing happened).
  $('page-toast').addEventListener('click', () => {
    $('page-toast').hidden = true;
    if (hunt.mode && huntResults.root.visible) { revealOnDesktop.quietUntil = 0; revealOnDesktop.to = null; revealOnDesktop(huntResults.root); }
    state.message = '';
    refreshHeader();
  });
  setupTriageLog(); // toolbar: Triage log, to complete what was decided in the headset
  $('inspect-investigate').addEventListener('click', (event) => { event.currentTarget.blur(); const alert = detail.alert; if (alert) { showInspector(null); hunt.investigate(alert); } });
  for (const button of $('inspector').querySelectorAll('[data-status]')) {
    button.addEventListener('click', async () => {
      const alert = detail.alert, status = button.dataset.status;
      if (!alert) return;
      if (status === 'acknowledged') return applyStatus(alert, status);
      // Close and Escalate ask for a verdict and a ready-made reason (both can be left for later).
      const details = await askVerdict(alert, status);
      if (details) applyStatus(alert, status, details);
    });
  }

  function selectAlert(alert) {
    state.selectedId = alert?.id || null;
    if (alert) guide.notify('select');
    wall.setFocus(null);
    wall.select(state.selectedId);
    showDetail(alert || null);
    graph.setHighlight(alert ? alert.entities.map((entity) => `${entity.type}:${entity.value}`) : null);
    if (!alert) { links.clear(); if (!hunt.mode) hunt.home(); return; }
    // The hunt panel lists this alert's indicators, each with how many other open alerts name it.
    const others = modeAlerts().filter((other) => !(alert.groupIds || [alert.id]).includes(other.id));
    hunt.indicators(alert, { otherOpen: alert.entities.map((entity) => alertsWith(others, entity).open) });
    links.set({ kind: 'card', id: alert.id }, [
      ...alert.entities.map((entity) => ({ kind: 'node', id: `${entity.type}:${entity.value}`, color: ENTITY_COLORS[entity.type] || HOLO.cyanCss })),
      { kind: 'panel', id: 'detail', color: SEVERITY_COLORS[alert.severity] },
    ]);
  }

  // ---- Investigation (0.8.0) ------------------------------------------------------------------
  let relatedNow = { list: [], byIndicator: new Map(), total: 0 };
  let relatedOffset = 0;
  /** Recompute the related alerts (IOC: same indicator in the graph, IOA: same technique) and redraw. */
  function refreshRelated() {
    const focus = hunt?.focus || [];
    if (!hunt?.mode || !focus.length) {
      relatedNow = { list: [], byIndicator: new Map(), total: 0 };
      graph.setRelated(null);
      huntRelated.root.visible = false;
      return;
    }
    relatedNow = relatedAlerts({
      focusIds: focus.map((alert) => alert.id),
      indicatorKeys: graph.graph.nodes.map((node) => node.id),
      techniques: [...new Set(focus.flatMap((alert) => alert.techniques || []))],
      alerts: modeAlerts(), // the example alerts only in training mode
    });
    graph.setRelated(relatedNow.byIndicator);
    huntRelated.root.visible = true;
    drawRelated();
  }
  function drawRelated() {
    huntRelated.show({
      kind: 'related', focus: hunt.focus[0], inFocus: hunt.focus.length, items: relatedNow.list, total: relatedNow.total, offset: relatedOffset,
      scope: scopeText(graph.graph, graph.hidden), // step 5: how far it went, from the graph
      onPick: (item) => chooseRelated([item.alert], huntRelated.mesh, item.alert.title),
      onScroll: (delta) => { relatedOffset = Math.max(0, relatedOffset + delta); drawRelated(); },
      onBack: () => hunt.exit(),
      onConsole: () => showConsole(),
    });
  }
  /** The console (searches, lookup, + Note, Report) sits further out on the left while investigating. */
  function showConsole() {
    if (!renderer.xr.isPresenting) { revealOnDesktop.to = null; revealOnDesktop(huntPanel.root); return; }
    state.message = 'The console (searches, + Note, Report) is to your left';
    refreshHeader();
  }
  /** Offer to bring one of `alerts` into the investigation, or to investigate it on its own. */
  function chooseRelated(alerts, anchor, title) {
    nodeMenu.close();
    if (alerts.length === 1) {
      const alert = alerts[0];
      choiceMenu.open(title.toUpperCase().slice(0, 60), [
        { id: 'add', label: 'Add to this investigation', sub: 'its indicators join the graph and the alert joins the case' },
        { id: 'own', label: 'Investigate it on its own', sub: 'new focus and a new case' },
        { id: 'select', label: 'Show it on the wall', sub: 'leaves the investigation' },
      ], anchor, viewerCamera(), (id) => {
        if (id === 'add') hunt.addAlert(alert);
        else if (id === 'own') hunt.investigate(alert);
        else { hunt.exit(); selectAlert(alert); }
      });
      return;
    }
    // The list names the alerts by title; the last row and the title lead to the alert history on the
    // investigation panel, which lists every related alert with its severity and shared indicators.
    const items = alerts.slice(0, 7).map((alert) => ({ id: alert.id, label: alert.title, sub: `${alert.severity} · ${alert.source} · ${alert.time.slice(0, 16).replace('T', ' ')}` }));
    items.push({ id: 'history', label: 'All related alerts: alert history ▸', sub: 'the investigation panel lists them with what they share' });
    choiceMenu.open(title.toUpperCase().slice(0, 60), items, anchor, viewerCamera(),
      (id) => { if (id === 'history') return showAlertHistory(); const alert = alerts.find((item) => item.id === id); if (alert) chooseRelated([alert], anchor, alert.title); },
      { onTitle: showAlertHistory });
  }
  /** Bring the investigation panel (alert history: every related alert) into view. */
  function showAlertHistory() {
    if (!huntRelated.root.visible) refreshRelated();
    if (!renderer.xr.isPresenting) { revealOnDesktop.to = null; revealOnDesktop(huntRelated.root); return; }
    state.message = 'The alert history (every related alert) is on the investigation panel';
    refreshHeader();
  }

  // ---- Indicator details beside the node ----------------------------------------------------
  const nearTmp = { eye: new THREE.Vector3(), right: new THREE.Vector3(), up: new THREE.Vector3(0, 1, 0), toward: new THREE.Vector3() };
  let infoTicket = 0;
  /** Put the details window on the viewer's left of the node (the hunt menu opens on its right). */
  function placeBeside(mesh) {
    const { eye, right, up, toward } = nearTmp;
    const camera = viewerCamera();
    camera.getWorldPosition(eye);
    const scale = mr.settings.textScale || 1;
    mesh.getWorldPosition(nodeInfo.root.position);
    right.subVectors(nodeInfo.root.position, eye).cross(up).normalize();
    nodeInfo.root.position.addScaledVector(right, -((nodeInfo.width / 2) * scale + 0.08));
    toward.subVectors(eye, nodeInfo.root.position).normalize();
    nodeInfo.root.position.addScaledVector(toward, 0.1);
    nodeInfo.root.scale.setScalar(scale);
    nodeInfo.root.lookAt(eye);
    nodeInfo.root.visible = true;
  }
  function closeDetails() { infoTicket += 1; nodeInfo.root.visible = false; }
  /** What the SIEMs know about the node's indicator, at the time of the alert being worked on. */
  async function openDetails(node) {
    const mesh = graph.nodeMeshes.get(node.id);
    if (!mesh) return;
    const entity = { type: node.type, value: node.value };
    const ticket = ++infoTicket;
    // One window beside the node at a time: the menu and the details together hid the graph.
    // The details list the first hunts; "All hunts" brings the full menu back.
    nodeMenu.close();
    const view = {
      kind: 'details', entity, scope: '', loading: true, window: null, next: [],
      alerts: alertsWith(modeAlerts(), entity), neighbours: graphNeighbours(graph.graph, node.id),
      onRun: (pivot) => runNear(node, entity, pivot),
      onAlert: (alert) => { closeDetails(); nodeMenu.close(); if (hunt.mode) chooseRelated([alert], mesh, alert.title); else selectAlert(alert); },
      backLabel: '◀ All hunts',
      onBack: () => { closeDetails(); openNodeMenu(node); },
      onClose: closeDetails,
    };
    placeBeside(mesh);
    nodeInfo.show(view);
    const at = hunt.anchorAt;
    const [catalog, context] = await Promise.all([
      api.huntPivots(entity.type, entity.value).catch(() => null),
      api.triage({ indicators: [entity], ...(at ? { at } : {}), ...(state.training ? { training: true } : {}) }).catch((error) => ({ error: error.message })),
    ]);
    if (ticket !== infoTicket) return;
    if (catalog) {
      view.scope = entity.type === 'ip' ? ipScope(catalog.pivots) : '';
      view.next = orderPivots(entity.type, catalog.pivots, view.scope);
    }
    view.loading = false;
    if (context?.error) view.error = context.error;
    else { view.triage = context.indicators?.[0] || null; view.window = context.window || null; }
    nodeInfo.show(view);
  }
  /** Run a hunt on a node and show its rows beside the node (and in the results panel as before). */
  async function runNear(node, entity, pivot) {
    const mesh = graph.nodeMeshes.get(node.id);
    if (mesh) placeBeside(mesh);
    if (pivot.id === 'triage') return openDetails(node);
    const ticket = ++infoTicket;
    nodeInfo.show({ kind: 'loading', title: pivot.label, text: `Searching for ${entity.value}…` });
    const result = await hunt.run(pivot.id, entity, pivot.label);
    if (ticket !== infoTicket) return;
    if (!result) { nodeInfo.show({ kind: 'error', title: pivot.label, text: 'The search failed: the reason is in the results panel.', onBack: () => openDetails(node) }); return; }
    const view = {
      kind: 'results', result, offset: 0, backLabel: '◀ Details',
      onScroll: (delta) => { view.offset = Math.max(0, view.offset + delta); nodeInfo.show(view); },
      onRow: (row) => hunt.pickRow(row),
      onBack: () => openDetails(node),
      onClose: closeDetails,
    };
    nodeInfo.show(view);
  }

  /** Hunt options beside the tapped indicator, in the room and in Hunt mode. */
  function openNodeMenu(node) {
    const mesh = graph.nodeMeshes.get(node.id);
    if (!mesh) return;
    const entity = { type: node.type, value: node.value };
    nodeMenu.near = !renderer.xr.isPresenting;
    nodeMenu.open(entity, mesh, viewerCamera(), {
      details: () => openDetails(node),
      run: (pivot) => runNear(node, entity, pivot),
      remove: () => { nodeMenu.close(); graph.hide(node.id); persistLayout(); state.message = `Removed ${node.value} from the graph (Reset brings it back)`; refreshHeader(); },
      // Investigation: the same indicator in other open alerts (dashed line in the graph).
      ...(relatedNow.byIndicator.get(node.id)?.length ? { related: { count: relatedNow.byIndicator.get(node.id).length, open: () => { nodeMenu.close(); chooseRelated(relatedNow.byIndicator.get(node.id), mesh, `OTHER ALERTS WITH ${node.value}`); } } } : {}),
    });
  }

  function selectNode(node) {
    if (hunt.mode) { // in Hunt mode a node opens its hunt options beside it
      closeDetails();
      const near = new Set([node.id]);
      for (const edge of graph.graph.edges) { if (edge.from === node.id) near.add(edge.to); if (edge.to === node.id) near.add(edge.from); }
      graph.setHighlight([...near], node.id);
      openNodeMenu(node);
      return;
    }
    selectAlert(null);
    // Hunts from this node search around its newest alert's time.
    hunt.setAnchor(node.alerts.map((id) => state.alerts.find((alert) => alert.id === id)).filter(Boolean).sort((a, b) => b.time.localeCompare(a.time))[0] || null);
    closeDetails();
    openNodeMenu(node);
    const neighbours = new Set([node.id]);
    for (const edge of graph.graph.edges) {
      if (edge.from === node.id) neighbours.add(edge.to);
      if (edge.to === node.id) neighbours.add(edge.from);
    }
    graph.setHighlight([...neighbours], node.id);
    wall.setFocus(node.alerts);
    const related = node.alerts.map((id) => state.alerts.find((alert) => alert.id === id)).filter(Boolean);
    links.set({ kind: 'node', id: node.id }, related.map((alert) => ({ kind: 'card', id: alert.id, color: SEVERITY_COLORS[alert.severity] })));
    state.message = `${node.type} ${node.value}: ${node.alerts.length} alert(s)`;
    refreshHeader();
  }

  function clearSelection() {
    nodeMenu.close();
    closeDetails();
    choiceMenu.close();
    selectAlert(null);
    state.message = '';
    refreshHeader();
  }

  function applyAlertUpdate(alert, transition) {
    state.updated=Date.now();
    const current = state.alerts.find((item) => item.id === alert.id);
    if ((current?.statusRevision ?? 0) > (alert.statusRevision ?? 0)) return;
    state.alerts = sortAlerts(state.alerts.map((item) => (item.id === alert.id ? alert : item)));
    const changedCard = wall.meshes.get(alert.id);
    if (transition && changedCard && !wall.reduceMotion) wall.effects.play(changedCard, transition.effect, transition.reverse);
    refreshWall();
    if (detail.alert && (detail.alert.id === alert.id || detail.alert.groupIds?.includes(alert.id))) showDetail(cardFor(detail.alert.id) || alert);
  }

  // Default layout (0.9.3): saved on the gateway for every paired device (Room controls → Save layout).
  let defaultLayout = null;
  /**
   * On the desktop page the graph starts lower and to the left, beside the alert wall: at the room's
   * place it covered the first cards (17 analyst profiles, 2026-12-11). The headset keeps the room's
   * place; a graph the analyst moved stays where it was put.
   */
  function graphToDesktopHome(leaving = false) { // leaving: the session's end event fires before three.js clears isPresenting
    if ((renderer.xr.isPresenting && !leaving) || pins.isPinned('graph')) return;
    graph.root.position.copy(GRAPH_DESKTOP);
    graph.root.scale.setScalar(GRAPH_DESKTOP_SCALE);
    graph.root.rotation.set(0, Math.atan2(-GRAPH_DESKTOP.x, -GRAPH_DESKTOP.z), 0);
  }
  /** Swap between the two start places when the view changes (desktop ⇄ headset), if the graph was not moved. */
  function graphHomeFor(presenting) {
    if (pins.isPinned('graph') || hunt.mode) return;
    const at = graph.root.position;
    if (presenting && at.distanceTo(GRAPH_DESKTOP) < 0.01) graph.resetTransform();
    else if (!presenting && at.distanceTo(GRAPH_HOME) < 0.01) graphToDesktopHome(true);
  }
  /** Put the room in `layout` (a layoutSnapshot): windows, pins, graph arrangement, moved nodes and edits. */
  function applyLayout(layout) {
    factoryLayout(false);
    for (const [name, root] of Object.entries(windowRoots)) {
      if (!layout[name] || (layout.pinned || []).includes(name)) continue;
      restore(root, layout[name]);
      if (placedFlags[name]) placedFlags[name].placed = true;
    }
    for (const name of layout.pinned || []) if (windowRoots[name] && layout[name]) {
      setPinned(name, true); // now a child of the room: the saved transform is in room coordinates
      restore(windowRoots[name], layout[name]);
      if (placedFlags[name]) placedFlags[name].placed = true;
    }
    if (SORT_MODES.some((mode) => mode.id === layout.graphSort)) graph.sortMode = layout.graphSort;
    graph.paintSort();
    graph.restoreEdits(layout.graphEdits);
    graph.pinned.clear();
    graph.restorePins(layout.nodes);
    if (graph.source) graph.setGraph(graph.source); // before the first data the pins wait for it
    graph.level();
    persistLayout();
  }
  /** Back to the layout the room starts with (no saved default), keeping the view settings. */
  function factoryLayout(save = true) {
    wall.clearPins();
    mr.run('recenter', viewerCamera());
    for (const name of pins.pinnedNames) setPinned(name, false);
    for (const flag of Object.values(placedFlags)) flag.placed = false;
    graph.resetTransform();
    graphToDesktopHome();
    detail.resetTransform();
    header.mesh.position.copy(HEADER_HOME);
    header.mesh.quaternion.copy(HEADER_TURN);
    header.mesh.scale.setScalar(1);
    if (hunt.mode) hunt.exit();
    huntPanel.root.position.copy(HUNT_HOME);
    huntPanel.root.scale.setScalar(1);
    graph.sortMode = 'hubs';
    graph.paintSort();
    graph.hidden.clear();
    graph.extra.clear();
    graph.pinned.clear();
    if (graph.source) graph.setGraph(graph.source);
    nodeMenu.close();
    alignToViewer();
    if (save) clearLayout();
  }
  /** Reset: the saved default layout when there is one, otherwise the original layout. */
  function resetLayout(original = false) {
    if (defaultLayout && !original) {
      applyLayout(defaultLayout.layout);
      state.message = 'Layout reset to your saved default';
    } else {
      factoryLayout();
      state.message = original && defaultLayout ? 'Original layout (your saved default is kept: Reset brings it back)' : 'Layout reset';
    }
    refreshHeader();
  }
  async function saveDefaultLayout() {
    const layout = layoutSnapshot();
    try {
      defaultLayout = (await api.saveLayout(layout)).default;
      persistLayout();
      feedback('Layout saved as the default · Reset brings it back', 1.4);
    } catch (error) {
      feedback(`Could not save the layout: ${error.message}`, 2);
    }
    refreshMenu();
  }
  async function forgetDefaultLayout() {
    try { await api.clearLayout(); defaultLayout = null; feedback('Saved default layout removed · Reset goes back to the original', 1.6); }
    catch (error) { feedback(`Could not remove the saved layout: ${error.message}`, 2); }
    refreshMenu();
  }
  async function loadDefaultLayout(applyIfEmpty) {
    try { defaultLayout = (await api.layout()).default; } catch (error) { console.warn('Default layout unavailable:', error.message); return; }
    // A headset with no layout of its own starts from the saved default.
    if (defaultLayout && applyIfEmpty) { applyLayout(defaultLayout.layout); state.message = 'Started from your saved default layout'; refreshHeader(); }
    refreshMenu();
  }

  function changePage(delta) {
    if (wall.setPage(wall.page + delta)) refreshHeader();
  }

  // ---- Mixed reality view panel -------------------------------------------------------------
  const viewerCamera = () => (renderer.xr.isPresenting ? renderer.xr.getCamera() : camera);
  let viewFollowsCamera = false; // desktop: the panel stays in front of the camera

  const systemMotion=matchMedia('(prefers-reduced-motion: reduce)');
  mr.systemReduce=systemMotion.matches;
  systemMotion.addEventListener('change',()=>{ mr.systemReduce=systemMotion.matches; refreshView(); });
  function refreshView() {
    view.setState({...mr.state,reduceMotion:mr.reducedMotion(),motionChoice:mr.settings.reduceMotion,systemMotion:systemMotion.matches,aiLabel:aiProvider()?.label,aiContext:ai.context,floor:floorPads.enabled,dials:dials.on});
    refreshMenu();
  }

  /** Show the view panel about 0.55 m in front of the viewer, its top at eye level, world-locked. */
  function openView(open = !view.root.visible) {
    view.root.visible = open;
    if (!open) mr.placing = false;
    viewFollowsCamera = open && !renderer.xr.isPresenting;
    if (open && renderer.xr.isPresenting) {
      const xrCamera = renderer.xr.getCamera();
      const spot = new THREE.Vector3(0.15, 0.05, -0.55).applyMatrix4(xrCamera.matrixWorld);
      view.placeAt(spot, xrCamera.getWorldPosition(new THREE.Vector3()));
    }
    refreshView();
  }

  function runView(action) {
    if (action === 'close') { openView(false); return; }
    if (action === 'ai:provider' || action === 'ai:context') { aiSetting(action); refreshView(); return; }
    if (action === 'floor') { setFloorAreas(!floorPads.enabled); return; }
    if (action === 'dials') { setDials(!dials.on); return; }
    mr.run(action, viewerCamera());
    if (action === "audio") tickSound(mr.settings.audio);
    if (action === "ring" || action === "recenter") ring.anchor(viewerCamera());
    if (action === 'text' || action === 'font') { applyReadability(); state.message = action === 'text' ? `Text size ${Math.round(mr.settings.textScale * 100)}%` : `Font: ${mr.settings.font}`; refreshHeader(); }
    if (action.startsWith('preset') || action === 'recenter') alignToViewer();
    if (action.startsWith('preset') || action === 'recenter') {
      state.message = action === 'recenter' ? 'Room recentred in front of you' : `Layout: ${mr.settings.preset}`;
      refreshHeader();
    }
    refreshView();
  }

  function runMenu(action) {
    if (action === 'xr:exit') {
      // Back to the browser page; the onEnd handler closes the remote desktop and resets the view.
      const session = renderer.xr.getSession();
      menu.root.visible = false;
      if (session) session.end().catch(() => {});
      return;
    }
    if (action === 'guide:skip') { guide.skip(); feedback('Guide skipped'); return; }
    if (action === 'menu:advanced' || action === 'menu:basic') { menu.showPage(action === 'menu:advanced' ? 'advanced' : 'basic'); refreshMenu(); return; }
    if (!featureGate.allows(action)) return feedback('Not available on this gateway');
    if (action === 'desktop') {
      desktopMenu = false; menu.root.visible = false; view.root.visible = false;
      if (desktop.opened) { desktop.close(); return; } // the same button closes it
      if (renderer.xr.isPresenting) remote.open(viewerCamera());
      else desktop.open();
      return;
    }
    if (action === 'view') { desktopMenu = false; menu.root.visible = false; openView(); return; }
    if (action === 'keyboard') { desktopMenu = false; menu.root.visible = false; openKeyboard(); return; }
    if (action === 'alerts:toggle') { setAlertsHidden(!alertsHidden); return; }
    if (action === 'perf:toggle') { feedback(perfHud.toggle() ? 'Performance readout on' : 'Performance readout off'); refreshMenu(); return; }
    if (action === 'cases') { desktopMenu = false; menu.root.visible = false; if (!hunt.mode) hunt.enter(); hunt.listCases(); return; }
    if (action === 'voice:toggle') { toggleVoice(); refreshMenu(); return; }
    if (action === 'shell') { desktopMenu = false; menu.root.visible = false; if (shellPanel.opened) shellPanel.close(); else shellPanel.open(viewerCamera()); return; }
    if (action === 'hunt') { desktopMenu = false; menu.root.visible = false; hunt.toggle(); return; }
    if (action === 'ai') { desktopMenu = false; menu.root.visible = false; openAi(!aiPanel.opened); return; }
    if (action === 'constellation') { desktopMenu = false; menu.root.visible = false; toggleConstellation(); return; }
    if (action === 'dials:toggle') { setDials(!dials.on); return; }
    if (action === 'floor:toggle') { setFloorAreas(!floorPads.enabled); return; }
    if (action === 'layout:save') { saveDefaultLayout(); return; }
    if (action === 'layout:original') { desktopMenu = false; menu.root.visible = false; resetLayout(true); return; }
    if (action.startsWith('severity:')) { state.severity = action.split(':')[1]; refreshWall(); }
    else if (action === 'closed:toggle') { state.hideClosed = !state.hideClosed; refreshWall(); }
    else if (action === 'undo') undo();
    else if (action === 'reset') resetLayout();
    else if (action === 'page:prev') changePage(-1);
    else if (action === 'page:next') changePage(1);
  }

  // ---- Gestures: one code path for hands, controllers, and the mouse -------------------------
  const pickList=[];
  const headerTargets={get targets(){return [header.mesh,...sourceTabs.targets];}}; // the tab bar is rebuilt when sources change
  const aiTargets={get targets(){return aiPanel.opened?aiPanel.targets:[];}};
  const pickGroups=[view,menu,choiceMenu,nodeMenu,nodeInfo,pins,handles,keyboard,remote,shellPanel,huntPanel,huntResults,huntRelated,huntWorkflow,aiTargets,timeline,wall,graph,detail,headerTargets,floorPads];
  const targets=()=>{
    if (desktop.opened && !desktop.spatial) return []; // the desktop browser shows its own dialog
    if (view.root.visible) return view.targets;
    pickList.length=0;
    for(const group of pickGroups)pickList.push(...group.targets);
    return pickList;
  };
  let grabbedKind = null;

  // Gesture feedback: a toast in front of the analyst plus a tick, so a recognised gesture is obvious.
  const toast = new Toast(scene);
  const perfHud = new PerfHud(scene); // menu → Performance
  // Voice (menu → Voice): fixed phrases only (voice-commands.js); off until the analyst turns it on.
  const voice = createVoice({
    onCommand: (command) => runVoice(command),
    onQuestion: (question) => { openAi(true); askAi(question); },
    onState: (on, why) => { if (why) feedback(why); refreshMenu(); },
  });
  const voiceOn = () => voice.on;
  const voiceAvailable = () => voice.available;
  function toggleVoice() {
    if (!featureGate.allows('voice:toggle')) return feedback('Voice is off in the V1 profile (the browser sends audio to its vendor)');
    if (!voice.available) return feedback('Voice is not available in this browser');
    feedback(voice.toggle() ? '🎙 Listening: say "back", "hunt mode", "timeline"…' : 'Voice off', 2.2);
  }
  // ---- AI assistant (0.9.2) ----------------------------------------------------------------
  /** The alerts the AI may see when the analyst chose "alert + case": the investigation, else the selected alert. */
  const aiAlertIds = () => (hunt.mode && hunt.focus?.length ? hunt.focus.map((alert) => alert.id) : detail.alert ? [detail.alert.id] : []).slice(0, 8);
  function aiStatus() {
    const provider = aiProvider();
    if (!provider) return 'No AI provider configured on the gateway (see docs/AI.md)';
    const ids = aiAlertIds();
    if (!ai.alertContext) return `${provider.label} · ${provider.model} · shares the question only (alert sharing is off on the gateway)`;
    const shares = ai.context === 'case' ? (ids.length ? `shares ${ids.length} alert${ids.length > 1 ? 's' : ''} (masked)` : 'shares the question only (no alert open)') : 'shares the question only';
    return `${provider.label} · ${provider.model} · ${shares}`;
  }
  async function loadAi() {
    try { Object.assign(ai, await api.ai()); } catch { ai.providers = []; }
    aiPanel.set({ status: aiStatus() });
    refreshView();
  }
  function aiSetting(action) {
    if (action === 'ai:provider' && ai.providers.length) {
      const i = ai.providers.indexOf(aiProvider());
      ai.provider = ai.providers[(i + 1) % ai.providers.length].id;
      writePref('siemxr.ai.provider', ai.provider);
      feedback(`AI: ${aiProvider().label} (${aiProvider().model})`);
    }
    if (action === 'ai:context' && !ai.alertContext) {
      ai.context = 'question';
      feedback('The gateway owner keeps alert data away from the AI: only your question is sent');
    } else if (action === 'ai:context') {
      ai.context = ai.context === 'case' ? 'question' : 'case';
      writePref('siemxr.ai.context', ai.context);
      feedback(ai.context === 'case' ? 'AI sees the question and the open alert or case (users masked)' : 'AI sees only your question');
    }
    aiPanel.set({ status: aiStatus() });
  }
  function openAi(open = true) {
    if (open && !featureGate.allows('ai')) return feedback('No AI assistant on this gateway');
    if (open && !aiPanel.opened && !aiPanel.placed) {
      const camera = viewerCamera();
      const spot = new THREE.Vector3(0.32, -0.05, -0.75).applyMatrix4(camera.matrixWorld);
      aiPanel.root.position.copy(aiPanel.root.parent.worldToLocal(spot));
      faceViewer(aiPanel.root, camera);
    }
    aiPanel.root.visible = open;
    if (open) { typingTarget = 'ai'; aiPanel.set({ status: aiStatus() }); }
    else if (keyboard.target === keyTargets.ai) keyboard.toggle(keyTargets.ai, viewerCamera());
  }
  async function askAi(question = aiPanel.draft) {
    const text = String(question || '').trim();
    if (!text || aiPanel.busy) return;
    if (!aiProvider()) { aiPanel.set({ answer: 'No AI provider is configured on the gateway. The owner adds an API key to .env (see docs/AI.md).' }); return; }
    aiPanel.set({ busy: true, question: text, draft: '', answer: '', status: aiStatus() });
    try {
      const shareAlerts = ai.alertContext && ai.context === 'case';
      const reply = await api.askAi({ provider: aiProvider().id, question: text, context: shareAlerts ? 'case' : 'question', alertIds: shareAlerts ? aiAlertIds() : [] });
      aiPanel.set({ busy: false, answer: reply.text + (reply.truncated ? '\n\n(answer cut at the length limit)' : ''), status: `${reply.label} · ${reply.model} · ${reply.shared === 'case' ? 'alert data shared (masked)' : 'question only'}` });
    } catch (error) {
      aiPanel.set({ busy: false, answer: `Could not get an answer: ${error.message || 'request failed'}` });
    }
  }
  aiPanel.on = {
    voice: async () => {
      if (!voice.available) return feedback('Voice is not available in this browser');
      aiPanel.set({ listening: true });
      const text = await voice.dictate();
      aiPanel.set({ listening: false });
      if (text) askAi(text); else feedback('No question heard');
    },
    type: () => { typingTarget = 'ai'; if (keyboard.target !== keyTargets.ai) keyboard.toggle(keyTargets.ai, viewerCamera()); },
    send: () => askAi(),
    close: () => openAi(false),
  };

  /** Constellation 360 (0.9.2): spread the graph's indicators around you, or bring them back. */
  // While it is on, the wall, the detail panel and the hunt panel step aside (the header and its
  // source tabs stay, so the constellation can be switched to another SIEM).
  let beforeConstellation = null;
  function toggleConstellation(on = !graph.sphere) {
    nodeMenu.close();
    graph.setSphere(on, viewerCamera());
    const aside = [wall.group, detail.root, huntPanel.root];
    if (on && !beforeConstellation) { beforeConstellation = aside.map((object) => object.visible); for (const object of aside) object.visible = false; links.clear(); }
    else if (!on && beforeConstellation) { aside.forEach((object, i) => { object.visible = beforeConstellation[i]; }); beforeConstellation = null; }
    tickSound(mr.settings.audio);
    feedback(on ? '◎ Constellation 360 · look around; tap a node to inspect it' : 'Back to the graph', 2.2);
  }

  function runVoice(command) {
    const say = (text) => feedback(`🎙 ${text}`);
    if (command === 'back' || command === 'forward') return navigate(command);
    if (command === 'hunt') { if (!hunt.mode) hunt.enter(); return say('Hunt mode'); }
    if (command === 'exit-hunt') { if (hunt.mode) hunt.exit(); return say('Left Hunt mode'); }
    if (command === 'recenter') { runView('recenter'); return say('Recentered'); }
    if (command === 'hide-alerts' || command === 'show-alerts') return setAlertsHidden(command === 'hide-alerts');
    if (command === 'keyboard') return openKeyboard();
    if (command === 'timeline') { if (!hunt.caseId) return say('Open a case first'); timeline.show(!timeline.opened); return say('Timeline'); }
    if (command === 'cases') { if (!hunt.mode) hunt.enter(); return hunt.listCases(); }
    if (command === 'report') return hunt.saveReport();
    if (command === 'performance') { perfHud.toggle(); refreshMenu(); return say('Performance readout'); }
    if (command === 'close') { choiceMenu.close(); nodeMenu.close(); if (view.root.visible) openView(false); menu.root.visible = false; return say('Closed'); }
    if (command === 'undo') { undo(); return say('Undo'); }
    if (command === 'stop-voice') { voice.stop(); return say('Voice off'); }
    if (command === 'constellation') return toggleConstellation(true);
    if (command === 'graph') return toggleConstellation(false);
    if (command.startsWith('source:')) { setSource(command.slice(7)); return say(state.message); }
  }
  let zoomName = 'window';
  function feedback(text, seconds, header = true) {
    toast.show(text, performance.now() / 1000, seconds);
    if (!header) return; // zoom updates every frame; the header canvas is redrawn only for one-off gestures
    state.message = text;
    refreshHeader();
  }

  function navigate(command) {
    let did = '';
    if (command === 'back') {
      if (view.root.visible) { openView(false); did = 'closed the view panel'; }
      else if (choiceMenu.opened) { choiceMenu.close(); did = 'closed the menu'; }
      else if (nodeMenu.opened) { nodeMenu.close(); did = 'closed the hunt menu'; }
      else if (hunt.canBack) { hunt.back(); did = 'previous hunt view'; }
      else if (wall.setPage(wall.page - 1)) did = `alert page ${wall.page + 1}`;
      feedback(did ? `◀ Back · ${did}` : '◀ Back · nothing to go back to');
    } else {
      feedback(wall.setPage(wall.page + 1) ? `Forward ▶ · alert page ${wall.page + 1}` : 'Forward ▶ · last page');
    }
    tickSound(true);
  }
  // The window used last: two free pinches scale it (the graph until something else is used).
  let activeRoot = null;
  const rootForKind = { panel: () => detail.root, status: () => detail.root, investigate: () => detail.root, header: () => header.mesh, source: () => header.mesh, hunt: () => huntPanel.root, remote: () => remote.root,
    shell: () => shellPanel.root, keyboard: () => keyboard.root, node: () => graph.root, graphHandle: () => graph.root, timeline: () => timeline.root };
  let lastEmptyTap = 0;
  function activate(object,uv) {
    if (object) { const root = object.userData.panel && object.userData.panel !== huntPanel ? object.userData.panel.root : rootForKind[object.userData.kind]?.(); if (root) activeRoot = root; }
    if (object?.userData.kind === 'remote') { typingTarget = 'remote'; remote.tap(uv); return; }
    if (object?.userData.kind === 'shell') typingTarget = 'shell';
    if (object?.userData.kind === 'hunt') typingTarget = 'lookup';
    if (object?.userData.kind === 'aipanel') typingTarget = 'ai';
    if (['shell', 'keyboard', 'nodemenu', 'choicemenu', 'timeline', 'aipanel'].includes(object?.userData.kind)) { object.userData.panel.tap(uv); return; }
    if (object?.userData.kind === 'graphButton') {
      if (object.userData.action === 'sort') {
        nodeMenu.close();
        choiceMenu.open('ARRANGE THE GRAPH', SORT_MODES.map((mode) => ({ id: mode.id, label: mode.label, sub: mode.hint, active: mode.id === graph.sortMode })), object, viewerCamera(), (id) => {
          const label = graph.setSort(id); persistLayout(); state.message = `Graph arranged: ${label}`; refreshHeader();
        });
      }
      else if (object.userData.action === 'sphere') toggleConstellation();
      else if (object.userData.action === 'legend') {
        // The legend is the filter: only that kind from this context; the same kind again shows all.
        const kind = toggleKind(graph.kindFilter, object.userData.iconKind);
        const shown = graph.setKindFilter(kind);
        const label = legendLabel(kind);
        state.message = !kind ? 'Graph: every indicator' : shown ? `Graph: only ${label} (${shown}) · tap ${label} again for all` : `No ${label} in this graph · tap ${label} again for all`;
        refreshHeader();
      }
      else hunt.addView();
      return;
    }
    if (object?.userData.kind === 'hunt') { tickSound(mr.settings.audio); if (object.userData.panel === huntPanel) hunt.arm(); object.userData.panel.tap(uv); return; }
    if (object?.userData.kind === 'pin') { const name = object.userData.window; setPinned(name, !pins.isPinned(name)); persistLayout(); state.message = `${name} ${pins.isPinned(name) ? 'pinned in place' : 'unpinned'}`; refreshHeader(); return; }
    // While placing the wall on a real surface, any tap places it (or waits for a surface).
    if (mr.placing && object?.userData.kind !== 'view') {
      if (mr.confirmPlace(viewerCamera()) && !mr.placing) { alignToViewer(); state.message = 'Wall placed on the surface'; refreshHeader(); }
      refreshView();
      return;
    }
    if (!object && view.root.visible) return;
    if (!object) {
      // A double pinch on empty space recentres the room; a single one clears the selection.
      const now = performance.now();
      if (now - lastEmptyTap < 400) { lastEmptyTap = 0; runView('recenter'); return; }
      lastEmptyTap = now;
      if (!hunt.mode) clearSelection();
      return;
    }
    const { kind } = object.userData;
    if (['menu','view','status'].includes(kind) && object.userData.action!=='audio') tickSound(mr.settings.audio);
    if (kind === 'source') { tickSound(mr.settings.audio); setSource(object.userData.source); }
    else if (kind === 'alert') selectAlert(object.userData.alert);
    else if (kind === 'node') selectNode(object.userData.node);
    else if (kind === 'status') decideStatus(detail.alert, object.userData.status, object);
    else if (kind === 'investigate') { if (detail.alert) hunt.investigate(detail.alert); }
    else if (kind === 'relatedAlert') chooseRelated(object.userData.alerts, object, `OTHER ALERTS WITH ${object.userData.nodeId.slice(object.userData.nodeId.indexOf(':') + 1)}`);
    else if (kind === 'panel' && !detail.alert) { const queued = detail.queueAt(uv); if (queued) selectAlert(queued); }
    else if (kind === 'menu') runMenu(object.userData.action);
    else if (kind === 'view') runView(object.userData.action);
    else if (kind === 'header') filterFromHeader(header.levelAt(uv));
  }

  /** A tap on CRITICAL or HIGH in the header shows only that level and above; the same tap again shows all. */
  function filterFromHeader(level) {
    if (!level) return;
    const floor = level === 'critical' || level === 'high' ? level : 'all';
    state.severity = state.severity === floor ? 'all' : floor;
    tickSound(mr.settings.audio);
    refreshWall();
    state.message = state.severity === 'all' ? 'Showing every severity' : `Showing ${state.severity === 'critical' ? 'critical only' : 'high and critical'} · tap ${level.toUpperCase()} again for all`;
    refreshHeader();
  }

  // 0.9.0: pinch grabs. A hand pinching right at a card, node, title bar or window holds it
  // directly (near grab); a pinch held still on a window's content picks up that window.
  const WINDOW_GRAB_KIND = { ai: 'aiPanel', remote: 'remote', shell: 'shellPanel', keyboard: 'keyboardPanel', graph: 'graph', detail: 'panel', header: 'header', timeline: 'timelinePanel' };
  const WINDOW_LABEL = { ai: 'AI assistant', graph: 'graph', detail: 'alert details', header: 'header', remote: 'remote desktop', hunt: 'hunt console', results: 'hunt results', related: 'investigation', shell: 'shell', keyboard: 'keyboard', timeline: 'timeline' };
  // Content that keeps its own press: typing, menus that follow the hand, pins and handles.
  const NO_WINDOW_GRAB = new Set(['keyboard', 'remote', 'menu', 'view', 'choicemenu', 'nodemenu', 'pin', 'resize', 'alert', 'node', 'floorpad']);
  function windowGrab(object) {
    if (!object || NO_WINDOW_GRAB.has(object.userData.kind)) return null;
    const root = rootOfObject(object);
    const name = root && Object.keys(windowRoots).find((key) => windowRoots[key] === root);
    if (!name || !shown(root) || pins.isPinned(name)) return null;
    return { root, kind: WINDOW_GRAB_KIND[name] || 'huntPanel', face: name === 'graph' ? 'yaw' : 'camera', label: WINDOW_LABEL[name] || name };
  }
  const NEAR_GRAB = 0.05; // metres from the pinch to an object's bounds
  const nearBox = new THREE.Box3();
  function nearGrab(pointer, point) {
    let best = null;
    for (const object of targets()) {
      if (!object.visible || !shown(object)) continue;
      const own = gestures.grabFor(object);
      const grab = own || windowGrab(object);
      if (!grab) continue;
      const distance = nearBox.setFromObject(object).distanceToPoint(point) - (own ? 0.01 : 0); // a card or bar wins over the window behind it
      if (distance <= NEAR_GRAB && (!best || distance < best.distance)) best = { object, grab, distance };
    }
    return best;
  }

  const gestures = new Gestures({
    camera,
    targets,
    graphRoot: graph.root,
    nearGrab: (pointer, point) => (pointer.isHand ? nearGrab(pointer, point) : null),
    holdGrab: (object) => windowGrab(object),
    grabFor(object) {
      const { kind } = object.userData;
      if (kind === 'alert') return { root: object, kind, face: 'camera' };
      // A node moves on its own (and stays pinned); the title bar moves the whole graph.
      if (kind === 'node') return { root: object, kind: 'node', drag: (world) => graph.moveNode(object.userData.id, world) };
      // Pinned windows stay put: no grab until they are unpinned.
      if (kind === 'graphHandle') return pins.isPinned('graph') ? null : { root: graph.root, kind: 'graph', face: 'yaw' }; // faces you, upright to the floor
      if (kind === 'panel') return pins.isPinned('detail') ? null : { root: detail.root, kind: 'panel', face: 'camera' };
      if (kind === 'header') return pins.isPinned('header') ? null : { root: header.mesh, kind: 'header', face: 'camera' };
      if (kind === 'remoteBar') return pins.isPinned('remote') ? null : { root: remote.root, kind: 'remote', face: 'camera' };
      if (kind === 'keyboardBar') return pins.isPinned('keyboard') ? null : { root: keyboard.root, kind: 'keyboardPanel', face: 'camera' };
      if (kind === 'shellBar') return pins.isPinned('shell') ? null : { root: shellPanel.root, kind: 'shellPanel', face: 'camera' };
      if (kind === 'huntBar') return pins.isPinned(object.userData.window) ? null : { root: windowRoots[object.userData.window] || (object.userData.window === 'nodeinfo' ? nodeInfo.root : null), kind: 'huntPanel', face: 'camera' };
      if (kind === 'timelineBar') return pins.isPinned('timeline') ? null : { root: timeline.root, kind: 'timelinePanel', face: 'camera' };
      if (kind === 'aiBar') return { root: aiPanel.root, kind: 'aiPanel', face: 'camera' };
      if (kind === 'resize') return resizeGrab(object.userData.root);
      if (kind === 'floorpad') return floorGrab(object);
      return null;
    },
    on: {
      press(object,down) {if(object) object.userData.pressed=down;},
      tap: activate,
      grab(grab) {
        grabbedKind = grab.kind;
        if (grab.label) feedback(`Moving ${grab.label} · release to place`, 0.9, false);
        if (grab.kind === 'graph') nodeMenu.close(); // the menu belongs where the node was
        if (grab.kind === 'alert') {
          grab.root.userData.tween?.cancel();
          grab.root.userData.grabbed = true;
          throwHints.attach(grab.root); // what each throw direction does, around the card
        }
      },
      drop(grab) {
        grabbedKind = null;
        floorPads.active = null;
        throwHints.detach();
        if (grab.kind === 'alert') {
          grab.root.userData.grabbed = false;
          wall.pin(grab.root);
        } else {
          if (grab.kind === 'remote') remote.placed = true;
          if (grab.kind === 'shellPanel') shellPanel.placed = true;
          if (grab.kind === 'keyboardPanel') keyboard.placed = true;
          if (grab.kind === 'aiPanel') aiPanel.placed = true;
          persistLayout();
        }
      },
      fling(grab, status, velocity) {
        grabbedKind = null;
        throwHints.detach();
        const mesh = grab.root;
        mesh.userData.grabbed = false;
        wall.pins.delete(mesh.userData.id);
        const alert = mesh.userData.alert;
        // A throw is the same decision as the buttons: Close… and Escalate… ask the verdict and
        // reason (or "later") beside the card once it is back; Take it is immediate.
        wall.flyOff(mesh, velocity, () => decideStatus(alert, status, mesh));
      },
      page: changePage,
      heldStill(grab) { if (grab.kind === 'node') feedback('Hold and move the hand to drag the node · a quick pinch opens its hunt options', 1.4, false); },
      zoomStart(target) { zoomName = Object.keys(windowRoots).find((key) => windowRoots[key] === target) || 'window'; },
      zoom(target, scale) { feedback(`Zoom ${Math.round(scale * 100)} % · ${zoomName}`, 0.6, false); },
      transformEnd: persistLayout,
    },
  });
  // Two-hand zoom: the window either pinch landed on, else the window used last. Pinned windows keep their size.
  const rootOfObject = (object) => (object ? (object.userData.panel && object.userData.panel !== huntPanel ? object.userData.panel.root : rootForKind[object.userData.kind]?.()) : null);
  gestures.zoomTarget = (...objects) => {
    const free = (root) => {
      if (!root || !shown(root)) return null;
      const name = Object.keys(windowRoots).find((key) => windowRoots[key] === root);
      return name && pins.isPinned(name) ? null : root;
    };
    for (const object of objects) { const root = free(rootOfObject(object)); if (root) return (activeRoot = root); }
    return free(activeRoot);
  };

  /** Dragging a corner handle scales its window by how far the handle is from the centre. */
  function resizeGrab(root) {
    const centre = new THREE.Vector3();
    let startScale = null, startDistance = 1;
    return {
      root, kind: 'resize',
      drag(world, point, press) {
        if (startScale === null) {
          root.getWorldPosition(centre);
          startScale = root.scale.x;
          startDistance = press.start.distanceTo(centre);
        }
        root.scale.setScalar(resizeScale(startScale, startDistance, point.distanceTo(centre)));
      },
    };
  }

  /**
   * Dragging a floor area slides its window across the room: the window goes where the ray meets
   * the floor (plus the offset from where the drag started), at the same height, and keeps facing
   * you. Level or upward rays stop at FLOOR.far metres.
   */
  function floorGrab(pad) {
    const name = pad.userData.window, root = pad.userData.root;
    const at = new THREE.Vector3(), eye = new THREE.Vector3();
    let offset = null;
    return {
      root, kind: WINDOW_GRAB_KIND[name] || 'huntPanel', face: name === 'graph' ? 'yaw' : 'camera', label: `${WINDOW_LABEL[name] || name} (floor area)`,
      drag(world, point, press) {
        root.getWorldPosition(at);
        if (!offset) offset = { x: at.x - press.start.x, z: at.z - press.start.z }; // press.start is where the ray met the area
        floorPads.active = pad;
        const { origin, direction } = gestures.raycaster.ray;
        const hit = floorPoint(origin, direction, press.start.y);
        viewerCamera().getWorldPosition(eye);
        const spot = clampAround({ x: hit.x + offset.x, y: at.y, z: hit.z + offset.z }, eye, FLOOR.near, FLOOR.far);
        at.set(spot.x, at.y, spot.z);
        root.position.copy(root.parent ? root.parent.worldToLocal(at) : at);
      },
    };
  }

  function hover(object) {
    const kind = object?.userData.kind;
    floorPads.setHover(kind === 'floorpad' ? object : null);
    handles.setHover(kind === 'resize' ? object : null);
    pins.setHover(kind === 'pin' ? object : null);
    wall.setHover(kind === 'alert' ? object : null);
    graph.setHover(kind === 'node' ? object : null);
    detail.setHover(kind === 'status' || kind === 'investigate' || kind === 'panel' ? object : null);
    menu.setHover(kind === 'menu' ? object : null);
    sourceTabs.setHover(kind === 'source' ? object : null);
    view.setHover(kind === 'view' ? object : null);
  }

  // ---- Wrist dials (0.9.3): combined hand gestures instead of pointing (dial.js) -------------
  // Right wrist turns move the focus like a rotary selector; left wrist turns open or close the
  // focused item's menu; a quick fist clicks; a right fist held on the focus holds that item, and
  // the hands' distance (or a left wrist turn) brings it closer or sends it away.
  const wristRings = new WristRings(scene);
  const focusMarker = new FocusMarker(scene);
  // What the dial can focus: items with a tap of their own, and the buttons drawn on open menus.
  const FOCUS_KINDS = new Set(['alert', 'node', 'source', 'menu', 'view', 'status', 'investigate', 'graphButton', 'relatedAlert']);
  const focusKey = (entry) => (entry ? `${entry.object.uuid}:${entry.index ?? ''}` : '');
  const regionEntries = (panel) => (panel.regions || []).map((region, index) => ({ object: panel.mesh, region, index, canvas: panel.canvas })).filter((entry) => !entry.region.disabled);
  const focusView = new THREE.Vector3(), focusEye = new THREE.Matrix4();
  // 0.9.4: the right wrist moves inside one window at a time (the one you look at).
  const FOCUS_GROUP = { alert: 'alerts', node: 'graph', graphButton: 'graph', source: 'sources', status: 'details', investigate: 'details', relatedAlert: 'details', menu: 'menu', view: 'view' };
  const GAZE_GROUP = { ...FOCUS_GROUP, panel: 'details', header: 'sources', graphHandle: 'graph' };
  const gazeRay = new THREE.Raycaster(), gazeDir = new THREE.Vector3(), gazeEye = new THREE.Vector3();
  /** The window straight ahead of the eyes, as a focus group (null when the centre of view hits none). */
  function gazedGroup(pool) {
    const camera = viewerCamera();
    camera.getWorldPosition(gazeEye);
    camera.getWorldDirection(gazeDir);
    gazeRay.set(gazeEye, gazeDir);
    gazeRay.far = 8;
    for (const hit of gazeRay.intersectObjects(pool, false)) {
      if (!shown(hit.object)) continue;
      const group = GAZE_GROUP[hit.object.userData.kind];
      if (group) return group;
    }
    return null;
  }
  const GROUP_LABEL = { alerts: 'Alerts', graph: 'Graph', sources: 'Sources', details: 'Details', menu: 'Menu', view: 'View', options: 'Options' };
  /** Everything the dial could focus right now, each with its window (`group`) and view-space x, y. */
  function focusEntries() {
    // An open menu owns the dial until it closes (left wrist counter-clockwise or a left fist click).
    if (choiceMenu.opened) return regionEntries(choiceMenu).map((entry) => ({ ...entry, group: 'options' }));
    if (nodeMenu.opened) return regionEntries(nodeMenu).map((entry) => ({ ...entry, group: 'options' }));
    const pool = view.root.visible ? view.targets : menu.root.visible ? menu.targets : targets();
    const camera = viewerCamera();
    focusEye.copy(camera.matrixWorld).invert();
    const items = [];
    for (const object of pool) {
      if (!FOCUS_KINDS.has(object.userData.kind) || object.userData.disabled || !object.visible || !shown(object)) continue;
      object.getWorldPosition(focusView).applyMatrix4(focusEye); // camera space: -z ahead
      if (focusView.z > -0.1) continue;
      const x = focusView.x / -focusView.z, y = focusView.y / -focusView.z;
      if (Math.hypot(x, y) > 1.4) continue; // about 55 degrees around where you look
      items.push({ object, x, y, group: FOCUS_GROUP[object.userData.kind] || 'other' });
    }
    return readingOrder(items);
  }
  /** The items of the window the right wrist moves in: { group, list } (list in reading order). */
  function focusScope() {
    const all = focusEntries();
    if (all.some((entry) => entry.region)) return { group: 'options', list: all };
    const pool = view.root.visible ? view.targets : menu.root.visible ? menu.targets : targets();
    const group = chooseScope(all, dials.focus?.group, gazedGroup(pool));
    return { group, list: all.filter((entry) => entry.group === group) };
  }
  function setFocus(entry) {
    dials.focus = entry;
    if (entry) tickSound(mr.settings.audio);
  }
  function dialStep(steps) {
    const { group, list } = focusScope();
    if (!list.length) { setFocus(null); dials.scope = null; feedback('Wrist dials · nothing to select here', 0.8, false); return; }
    let index = list.findIndex((entry) => focusKey(entry) === focusKey(dials.focus));
    const switched = Boolean(dials.focus) && dials.focus.group !== group;
    if (index < 0 && group !== 'options') {
      // A new window (nothing focused yet, or you looked at another one): start at the item nearest to where you look.
      let best = 0;
      list.forEach((entry, i) => { if (Math.hypot(entry.x, entry.y) < Math.hypot(list[best].x, list[best].y)) best = i; });
      index = best; steps = 0;
    }
    const next = stepIndex(index, steps, list.length);
    setFocus(list[next]);
    dials.scope = { label: GROUP_LABEL[group] || group, index: next + 1, count: list.length };
    if (switched || index < 0) feedback(`${dials.scope.label} · ${list.length} item${list.length === 1 ? '' : 's'}`, 0.8, false);
  }
  const focusUv = (entry) => (entry?.region ? { x: (entry.region.x + entry.region.w / 2) / entry.canvas.width, y: 1 - (entry.region.y + entry.region.h / 2) / entry.canvas.height } : undefined);
  function dialClick() {
    if (!dials.focus || !shown(dials.focus.object)) return feedback('Wrist dials · turn the right wrist to choose an item first', 1, false);
    const { object } = dials.focus;
    activate(object, focusUv(dials.focus));
    if (!shown(object) || dials.focus?.region) dials.focus = null; // the menu closed or changed: pick again
  }
  function dialMenu(direction) {
    if (direction < 0) { // close what is open, innermost first
      if (choiceMenu.opened) choiceMenu.close();
      else if (nodeMenu.opened) nodeMenu.close();
      else if (view.root.visible) openView(false);
      else if (!hunt.mode) clearSelection();
      dials.focus = null;
      return feedback('◀ Closed', 0.6, false);
    }
    const object = dials.focus?.object;
    if (!object || dials.focus.region) return feedback('Wrist dials · choose an item with the right wrist first', 1, false);
    const { kind } = object.userData;
    if (kind === 'node') openNodeMenu(object.userData.node);
    else if (kind === 'alert') { selectAlert(object.userData.alert); dials.focus = null; }
    else activate(object, undefined);
    if (nodeMenu.opened || choiceMenu.opened) { dials.focus = null; dialStep(1); } // focus the first option
  }
  const holdEye = new THREE.Vector3(), holdAt = new THREE.Vector3();
  function dialHoldStart() {
    const object = dials.focus?.object;
    if (!object || dials.focus.region) return feedback('Wrist dials · nothing focused to hold', 0.8, false);
    const grab = gestures.grabFor(object) || windowGrab(object);
    if (!grab) return feedback('This item stays in place (pinned or not movable)', 1, false);
    viewerCamera().getWorldPosition(holdEye);
    grab.root.getWorldPosition(holdAt);
    const right = hands.states.find((h) => h.active && h.handedness === 'right'), left = hands.states.find((h) => h.active && h.handedness === 'left');
    dials.hold = { grab, eye: holdEye.clone(), dir: holdAt.clone().sub(holdEye).normalize(), start: holdAt.distanceTo(holdEye), separation: right && left ? right.wrist.distanceTo(left.wrist) : null, turn: 0 };
    gestures.on.grab(grab);
    feedback(`Holding ${grab.label || object.userData.kind} · hands together: closer, apart: farther`, 1.2, false);
  }
  function dialHoldUpdate(leftTwist) {
    const hold = dials.hold;
    const right = hands.states.find((h) => h.active && h.handedness === 'right'), left = hands.states.find((h) => h.active && h.handedness === 'left');
    hold.turn += leftTwist;
    const separation = right && left ? right.wrist.distanceTo(left.wrist) : null;
    if (hold.separation === null && separation !== null) hold.separation = separation; // the left hand came into view
    const distance = holdDistance(hold.start, hold.separation, separation, hold.turn);
    holdAt.copy(hold.eye).addScaledVector(hold.dir, distance);
    const { root, drag, face } = hold.grab;
    if (drag) drag(holdAt, holdAt, { start: holdAt });
    else root.position.copy(root.parent ? root.parent.worldToLocal(holdAt.clone()) : holdAt);
    if (!drag) { if (face === 'yaw') faceViewerLevel(root, viewerCamera()); else faceViewer(root, viewerCamera()); }
  }
  function dialHoldEnd() {
    if (!dials.hold) return;
    gestures.on.drop(dials.hold.grab);
    dials.hold = null;
  }
  function dialsUpdate(now, dt) {
    const states = hands.states;
    for (const side of ['right', 'left']) {
      const hand = states.find((h) => h.active && h.handedness === side);
      dials.events[side] = dials.trackers[side].update(now, { valid: Boolean(hand?.dialValid), roll: hand?.roll ?? 0, curl: hand?.curl ?? 0 });
    }
    const r = dials.events.right, l = dials.events.left;
    // A fist that started as a pinch: drop that press, the dial has it.
    for (const pointer of xrPointers) if (pointer.isHand && pointer.press && dials.events[pointer.handedness]?.fist) gestures.cancel(pointer);
    if (dials.hold) {
      dialHoldUpdate(l.twist);
      if (r.holdEnd) dialHoldEnd();
      return;
    }
    if (r.steps) { dialStep(r.steps); wristRings.flash('right'); }
    if (r.click) { wristRings.flash('right'); dialClick(); }
    if (r.holdStart) dialHoldStart();
    if (l.steps && !r.fist) { wristRings.flash('left'); dialMenu(l.steps); }
    if (l.click) { wristRings.flash('left'); dialMenu(-1); }
  }
  function dialInfo(side) {
    const event = dials.events[side];
    if (dials.hold) return { mode: 'hold', text: side === 'right' ? 'holding · open to drop' : 'turn: nearer / farther' };
    if (event?.fist) return { mode: 'fist', text: side === 'right' ? 'open: click · keep: hold' : 'open: back' };
    return { mode: 'idle', text: side === 'right' ? (dials.focus && dials.scope ? `⟳ ${dials.scope.label} ${dials.scope.index}/${dials.scope.count}` : '⟳ turn: choose') : '⟳ menu · ⟲ close' };
  }
  function setDials(on) {
    dials.on = on;
    writePref('siemxr.dials', on ? 'on' : 'off');
    if (!on) { dialHoldEnd(); dials.focus = null; for (const tracker of Object.values(dials.trackers)) tracker.reset(); }
    feedback(on ? 'Wrist dials on · turn the right wrist to choose, quick fist to click' : 'Wrist dials off', 1.4, false);
    refreshView();
  }
  function setFloorAreas(on) {
    floorPads.enabled = on;
    writePref('siemxr.floor', on ? 'on' : 'off');
    feedback(on ? 'Floor areas on · drag an area to move its window' : 'Floor areas off', 1.2, false);
    refreshView();
  }

  if (window.siemxrDebug) Object.assign(window.siemxrDebug, { floorPads, dials, dialStep, dialMenu, dialClick, setDials, setFloorAreas, windowRoots, gestures, throwHints, focusEntries, focusScope, look: (p, y = yaw) => { pitch = p; yaw = y; }, layoutSnapshot: () => layoutSnapshot(), saveDefaultLayout: () => saveDefaultLayout(), resetLayout: (o) => resetLayout(o), defaultLayout: () => defaultLayout, forgetDefaultLayout: () => forgetDefaultLayout() });

  // Controllers, and hands (whose pinch is a "select"), each with a glowing ray and a dot
  // where it lands.
  const desktopReticle=new TargetReticle(scene);
  const windowForHit={alert:'wall',node:'graph',graphHandle:'graph',status:'detail',panel:'detail',header:'header',source:'header'};
  const hitWindow=hit=>{const data=hit?.object.userData;const name=data?.kind==='resize'||data?.kind==='pin'||data?.kind==='floorpad'?data.window:windowForHit[data?.kind];return name==='remote'?undefined:name;};
  const pointerOpacity=hit=>hitWindow(hit)?mr.opacity(hitWindow(hit)):mr.settings.global;
  let menuAnchor = null; // the controller that opened the menu with a squeeze, if any
  const xrPointers = [0, 1].map((index) => {
    const controller = renderer.xr.getController(index);
    const ray = gradientRay();
    const origin=new THREE.Vector3();
    ray.scale.z = 3;
    ray.raycast = () => {};
    controller.add(ray);
    scene.add(controller);
    const pointer = {
      id: `xr${index}`,
      type: 'xr',
      controller,
      ray,
      reticle:new TargetReticle(scene),
      press: null,
      handedness: null,
      setRay(raycaster) {
        controller.updateMatrixWorld();
        raycaster.setFromXRController(controller);
      },
      origin: () => controller.getWorldPosition(origin),
      // Where this hand's thumb and index meet, for near grabs (null for controllers).
      pinchPoint(out) {
        if (!pointer.isHand) return null;
        const hand = hands.states.find((entry) => entry.active && entry.pinchValid && entry.handedness === pointer.handedness);
        return hand ? out.copy(hand.pinch) : null;
      },
    };
    controller.addEventListener('connected', (event) => { pointer.handedness = event.data.handedness; pointer.isHand = Boolean(event.data.hand); });
    controller.addEventListener('selectstart', () => {
      // Wrist dials: a hand closing into a fist pinches too; that press belongs to the dial, not to the ray.
      if (dials.on && pointer.isHand && hands.states.some((hand) => hand.active && hand.handedness === pointer.handedness && hand.dialValid && hand.curl >= DIAL.fistOut)) return;
      gestures.down(pointer, performance.now() / 1000);
    });
    controller.addEventListener('selectend', () => gestures.up(pointer, performance.now() / 1000));
    controller.addEventListener('squeezestart', () => {
      if (pointer.isHand) return;
      menuAnchor = menuAnchor === controller ? null : controller;
      if (menuAnchor && menu.page !== 'basic') { menu.showPage('basic'); refreshMenu(); } // opens on its first page
      menu.root.visible = Boolean(menuAnchor);
    });
    return pointer;
  });

  // Desktop preview: drag empty space to look, drag a card or panel to move it, throw a card
  // to triage it, wheel to move (over the graph: scale it; with Shift: turn it).
  const ndc = new THREE.Vector2();
  const mouse = {
    id: 'mouse',
    type: 'mouse',
    press: null,
    setRay(raycaster) { raycaster.setFromCamera(ndc, camera); },
    origin: () => camera.getWorldPosition(new THREE.Vector3()),
  };
  let yaw = 0;
  let pitch = -0.08;
  let look = null;
  // Desktop page: the view's angle follows the window's shape. The alert wall fills the width (the
  // cards were 6/69 readable on a 1366x768 laptop at a fixed 70 degrees), Hunt mode's wider arc of
  // windows gets a wider view, and the pitch keeps the wall's header just under the toolbar.
  const desktopView = { fov: 70, fovTo: 70, pitchTo: null, looked: false, wall: null };
  /** The wall as seen from the eye: half its width and the top of the header (with its tabs), in radians. */
  function wallExtent() {
    const eye = camera.getWorldPosition(new THREE.Vector3());
    const box = new THREE.Box3(), centre = new THREE.Vector3();
    let side = 0, top = -Infinity;
    for (const mesh of wall.meshes.values()) {
      if (!mesh.visible) continue;
      box.setFromObject(mesh);
      for (const x of [box.min.x, box.max.x]) for (const z of [box.min.z, box.max.z]) side = Math.max(side, Math.abs(Math.atan2(x - eye.x, -(z - eye.z))));
    }
    if (header.mesh.visible) {
      box.setFromObject(header.mesh); // the source tabs are its children
      box.getCenter(centre);
      top = Math.atan2(box.max.y - eye.y, Math.hypot(centre.x - eye.x, centre.z - eye.z));
    }
    return side ? { side, top: Number.isFinite(top) ? top : null } : null;
  }
  function fitDesktopView({ pitchToo = true } = {}) {
    if (renderer.xr.isPresenting) return;
    const deg = THREE.MathUtils.degToRad;
    // The wall's own width (it grows with the text size), with a little margin; 40 degrees before the cards load.
    const extent = hunt.mode ? null : wallExtent();
    desktopView.wall = extent;
    const across = hunt.mode ? deg(50) : THREE.MathUtils.clamp(extent ? extent.side + deg(3) : deg(40), deg(30), deg(51)); // half the width to show
    let fov = THREE.MathUtils.clamp(THREE.MathUtils.radToDeg(2 * Math.atan(Math.tan(across) / camera.aspect)), 48, 70);
    if (Math.abs(fov - desktopView.fovTo) < 1) fov = desktopView.fovTo; // a hovered card grows a little: no zoom pulse
    desktopView.fovTo = fov;
    if (!pitchToo) return;
    const half = Math.tan(deg(fov / 2));
    const toolbar = document.getElementById('toolbar')?.getBoundingClientRect().bottom || 0;
    // Hunt mode: the case bar sits under the toolbar (about 52 px).
    const top = toolbar + (hunt.mode ? 52 : 0);
    const under = 1 - (2 * top) / Math.max(1, window.innerHeight);
    if (!hunt.mode) {
      // The wall's header and its filter tabs (about 24 degrees up at the default text size): just under the toolbar.
      const headerTop = extent?.top != null ? extent.top + deg(1.5) : deg(24);
      const pitchTo = Math.max(-0.08, headerTop - Math.atan(under * half));
      if (Math.abs(pitchTo - pitch) > 0.01) desktopView.pitchTo = pitchTo;
      return;
    }
    // Hunt mode spans from the graph's buttons (about 23.5 degrees up) to the console's last row
    // (about 33.5 down): centre that span between the case bar and the bottom of the window.
    const low = deg(23.5) - Math.atan(under * half); // lowest pitch that keeps the graph's buttons in view
    const high = Math.atan(half) - deg(33.5); // highest that keeps the console's last row in view
    desktopView.pitchTo = low <= high ? (low + high) / 2 : high;
  }
  // Desktop only: turn the view toward a window that just changed outside it (search results, the
  // playbook, a menu asking for a decision, the box being typed into). The analysts had to drag
  // around to find them: in Hunt mode the windows open in an arc wider than the screen.
  function revealOnDesktop(root) { // hoisted (hunt callbacks above call it): the target lives on the function
    if (renderer.xr.isPresenting || !root?.visible) return;
    // Not while an investigation opens: its first searches and the playbook window would turn the
    // view away from the graph and the alert the analyst just chose.
    if (performance.now() < (revealOnDesktop.quietUntil || 0)) return;
    camera.updateMatrixWorld();
    const at = root.getWorldPosition(new THREE.Vector3());
    const seen = at.clone().project(camera);
    if (seen.z < 1 && Math.abs(seen.x) < 0.7 && Math.abs(seen.y) < 0.9) return;
    const eye = camera.getWorldPosition(new THREE.Vector3());
    const angle = Math.atan2(-(at.x - eye.x), -(at.z - eye.z));
    // Turn only until the window is halfway in from the screen's edge, not to the centre: what was
    // in front (the graph) stays in sight. Centring the playbook window hid the graph (P05, P09).
    const half = Math.atan(Math.tan(THREE.MathUtils.degToRad(camera.fov / 2)) * camera.aspect);
    const side = Math.atan(0.5 * Math.tan(half));
    const delta = Math.atan2(Math.sin(angle - camera.rotation.y), Math.cos(angle - camera.rotation.y));
    revealOnDesktop.to = Math.abs(delta) > side ? angle - Math.sign(delta) * side : angle;
  }
  let desktopMenu = false;
  // Room controls always open on their first page (filters, Undo): the page used last time was a
  // dead end for the analysts who had once opened More ▸.
  function toggleRoomControls() {
    desktopMenu = !desktopMenu;
    if (desktopMenu && menu.page !== 'basic') { menu.showPage('basic'); refreshMenu(); }
    menu.root.visible = desktopMenu;
  }
  let focused=null;
  const canvas = renderer.domElement;
  const setNdc = (event) => ndc.set((event.clientX / window.innerWidth) * 2 - 1, -(event.clientY / window.innerHeight) * 2 + 1);
  canvas.addEventListener('pointerdown', (event) => {
    if (renderer.xr.isPresenting) return;
    setNdc(event);
    canvas.setPointerCapture(event.pointerId);
    const press = gestures.down(mouse, event.timeStamp / 1000);
    look = press.grab ? null : { x: event.clientX, y: event.clientY };
    if (look) { revealOnDesktop.to = null; desktopView.pitchTo = null; desktopView.looked = true; } // the analyst looks around themselves
  });
  canvas.addEventListener('pointermove', (event) => {
    setNdc(event);
    if (mouse.press) gestures.step(mouse, event.timeStamp / 1000);
    if (!look) return;
    yaw += (event.clientX - look.x) * 0.004;
    pitch = THREE.MathUtils.clamp(pitch + (event.clientY - look.y) * 0.004, -1.2, 1.2);
    look.x = event.clientX;
    look.y = event.clientY;
  });
  canvas.addEventListener('pointerup', (event) => {
    setNdc(event); // pointermove events can be coalesced away; the release position is exact
    if (mouse.press) gestures.up(mouse, event.timeStamp / 1000);
    look = null;
  });
  const graphHitByMouse = () => {
    mouse.setRay(gestures.raycaster);
    const centre = graph.root.getWorldPosition(new THREE.Vector3());
    return gestures.raycaster.ray.distanceSqToPoint(centre) < (0.65 * graph.root.getWorldScale(new THREE.Vector3()).x) ** 2;
  };
  let wheelSave = null;
  // The window under the mouse, for wheel resizing: the detail panel, header, or graph.
  const wheelRoots = { panel: detail.root, status: detail.root, header: header.mesh, node: graph.root, graphHandle: graph.root };
  const windowUnderMouse = () => {
    const hit = gestures.cast(mouse);
    const kind = hit?.object.userData.kind;
    if (kind === 'resize') return hit.object.userData.root;
    return wheelRoots[kind] || (graphHitByMouse() ? graph.root : null);
  };
  canvas.addEventListener('wheel', (event) => {
    event.preventDefault();
    if (view.root.visible) return;
    setNdc(event);
    const root = windowUnderMouse();
    if (root) {
      if (event.shiftKey && root === graph.root) graph.root.rotation.y += event.deltaY * 0.003;
      else root.scale.setScalar(wheelScale(root.scale.x, event.deltaY));
      clearTimeout(wheelSave);
      wheelSave = setTimeout(persistLayout, 400);
      return;
    }
    const forward = new THREE.Vector3();
    camera.getWorldDirection(forward);
    forward.y = 0;
    camera.position.addScaledVector(forward.normalize(), -event.deltaY * 0.002);
    camera.position.x = THREE.MathUtils.clamp(camera.position.x, -1.5, 1.5);
    camera.position.z = THREE.MathUtils.clamp(camera.position.z, -1.2, 1.5);
  }, { passive: false });

  window.addEventListener('keydown', (event) => {
    if (desktop.opened || event.target instanceof HTMLInputElement || renderer.xr.isPresenting) return;
    // An open page dialog (Triage log, Settings, a verdict) and its fields take the keyboard:
    // Escape closes the dialog only, and letters go to its <select> or <textarea>.
    if (document.querySelector('dialog[open]') || event.target instanceof HTMLSelectElement || event.target instanceof HTMLTextAreaElement) return;
    // The AI panel takes typing after you tapped it (Enter sends, Escape stops typing there).
    if (aiPanel.opened && typingTarget === 'ai' && !event.ctrlKey && !event.metaKey && !event.altKey) {
      if (event.key === 'Escape') { typingTarget = 'lookup'; return; }
      if (event.key === 'Enter' || event.key === 'Backspace' || event.key.length === 1) { aiPanel.key(event.key); event.preventDefault(); return; }
    }
    // An open shell takes the keyboard (Escape included, for terminal programs).
    if (shellPanel.opened && shellPanel.keydown(event)) { event.preventDefault(); return; }
    // Hunt mode: typing goes to the lookup box; Escape leaves Hunt mode. A playbook note takes typing too.
    if ((hunt.mode || hunt.typing) && !event.ctrlKey && !event.metaKey && !event.altKey) {
      if (event.key === 'Escape' && hunt.mode) { hunt.exit(); return; }
      if ((event.key === 'h' || event.key === 'H') && hunt.hCloses) { hunt.exit(); return; } // H opens and closes Hunt mode
      if (hunt.type(event)) { event.preventDefault(); revealOnDesktop(huntPanel.root); return; } // the box being typed into (lookup, note, playbook note) is on the console
    }
    if ((event.key === 'h' || event.key === 'H') && !event.ctrlKey && !event.metaKey) { if (!hunt.mode) openHunt(); return; }
    if ((event.key==='Tab' || event.key==='Enter' || event.key===' ') && (view.root.visible || desktopMenu)) {
      const items=view.root.visible ? view.targets : menu.targets;
      if (event.key==='Tab' && items.length) {
        event.preventDefault();
        const index=items.indexOf(focused),step=event.shiftKey?-1:1;
        focused=items[(index+step+items.length)%items.length];return;
      }
      if(items.includes(focused)){event.preventDefault();focused.userData.pressed=true;if(!event.repeat)activate(focused);return;}
    }
    if (event.key === 'Escape' && (desktopMenu || view.root.visible)) {
      openView(false);desktopMenu=false;menu.root.visible=false;focused=null;return;
    }
    if (event.key === 'm' || event.key === 'M') { toggleRoomControls(); }
    else if (event.key === 'v' || event.key === 'V') openView();
    else if (event.key === 'r' || event.key === 'R') runView('recenter');
    else if (event.key === 'ArrowRight' || event.key === 'PageDown') changePage(1);
    else if (event.key === 'ArrowLeft' || event.key === 'PageUp') changePage(-1);
    else if (event.key === 'Escape') clearSelection();
    else if ((event.key === 'z' || event.key === 'Z') && (event.ctrlKey || event.metaKey)) undo();
  });

  window.addEventListener('keyup',()=>{if(focused)focused.userData.pressed=false;});

  // Desktop page: the detail panel covers the right of the window. While it is open the picture
  // shifts left by half the panel's width, so the alert wall stays whole in the part left
  // uncovered (at 130 % text the last cards sat under the panel: S07 in the rerun). Picking and
  // projection use the same camera, so taps stay true. Not on a phone-width page (panel too wide).
  const viewShift = { target: 0, now: 0 };
  new ResizeObserver(() => {
    const panel = $('inspector');
    const covered = panel.hidden ? 0 : panel.offsetWidth + 12;
    viewShift.target = covered && covered < innerWidth * 0.5 ? covered / 2 : 0;
  }).observe($('inspector'));
  window.addEventListener('resize', () => {
    camera.aspect = window.innerWidth / window.innerHeight;
    fitDesktopView({ pitchToo: false });
    camera.updateProjectionMatrix();
    if (viewShift.now) camera.setViewOffset(innerWidth, innerHeight, viewShift.now, 0, innerWidth, innerHeight);
    renderer.setSize(window.innerWidth, window.innerHeight);
  });

  // ---- Entering mixed reality --------------------------------------------------------------
  setupXrButton(renderer, {
    onControls() { toggleRoomControls(); },
    onStart(mode, session) {
      desktop.close();
      // Headset taken off (session hidden) for HEADSET_OFF_MINUTES: close the remote desktop and the
      // shell and end the immersive session, so an unattended headset does not keep them open.
      let offTimer = null;
      session.addEventListener('visibilitychange', () => {
        clearTimeout(offTimer);
        // While the headset is off, presence reports stop, so the gateway's idle sign-out
        // (SIEMXR_IDLE_MINUTES) can end the session of a headset left on a desk.
        headsetAway = session.visibilityState === 'hidden';
        if (!headsetAway) { reportPresence(true); return; }
        offTimer = setTimeout(() => {
          if (desktop.opened) desktop.close();
          if (shellPanel.opened) shellPanel.close();
          keyboard.close();
          session.end().catch(() => {});
          state.message = `Session ended: the headset was off for ${HEADSET_OFF_MINUTES} min`;
          refreshHeader();
        }, HEADSET_OFF_MINUTES * 60_000);
      });
      session.addEventListener('end', () => { clearTimeout(offTimer); headsetAway = false; menu.setImmersive(false); });
      menu.setImmersive(true);
      // Passthrough shows the real room wherever the backdrop is transparent (immersion < 100%).
      mr.startSession(session, mode).then(refreshView);
      graphHomeFor(true);
      huntPanel.desk = huntResults.desk = false; huntPanel.draw(); huntResults.draw(); // the headset's console has its on-screen keyboard
      $('case-bar').hidden = true; // the headset has the console's own buttons
      detail.root.visible = true;
      showInspector(null);
      pendingRecenter = true; // put the room in front of you, at your eye height, on the first frame
      if (guide.start()) featureGate.apply();
      document.body.classList.remove('sim-passthrough');
      menu.root.visible = false;
      view.root.visible = false;
      desktopMenu = false;
      $('hint').hidden = true;
    },
    onEnd() {
      desktop.close();
      mr.endSession();
      graphHomeFor(false);
      huntPanel.desk = huntResults.desk = true; huntPanel.draw(); huntResults.draw();
      $('case-bar').hidden = !hunt.mode;
      fitDesktopView();
      detail.root.visible = !detail.alert;
      showInspector(detail.alert, detail.context);
      mr.applyPreset(null);
      document.body.classList.add('sim-passthrough');
      menu.root.visible = false;
      view.root.visible = false;
      refreshView();
      menuAnchor = null;
      for (const pointer of xrPointers) { if (pointer.press) gestures.up(pointer, performance.now() / 1000); pointer.reticle.root.visible=false; }
      $('hint').hidden = false;
    },
  });

  // ---- Live updates ------------------------------------------------------------------------
  let reloadTimer = null;
  let streamOpen = false;
  let snapshotReady = false;
  async function refreshSnapshot() {
    try {
      await loadAll();
      loadAi();
      snapshotReady = true;
      state.connection = streamOpen ? 'live' : 'reconnecting';
    } catch (error) {
      if (error.status === 401) { location.reload(); return; }
      snapshotReady = false;
      state.connection = 'snapshot unavailable';
    }
    refreshHeader();
    ready?.();
  }
  const scheduleReload = () => {
    clearTimeout(reloadTimer);
    reloadTimer = setTimeout(refreshSnapshot, 100);
  };
  subscribe({
    open: () => { streamOpen = true; state.connection = 'syncing'; refreshHeader(); scheduleReload(); },
    error: () => {
      streamOpen = false;
      state.connection = 'reconnecting';
      refreshHeader();
      api.me().catch((error) => { if (error.status === 401) location.reload(); });
    },
    ping: () => { if (!snapshotReady) scheduleReload(); },
    sources: ({ sources }) => {
      state.sources = sources; state.updated = Date.now();
      const before = state.source;
      syncTabs();
      if (state.source !== before && !hunt.mode && alertGraph) graph.setGraph(alertGraphForSource());
      if (state.source !== before) refreshWall(); else refreshHeader();
    },
    alerts: ({ alerts }) => { state.newCritical=alerts.some(a=>a.severity==="critical"); state.message = `${alerts.length} new alert(s)`; scheduleReload(); },
    status: ({ alert }) => applyAlertUpdate(alert),
    hunts: () => hunt.reloadCatalog(),
    playbooks: () => hunt.reloadPlaybooks(),
    presence: ({ present }) => applyPresence(present),
    case: (change) => {
      if (change.deviceId === selfId || change.id !== hunt.caseId) return;
      hunt.refreshCase();
      feedback(`👥 ${change.by} updated the case`, 1.8);
    },
  });
  scheduleReload();

  // ---- Shared room: other analysts on the same gateway -----------------------------------------
  // Each headset reports what it is doing (room / hunt / desktop, the selected alert, the open
  // case); the others see it in the header and get a note when someone joins their alert or case.
  let selfId = null, others = [], lastPresence = '', lastPresenceAt = 0;
  function presenceLine() {
    if (!others.length) return '';
    return `👥 ${others.map((other) => `${other.name} · ${other.mode}${other.caseId && other.caseId === hunt.caseId ? ' · same case' : ''}`).join('  ')}`;
  }
  function applyPresence(present) {
    const before = new Map(others.map((other) => [other.deviceId, other]));
    others = (present || []).filter((entry) => entry.deviceId !== selfId);
    for (const other of others) {
      const was = before.get(other.deviceId);
      if (!was) feedback(`👥 ${other.name} joined the room`, 1.8);
      else if (other.caseId && other.caseId === hunt.caseId && was.caseId !== other.caseId) feedback(`👥 ${other.name} opened this case`, 1.8);
      else if (other.alertId && other.alertId === state.selectedId && was.alertId !== other.alertId) feedback(`👥 ${other.name} is looking at this alert`, 1.8);
    }
    refreshHeader();
  }
  function reportPresence(force = false) {
    if (headsetAway || document.hidden) return; // nobody is looking: let the idle sign-out run
    const body = { mode: hunt.mode ? 'hunt' : desktop.opened ? 'desktop' : 'room', alertId: state.selectedId || undefined, caseId: hunt.caseId || undefined };
    const key = JSON.stringify(body);
    if (!force && key === lastPresence && Date.now() - lastPresenceAt < 15_000) return;
    lastPresence = key; lastPresenceAt = Date.now();
    api.presence(body).then(({ self, present }) => { selfId = self; applyPresence(present); }).catch(() => {});
  }
  setInterval(() => reportPresence(), 2_000); // sends only on a change, or every 15 s to stay listed
  setInterval(() => { if (renderer.xr.isPresenting && !headsetAway) guide.remind(); }, 20_000); // the toast fades

  // The web view's mode switch and Settings dialog (bootstrap.js) talk to the room through this event.
  // A Text size saved on this page reaches the room from the start too, not only when it is changed
  // (A05 started at 130 % and still saw room-size cards). It never lowers a size chosen in the room.
  // Here, at the end of the set-up: everything applyReadability repaints exists by now.
  if ((ROOM_TEXT[startPrefs.textScale] || 1) > mr.settings.textScale) { mr.settings.textScale = ROOM_TEXT[startPrefs.textScale]; applyReadability(); }
  // The first view already fits the window (no zoom animation on load).
  fitDesktopView();
  desktopView.fov = camera.fov = desktopView.fovTo;
  camera.updateProjectionMatrix();
  if (desktopView.pitchTo != null) { pitch = desktopView.pitchTo; desktopView.pitchTo = null; }
  window.addEventListener(PREFS_EVENT, ({ detail = {} }) => {
    const { prefs = {}, changed = [], command } = detail;
    if (command === 'layout:reset') { resetLayout(true); return; }
    if (command === 'guide:replay') { guide.restart(); featureGate.apply(); return; }
    if (changed.includes('mode')) {
      state.training = prefs.mode === 'training';
      syncTabs();
      if (!hunt.mode && alertGraph) graph.setGraph(alertGraphForSource());
      state.message = state.training ? 'Training mode: example alerts under EXAMPLES, guide restarted' : 'Normal mode: live alerts only';
      if (state.training) { guide.restart(); featureGate.apply(); }
    }
    if (changed.includes('severity')) state.severity = prefs.severity;
    // Settings ▸ Text size grows the room's text too (cards, panels, graph labels, menus), not only
    // this page: the same steps as the room's own text button (100, 125, 150%).
    if (changed.includes('textScale')) {
      mr.settings.textScale = ROOM_TEXT[prefs.textScale] || 1;
      mr.save();
      applyReadability();
    }
    if (changed.includes('source')) state.source = sourceTab(prefs.source, availableTabs(state.sources, { training: state.training }));
    if (changed.length) { wall.setPage?.(0); refreshWall(); }
  });
  reportPresence(true);

  // ---- Frame loop --------------------------------------------------------------------------
  const clock = new THREE.Clock();
  const head = new THREE.Vector3();
  const menuSpot = new THREE.Vector3();
  // The menu opens a little to the right of the left hand (FOLLOW.side in menu-follow.js), so the
  // right hand pressing it does not hide the left hand from the headset's cameras.
  let palmReveal=0;
  const menuFollow = new MenuFollower();
  const controllerNormal = new THREE.Vector3();
  let pendingRecenter = false;
  document.body.classList.add('sim-passthrough');
  refreshView();
  loadDefaultLayout(!Object.keys(layout).some((key) => windowRoots[key]));
  const meter = frameMeter(renderer);
  let automatic=new AutoQuality(),lastMode,visualTime=0;
  renderer.setAnimationLoop((timestamp, frame) => {
    const frameSeconds=clock.getDelta();
    const dt=Math.min(frameSeconds,.1);
    // Transitions (the 360 spread, links growing, card and panel tweens) advance at most 1/30 s per
    // frame, so a slow frame after a tap (new canvas textures uploading) cannot finish a 0.45 s
    // animation before it is seen.
    const step=Math.min(dt,TRANSITION_STEP);
    const mode=mr.settings.effects;
    if(mode==='Auto' && lastMode!==mode)automatic=new AutoQuality();
    lastMode=mode;
    const effects=mode==='Auto'?automatic.sample(frameSeconds*1000,renderer.xr.getSession()?.frameRate || (renderer.xr.isPresenting?72:60)):mode;
    graph.quality=wall.quality=effects;
    graph.reduceMotion=wall.reduceMotion=mr.reducedMotion();
    if(!wall.reduceMotion)visualTime+=dt;
    const time=visualTime;
    gestures.update(performance.now() / 1000);
    throwHints.light(grabbedKind === 'alert' ? gestures.throwPreview(performance.now() / 1000) : null);
    toast.update(performance.now() / 1000, viewerCamera());

    if (renderer.xr.isPresenting) {
      const xrCamera = renderer.xr.getCamera();
      xrCamera.getWorldPosition(head);
      if (pendingRecenter) { mr.applyPreset(xrCamera); ring.anchor(xrCamera); alignToViewer(); pendingRecenter = false; }
      mr.update(frame, renderer.xr.getReferenceSpace());
      const palm = hands.update(dt,xrCamera,mr.settings.global);
      desktopReticle.root.visible=false;
      palmReveal=palm.open?Math.min(1,palmReveal+dt/.2):0;
      if (!palm.open && !menuAnchor) menuFollow.reset(); // next time it opens where the hand is
      if (palm.open) {
        // On the hand, facing the head position (not its rotation): turning the head does not move it.
        const pose = menuFollow.update(palm.position, palm.normal, dt, head);
        menu.placePose(pose.position, pose.quaternion, wall.reduceMotion?1:.78+.22*palmReveal);
        menu.root.visible = true;
      } else if (menuAnchor) {
        menuSpot.set(0, 0.06, -0.1).applyMatrix4(menuAnchor.matrixWorld);
        controllerNormal.set(0, 0.45, 1).normalize().transformDirection(menuAnchor.matrixWorld);
        const pose = menuFollow.update(menuSpot, controllerNormal, dt, head);
        menu.placePose(pose.position, pose.quaternion);
      } else if (hands.active) {
        menu.root.visible = false;
      }
      if (view.root.visible) menu.root.visible = false;
      let hovered = null;
      for (const pointer of xrPointers) {
        const hit = gestures.cast(pointer);
        pointer.ray.scale.z = hit ? hit.distance : 3;
        const opacity=pointerOpacity(hit);
        pointer.ray.material.opacity=.8*opacity;
        pointer.reticle.update(hit,xrCamera,opacity);
        hovered = hovered || hit?.object || null;
      }
      xrCamera.getWorldQuaternion(swipeQuat);
      swipeRight.set(1, 0, 0).applyQuaternion(swipeQuat).setY(0).normalize();
      const swipeYaw = Math.atan2(swipeRight.z, swipeRight.x);
      const turned = headTurn.push(performance.now() / 1000, swipeYaw); // every frame, hands or not
      swipeFront.set(0, 0, -1).applyQuaternion(swipeQuat).setY(0).normalize();
      hands.states.forEach((hand, i) => {
        if (!hand.active) { swipes[i].reset(); return; }
        // In front of the eyes (within about 50°), where the cameras track the hand well.
        const inView = swipeTo.subVectors(hand.wrist, head).setY(0).normalize().dot(swipeFront) > 0.64;
        // "Holding" means a real select (pinch) on that hand, not a relaxed thumb resting near the index.
        const holding = xrPointers.some((pointer) => pointer.isHand && pointer.handedness === hand.handedness && pointer.press);
        // The wrist's own motion in the room, along your current right (turning the head is not a swipe).
        const direction = swipes[i].push(performance.now() / 1000, { x: hand.wrist.x, z: hand.wrist.z, yaw: swipeYaw, rx: swipeRight.x, rz: swipeRight.z, hx: head.x, hz: head.z, headTurn: turned, inView }, holding || gestures.busy);
        const command = direction && swipeCommand(hand.handedness, direction);
        if (command) navigate(command);
      });
      // Index fingertips press menu, panel, and keyboard buttons directly, like real buttons.
      hovered = poke.update(performance.now() / 1000, hands.fingertips, targets(), activate, (id) => hands.states[id]?.pinching) || hovered;
      if (dials.on) {
        dialsUpdate(performance.now() / 1000, dt);
        if (!hovered && dials.focus && !dials.focus.region) hovered = dials.focus.object;
      }
      wristRings.update(dials.on, hands.states, dialInfo, dt, mr.settings.global);
      hover(hovered);
    } else {
      const turnTo = revealOnDesktop.to;
      if (turnTo != null) {
        const delta = Math.atan2(Math.sin(turnTo - yaw), Math.cos(turnTo - yaw));
        if (Math.abs(delta) < 0.01 || wall.reduceMotion) { yaw += delta; revealOnDesktop.to = null; } else yaw += delta * Math.min(1, dt * 5);
      }
      if (!hunt.mode && (desktopView.check = (desktopView.check || 0) + dt) > 0.5) {
        desktopView.check = 0;
        fitDesktopView({ pitchToo: !desktopView.looked }); // the wall loads and grows with the text size; a view the analyst moved keeps its pitch
      }
      if (desktopView.pitchTo != null) {
        const step = desktopView.pitchTo - pitch;
        if (Math.abs(step) < 0.002 || wall.reduceMotion) { pitch = desktopView.pitchTo; desktopView.pitchTo = null; } else pitch += step * Math.min(1, dt * 5);
      }
      if (desktopView.fov !== desktopView.fovTo) {
        const step = desktopView.fovTo - desktopView.fov;
        desktopView.fov = Math.abs(step) < 0.05 || wall.reduceMotion ? desktopView.fovTo : desktopView.fov + step * Math.min(1, dt * 5);
        camera.fov = desktopView.fov;
        camera.updateProjectionMatrix();
      }
      camera.rotation.set(pitch, yaw, 0, 'YXZ');
      if (viewShift.now !== viewShift.target) {
        const step = viewShift.target - viewShift.now;
        viewShift.now = Math.abs(step) < 0.5 || wall.reduceMotion ? viewShift.target : viewShift.now + step * Math.min(1, dt * 8);
        if (viewShift.now) camera.setViewOffset(innerWidth, innerHeight, viewShift.now, 0, innerWidth, innerHeight);
        else camera.clearViewOffset();
      }
      camera.updateMatrixWorld();
      if (desktopMenu) {
        camera.getWorldPosition(head);
        menuSpot.set(0, -0.12, -0.6).applyMatrix4(camera.matrixWorld);
        menu.placeAt(menuSpot, head, 1.2);
      }
      if (viewFollowsCamera && view.root.visible) {
        camera.getWorldPosition(head);
        menuSpot.set(0, 0.22, -0.7).applyMatrix4(camera.matrixWorld);
        view.placeAt(menuSpot, head, Math.min(0.85, camera.aspect * 2));
      }
      const hit=look?null:gestures.cast(mouse);
      desktopReticle.update(hit,camera,pointerOpacity(hit));
      hover(hit?.object || null);
    }

    if(menu.root.visible)updateControls(menu.buttons,menu.hovered,focused,dt,wall.reduceMotion);
    if(view.root.visible)updateControls(view.items,view.hovered,focused,dt,wall.reduceMotion);
    if(detail.root.visible)updateControls(detail.buttons,detail.hovered,focused,dt,wall.reduceMotion);
    setHoloTime(time); // 0.9.6: Low no longer freezes the holographic shimmer (it costs nothing)
    tick(step,wall.reduceMotion);
    if(wall.reduceMotion)wall.effects.root.visible=false;
    ring.root.visible=mr.settings.ring && !hunt.mode;
    huntPanel.setOpacity(mr.settings.global);
    huntResults.setOpacity(mr.settings.global);
    huntRelated.setOpacity(mr.settings.global);
    huntWorkflow.setOpacity(mr.settings.global);
    nodeInfo.setOpacity(mr.settings.global);
    aiPanel.setOpacity(mr.settings.global);
    header.tick(step,wall.reduceMotion);
    beams.update(mr,effects,ambient);
    ambient.update(dt,time,effects,mr.settings.global);
    wall.update(dt, time);
    graph.update(step, time, viewerCamera());
    huntPanel.update(dt, time, grabbedKind === 'huntPanel');
    huntResults.update(dt, time, false);
    huntRelated.update(dt, time, false);
    huntWorkflow.update(dt, time, false);
    nodeInfo.update(dt, time, false);
    huntRoom.update(time, wall.reduceMotion);
    shellPanel.update();
    keyboard.update();
    keyboard.setOpacity(mr.settings.global);
    nodeMenu.setOpacity(mr.settings.global);
    choiceMenu.setOpacity(mr.settings.global);
    shellPanel.setOpacity(mr.settings.global);
    huntRoom.apply(mr.settings.global);
    links.update(step, time, { opacity: Math.min(mr.opacity('wall'), mr.opacity('graph')), quality: effects, reduceMotion: wall.reduceMotion, camera: viewerCamera() });
    detail.update(dt, time, grabbedKind === 'panel');
    const windowOpacity = (name) => (name === 'remote' ? mr.settings.global : mr.opacity(name));
    handles.update(windowOpacity);
    pins.update(windowOpacity);
    floorPads.update((name) => pins.isPinned(name) || (name === 'graph' && graph.sphere), mr.settings.global);
    if (dials.focus && !shown(dials.focus.object)) dials.focus = null;
    focusMarker.update(dials.on ? dials.focus : null, viewerCamera(), dt, Boolean(dials.hold));
    renderer.render(scene, camera);
    meter?.(timestamp,mode==="Auto"?"Auto / "+effects:effects);
    perfHud.update(performance.now(), viewerCamera(), renderer, mode === 'Auto' ? `Auto/${effects}` : effects);
  });
}

const HEADSET_OFF_MINUTES = 5;
let headsetAway = false; // the immersive session is hidden (headset taken off)

async function setupXrButton(renderer, { onStart, onEnd, onControls }) {
  const button = $('enter-xr');
  const xr = navigator.xr;
  let mode = null;
  if (xr && window.isSecureContext) {
    if (await xr.isSessionSupported('immersive-ar').catch(() => false)) mode = 'immersive-ar';
    else if (await xr.isSessionSupported('immersive-vr').catch(() => false)) mode = 'immersive-vr';
  }
  if (!mode) {
    button.textContent = 'Room controls';
    button.disabled = false;
    button.onclick = onControls;
    if (!window.isSecureContext) button.title = 'WebXR needs HTTPS or localhost';
    return;
  }
  button.textContent = mode === 'immersive-ar' ? 'Enter mixed reality' : 'Enter VR';
  button.disabled = false;
  let session = null;
  button.addEventListener('click', async () => {
    if (session) { await session.end(); return; }
    sessionNote(null);
    try {
      session = await xr.requestSession(mode, { optionalFeatures: ['local-floor', 'hand-tracking', 'hit-test'] });
      session.addEventListener('end', () => { session = null; button.textContent = mode === 'immersive-ar' ? 'Enter mixed reality' : 'Enter VR'; onEnd(); });
      await renderer.xr.setSession(session);
      button.textContent = 'Exit';
      watchSession(session);
      onStart(mode, session);
    } catch (error) {
      button.textContent = `Could not start: ${error.message}`;
    }
  });
}

/** A line under the toolbar (the sign-out error slot); null hides it. */
function sessionNote(text) {
  const note = $('session-error');
  note.textContent = text || '';
  note.hidden = !text;
}

/**
 * End an immersive session the browser stopped feeding frames to (xr-watchdog.js), and say on
 * the page why the headset went black or froze. Its own frame callback measures delivery, so a
 * slow or broken room frame never counts as a stall.
 */
function watchSession(session) {
  const watchdog = createXrWatchdog();
  watchdog.visibility(session.visibilityState);
  let live = true;
  const tick = () => { if (!live) return; watchdog.frame(); session.requestAnimationFrame(tick); };
  session.requestAnimationFrame(tick);
  session.addEventListener('visibilitychange', () => watchdog.visibility(session.visibilityState));
  const timer = setInterval(() => {
    if (!live || !watchdog.stalled()) return;
    live = false;
    clearInterval(timer);
    sessionNote(XR_STALL_MESSAGE);
    session.end().catch(() => {});
  }, 1000);
  session.addEventListener('end', () => { live = false; clearInterval(timer); });
}
