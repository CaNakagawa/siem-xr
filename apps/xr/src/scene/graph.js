import { floorHeading } from './window-math.js';
import { SIZES } from './theme.js';
// Entity graph: users, hosts, processes, files, addresses, and domains from the alerts,
// linked when they appear in the same alert. Hosts are hubs on an inner ring and their entities
// orbit them (graph-layout.js), drawn as a floating disc to the analyst's left over a faint
// radar grid: glowing nodes, links bowing toward the analyst with particles flowing along them,
// a type legend, and a projector base. The whole graph is moved by its title bar (a grab
// handle), turned, and scaled; each node can also be dragged on its own, and stays where it was
// put (pinned) across data refreshes until the layout is reset.

import { graphLayout, graphHubs, reserveLabel, layoutFor, SORT_MODES, sphereDirections, sphereOrder } from './graph-layout.js';
import { drawBadge, iconKind } from './icons.js';
import { legendLabel, nodesOfKind } from './icon-kind.js';
import { frameMaterial } from './holomaterial.js';
import { updateGraphLabels } from './monitoring-labels.js';
import * as THREE from '../three.js';
import { ENTITY_COLORS, SEVERITY_COLORS, buttonTexture, labelTexture, legendTexture, titleTexture } from './textures.js';
import { HOLO, ProjectorBase, glowTexture, makeGlow } from './holo.js';

export const GRAPH_HOME = new THREE.Vector3(-0.85, 1.3, -0.95);
const SIZE = SIZES.graphRadius; // radius of the cluster, metres
const PARTICLES_PER_EDGE = 3;
const TRAIL = [1, 0.5, 0.22]; // each spark is a head and a fading tail, so the flow shows its direction
const TRAIL_GAP = 0.035;
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

const badges = new Map();
/** Icon badge texture per icon kind and colour, shared by all nodes of that kind. */
function badgeTexture(kind, color) {
  const key = `${kind}|${color}`;
  if (!badges.has(key)) {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 128;
    drawBadge(canvas.getContext('2d'), kind, 64, 64, 52, color);
    const texture = new THREE.CanvasTexture(canvas);
    texture.colorSpace = THREE.SRGBColorSpace;
    texture.userData.shared = true;
    badges.set(key, texture);
  }
  return badges.get(key);
}
const PROXY = new THREE.SphereGeometry(1, 8, 6);
const PROXY_MATERIAL = new THREE.MeshBasicMaterial({ visible: false });
// Links bow toward the analyst (+z) so the flat disc gains depth.
function arcPoint(attr,index,a,b,bend,t,centre) {
  if (centre) { // Constellation 360: follow the sphere around the viewer instead of cutting through it
    const ax=a.x-centre.x,ay=a.y-centre.y,az=a.z-centre.z,bx=b.x-centre.x,by=b.y-centre.y,bz=b.z-centre.z;
    let x=ax+(bx-ax)*t,y=ay+(by-ay)*t,z=az+(bz-az)*t;
    const len=Math.hypot(x,y,z)||1,r=Math.hypot(ax,ay,az)+(Math.hypot(bx,by,bz)-Math.hypot(ax,ay,az))*t;
    attr.setXYZ(index,centre.x+x/len*r,centre.y+y/len*r,centre.z+z/len*r);
    return;
  }
  attr.setXYZ(index,a.x+(b.x-a.x)*t,a.y+(b.y-a.y)*t,a.z+(b.z-a.z)*t+4*bend*t*(1-t));
}
export const SPHERE = { radius: 1.8, scale: 1.6, labelScale: 1.8, seconds: 1.6 };
const LEGEND_TYPES = ['host', 'user', 'process', 'file', 'hash', 'ip', 'domain'];

/** Faint radar grid behind the disc: three rings and twelve ticks, one draw call. */
function radarGrid(radius) {
  const points = [];
  const ring = (r, segments) => {
    for (let i = 0; i < segments; i++) {
      const a = i / segments * Math.PI * 2, b = (i + 1) / segments * Math.PI * 2;
      points.push(r * Math.cos(a), r * Math.sin(a), 0, r * Math.cos(b), r * Math.sin(b), 0);
    }
  };
  ring(radius * 0.48, 64); ring(radius * 0.92, 96); ring(radius * 1.06, 96);
  for (let i = 0; i < 12; i++) {
    const a = i / 12 * Math.PI * 2, inner = i % 3 ? 0.98 : 0.86;
    points.push(radius * inner * Math.cos(a), radius * inner * Math.sin(a), 0, radius * 1.1 * Math.cos(a), radius * 1.1 * Math.sin(a), 0);
  }
  const grid = new THREE.LineSegments(
    new THREE.BufferGeometry().setAttribute('position', new THREE.Float32BufferAttribute(points, 3)),
    new THREE.LineBasicMaterial({ color: HOLO.cyan, transparent: true, opacity: 0.16, blending: THREE.AdditiveBlending, depthWrite: false }),
  );
  grid.position.z = -0.13;
  grid.raycast = () => {};
  return grid;
}

export class EntityGraph {
  constructor(scene) {
    // root: moved, turned, and scaled by the analyst. content: rebuilt on each data refresh.
    this.root = new THREE.Group();
    this.root.name = 'entity-graph';
    this.root.position.copy(GRAPH_HOME);
    this.root.rotation.y = Math.atan2(-GRAPH_HOME.x, -GRAPH_HOME.z);
    scene.add(this.root);
    this.content = new THREE.Group();
    this.root.add(this.content);

    const title = new THREE.Mesh(
      new THREE.PlaneGeometry(0.6, 0.6 * (58 / 512)),
      new THREE.MeshBasicMaterial({ map: titleTexture('Entity graph'), transparent: true, depthWrite: false }),
    );
    title.position.set(0, SIZE + 0.18, 0);
    title.raycast = () => {};
    // Invisible grab bar over the title: grab here to move the whole graph. Kept to the title's
    // size so it never covers the cards behind it.
    this.handle = new THREE.Mesh(new THREE.PlaneGeometry(0.62, 0.09), new THREE.MeshBasicMaterial({ visible: false }));
    this.handle.position.set(0, SIZE + 0.18, 0.01);
    this.handle.userData = { kind: 'graphHandle' };
    this.root.add(this.handle);
    this.root.add(title);
    this.title = title;
    this.grid = radarGrid(SIZE);
    this.root.add(this.grid);
    this.legend = new THREE.Mesh(
      new THREE.PlaneGeometry(1.0, 1.0 * (64 / 1280)),
      new THREE.MeshBasicMaterial({ map: legendTexture(), transparent: true, depthWrite: false }),
    );
    this.legend.position.set(0, SIZE + 0.1, 0); // under the title, above the disc
    this.legend.raycast = () => {};
    this.root.add(this.legend);
    // The legend is also the filter (2026-12-10): one invisible tap target over each item
    // (kind 'graphButton', action 'legend'). kindFilter is an icon kind, or null for all.
    this.kindFilter = null;
    this.legendMaps = new Map([[null, this.legend.material.map]]);
    const LEGEND_PX = this.legend.material.map.image.width, LEGEND_W = 1.0;
    this.legendHits = this.legend.material.map.userData.spans.map(({ kind, x0, x1 }) => {
      const hit = new THREE.Mesh(new THREE.PlaneGeometry((x1 - x0) / LEGEND_PX * LEGEND_W, 0.07), new THREE.MeshBasicMaterial({ visible: false }));
      hit.position.set(((x0 + x1) / 2 / LEGEND_PX - 0.5) * LEGEND_W, SIZE + 0.1, 0.012);
      hit.userData = { kind: 'graphButton', action: 'legend', iconKind: kind };
      this.root.add(hit);
      return hit;
    });
    this.opacity = 1;
    this.base = new ProjectorBase(this.root, SIZE * 0.75, -SIZE - 0.12);

    this.tmp = new THREE.Object3D();
    this.tmpMove = new THREE.Vector3();
    this.arrowAttr = new THREE.BufferAttribute(new Float32Array(6), 3);
    this.arrowTip = new THREE.Vector3(); this.arrowBack = new THREE.Vector3(); this.arrowDir = new THREE.Vector3();
    this.arrowSide = new THREE.Vector3(); this.eyeLocal = new THREE.Vector3();
    this.viewPoint = new THREE.Vector3();
    this.worldScale = new THREE.Vector3();
    this.placed = [];this.pickList=[];
    this.groups = [];
    this.pulse = new THREE.Mesh(new THREE.RingGeometry(.08,.085,48),new THREE.MeshBasicMaterial({ color:HOLO.cyan,transparent:true,depthWrite:false,side:THREE.DoubleSide }));
    this.pulse.visible = false;
    this.root.add(this.pulse);
    this.nodeMeshes = new Map();
    // Investigation (0.8.0): a dashed line from an indicator to a marker when another open alert
    // holds the same indicator. Rebuilt by setRelated, moved with the nodes in update().
    this.relatedGroup = new THREE.Group();
    this.root.add(this.relatedGroup);
    this.relatedMarkers = [];
    this.relatedLines = null;
    this.labels = [];
    this.lines = null;
    this.flow = null;
    this.graph = { nodes: [], edges: [] };
    this.pinned = new Map(); // node id -> position in content coordinates, set by dragging
    this.hidden = new Set(); // indicators the analyst removed from the graph
    this.extra = new Map(); // indicators the analyst added by hand
    this.sortMode = 'hubs';
    // Sort and Add buttons above the title.
    const button = (action, x, width) => {
      const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, 0.058), new THREE.MeshBasicMaterial({ transparent: true, depthWrite: false }));
      mesh.position.set(x, SIZE + 0.275, 0.01);
      mesh.userData = { kind: 'graphButton', action };
      this.root.add(mesh);
      return mesh;
    };
    this.sortButton = button('sort', -0.17, 0.3);
    this.addButton = button('add', 0.16, 0.26);
    this.addButton.material.map = buttonTexture('+ Add indicator', HOLO.accent, { width: 448, height: 100, size: 30 });
    // Constellation 360 (0.9.2), above the other buttons: spread every indicator around you.
    this.sphereButton = button('sphere', 0, 0.42);
    this.sphereButton.position.y = SIZE + 0.35;
    this.buttons = [this.sortButton, this.addButton, this.sphereButton];
    this.sphere = null; // { centre: content-space point } while the 360 view is on
    this.paintSphere();
    this.paintSort();
    this.highlight = null;
    this.hoverId = null;
  }

  /**
   * The graph minus indicators the analyst removed, plus the ones they added by hand, narrowed
   * to the legend kind they chose (all kinds when none).
   */
  edited(graph) {
    const nodes = graph.nodes.filter((node) => !this.hidden.has(node.id));
    const ids = new Set(nodes.map((node) => node.id));
    for (const node of this.extra.values()) if (!ids.has(node.id) && !this.hidden.has(node.id)) { nodes.push(node); ids.add(node.id); }
    const shown = nodesOfKind(nodes, this.kindFilter);
    const kept = new Set(shown.map((node) => node.id));
    return { ...graph, nodes: shown, edges: graph.edges.filter((edge) => kept.has(edge.from) && kept.has(edge.to)) };
  }

  setGraph(graph) {
    this.source = graph;
    graph = this.edited(graph);
    this.graph = graph;
    this.content.traverse((object) => {
      if (object === this.content) return;
      if (object.geometry !== PROXY) object.geometry?.dispose();
      if (object.material) {
        if (object.material.map && object.material.map !== glowTexture() && !object.material.map.userData.shared) object.material.map.dispose();
        if (object.material !== PROXY_MATERIAL) object.material.dispose();
      }
    });
    this.content.clear();
    const previous = new Map([...this.nodeMeshes].map(([id,mesh])=>[id,mesh.position.clone()]));
    this.nodeMeshes.clear();
    this.groups = [];
    this.labels = [];

    const positions = layoutFor(this.sortMode, graph.nodes, graph.edges);
    const hubs = graphHubs(graph.nodes);
    for (const node of graph.nodes) {
      const hub=hubs.has(node.id);
      const radius=(.022+Math.min(node.alerts.length,8)*.003)*(hub?1.6:1);
      // An invisible sphere takes the ray; a badge sprite with the indicator's icon is drawn.
      const mesh=new THREE.Mesh(PROXY,PROXY_MATERIAL);
      mesh.scale.setScalar(radius);
      const target=this.pinned.get(node.id)?.clone() || new THREE.Vector3(...positions.get(node.id));
      const start=previous.get(node.id) || target.clone().multiplyScalar(.75);
      mesh.position.copy(start);
      this.content.add(mesh);
      const color = ENTITY_COLORS[node.type] || HOLO.cyanCss;
      const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: badgeTexture(iconKind(node.type, node.value), color), transparent: true, depthWrite: false }));
      sprite.raycast = () => {};
      this.content.add(sprite);
      mesh.userData={kind:'node',id:node.id,node,radius,target,start,sprite,scale:1};
      this.nodeMeshes.set(node.id,mesh);
      const labelSize = hub ? 40 : 34;
      const label = new THREE.Sprite(new THREE.SpriteMaterial({
        map: labelTexture(node.value, { size: labelSize, color, mono: hub }),
        transparent: true,
        depthWrite: false,
      }));
      const labelWidth = (hub ? 0.4 : 0.34) * (this.labelScale || 1);
      label.scale.set(labelWidth, labelWidth * (Math.round(labelSize * 1.6) / 512), 1);
      label.position.copy(mesh.position).add(new THREE.Vector3(0, radius + 0.035, 0));
      label.userData = { nodeId:node.id, mesh, rect:{}, hub };
      label.raycast = () => {};
      this.content.add(label);
      this.labels.push(label);
      // The name is what the analyst taps: an invisible hit area over the label, standing for its
      // own node (Gestures.visibleHit), live only while the label is drawn.
      const labelHit = new THREE.Mesh(PROXY, PROXY_MATERIAL);
      labelHit.userData = { pickAs: mesh, label };
      labelHit.raycast = function (raycaster, hits) { if (label.visible) THREE.Mesh.prototype.raycast.call(this, raycaster, hits); };
      this.content.add(labelHit);
      label.userData.hit = labelHit;
    }
    this.setRelated(null);
    this.rebuildPicks();
    this.settle=0;

    // Links: one line segment per edge, and particles flowing along them, coloured by the
    // more severe end so the path of a critical alert stands out.
    const pairs = [];
    for (const edge of graph.edges) {
      const a = this.nodeMeshes.get(edge.from);
      const b = this.nodeMeshes.get(edge.to);
      if (!a || !b) continue;
      const severity = SEVERITY_RANK[a.userData.node.maxSeverity] >= SEVERITY_RANK[b.userData.node.maxSeverity]
        ? a.userData.node.maxSeverity : b.userData.node.maxSeverity;
      pairs.push({ from: edge.from, to: edge.to, a: a.position, b: b.position, speed:.07+.045*SEVERITY_RANK[severity], color: new THREE.Color(SEVERITY_COLORS[severity]) });
    }
    this.pairs = pairs;
    this.lines = new THREE.LineSegments(
      // 12 arc segments plus a two-stroke arrowhead (chevron) per link.
      new THREE.BufferGeometry().setAttribute("position",new THREE.BufferAttribute(new Float32Array(pairs.length*(12+2)*6),3)),
      new THREE.LineBasicMaterial({ color: HOLO.cyan, transparent: true, opacity: 0.35, blending: THREE.AdditiveBlending, depthWrite: false }),
    );
    this.lines.raycast = () => {};
    this.content.add(this.lines);

    // Sparks travel from each link's source to its target (who started the process or the
    // connection), each with a fading tail pointing back where it came from.
    const sparks = pairs.length * PARTICLES_PER_EDGE;
    const count = sparks * TRAIL.length;
    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute('position', new THREE.BufferAttribute(new Float32Array(count * 3), 3));
    const colors = new Float32Array(count * 3);
    this.phases = new Float32Array(sparks);
    pairs.forEach((pair, index) => {
      for (let p = 0; p < PARTICLES_PER_EDGE; p += 1) {
        const spark = index * PARTICLES_PER_EDGE + p;
        this.phases[spark] = (p / PARTICLES_PER_EDGE + index * .173) % 1;
        TRAIL.forEach((level, k) => {
          const i = (spark * TRAIL.length + k) * 3;
          colors[i] = pair.color.r * level; colors[i + 1] = pair.color.g * level; colors[i + 2] = pair.color.b * level;
        });
      }
    });
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
    this.baseColors = colors.slice();
    this.flow = new THREE.Points(geometry, new THREE.PointsMaterial({
      size: 0.028,
      map: glowTexture(),
      vertexColors: true,
      transparent: true,
      opacity: 0.95,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }));
    this.flow.raycast = () => {};
    this.content.add(this.flow);
    this.applyHighlight();
    if (this.sphere) this.applySphere(); // a data refresh keeps the 360 view
  }

  /**
   * Mark indicators that other open alerts also hold: `byIndicator` maps a node id to those
   * alerts (relatedAlerts in related.js), or null to clear. Each marker is tappable
   * (kind 'relatedAlert') and joined to its node by a dashed line.
   */
  setRelated(byIndicator) {
    for (const marker of this.relatedMarkers) { marker.userData.sprite.material.map.dispose(); marker.userData.sprite.material.dispose(); }
    if (this.relatedLines) { this.relatedLines.geometry.dispose(); this.relatedLines.material.dispose(); }
    this.relatedGroup.clear();
    this.relatedMarkers = [];
    this.relatedLines = null;
    const entries = byIndicator ? [...byIndicator].filter(([id, alerts]) => alerts.length && this.nodeMeshes.has(id)).slice(0, 24) : [];
    for (const [nodeId, alerts] of entries) {
      const color = SEVERITY_COLORS[alerts[0].severity] || HOLO.cyanCss;
      const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: labelTexture(`⚠ ${alerts.length} other alert${alerts.length > 1 ? 's' : ''}`, { size: 30, color, mono: true }), transparent: true, depthWrite: false }));
      sprite.scale.set(0.3, 0.3 * (48 / 512), 1);
      sprite.raycast = () => {};
      const marker = new THREE.Mesh(PROXY, PROXY_MATERIAL);
      marker.scale.set(0.14, 0.035, 0.035);
      marker.userData = { kind: 'relatedAlert', nodeId, alerts, sprite };
      marker.userData.pickAs = marker; // like a label: the tap goes to the marker read, not the node behind it
      this.relatedGroup.add(marker, sprite);
      this.relatedMarkers.push(marker);
    }
    if (entries.length) {
      this.relatedLines = new THREE.LineSegments(
        new THREE.BufferGeometry().setAttribute('position', new THREE.BufferAttribute(new Float32Array(entries.length * 6), 3)),
        new THREE.LineDashedMaterial({ color: HOLO.cyan, dashSize: 0.022, gapSize: 0.014, transparent: true, opacity: 1, depthWrite: false }),
      );
      this.relatedLines.raycast = () => {};
      this.relatedGroup.add(this.relatedLines);
    }
    this.rebuildPicks();
    this.placeRelated();
  }

  /** Everything a ray can press: nodes, their labels, the handle, buttons, legend and related markers. */
  rebuildPicks() {
    this.pickList = [...this.nodeMeshes.values(), ...this.labels.map((label) => label.userData.hit).filter(Boolean), this.handle, ...this.buttons, ...(this.legendHits || []), ...(this.relatedMarkers || [])];
  }

  /** Keep each marker beside its node, out from the centre of the graph, and redraw the dashes. */
  placeRelated() {
    if (!this.relatedMarkers.length) return;
    const lines = this.relatedLines.geometry.attributes.position;
    const on = (id) => !this.highlight || this.highlight.has(id);
    this.relatedMarkers.forEach((marker, i) => {
      const node = this.nodeMeshes.get(marker.userData.nodeId);
      if (!node) return;
      const out = this.tmpMove.set(node.position.x, node.position.y, 0);
      if (out.lengthSq() < 1e-4) out.set(0, 1, 0); else out.normalize();
      marker.position.copy(node.position).addScaledVector(out, 0.24);
      marker.position.z += 0.02;
      marker.userData.sprite.position.copy(marker.position);
      marker.userData.sprite.material.opacity = this.opacity * (on(marker.userData.nodeId) ? 1 : 0.3);
      lines.setXYZ(i * 2, node.position.x, node.position.y, node.position.z);
      lines.setXYZ(i * 2 + 1, marker.position.x - out.x * 0.02, marker.position.y - out.y * 0.02 - 0.012, marker.position.z);
    });
    lines.needsUpdate = true;
    this.relatedLines.computeLineDistances();
    this.relatedLines.material.opacity = this.opacity;
  }

  paintSphere() {
    const label = this.sphere ? '◎ Back to the graph' : '◎ Constellation 360';
    this.sphereButton.material.map?.dispose();
    this.sphereButton.material.map = buttonTexture(label, HOLO.violet, { width: 720, height: 100, size: 32 });
    this.sphereButton.material.needsUpdate = true;
  }

  /**
   * Constellation 360: every indicator flies out to a sphere around the viewer (most severe in
   * front, links along the sphere), or back into the disc. `camera` gives the centre and heading.
   */
  setSphere(on, camera) {
    if (Boolean(on) === Boolean(this.sphere)) return;
    if (!on) {
      this.sphere = null;
      this.settleSeconds = SPHERE.seconds;
      this.setGraph(this.source || this.graph); // the disc layout, starting from where nodes are now
      this.paintSphere();
      return;
    }
    const eye = camera.getWorldPosition(new THREE.Vector3());
    const ahead = camera.getWorldDirection(new THREE.Vector3()).setY(0);
    if (ahead.lengthSq() < 1e-6) ahead.set(0, 0, -1);
    ahead.normalize();
    this.sphere = { eye, ahead, centre: this.content.worldToLocal(eye.clone()) };
    this.applySphere();
    this.paintSphere();
  }

  applySphere() {
    const { eye, ahead } = this.sphere;
    this.root.updateWorldMatrix(true, true);
    this.sphere.centre = this.content.worldToLocal(eye.clone());
    const right = new THREE.Vector3().crossVectors(ahead, new THREE.Vector3(0, 1, 0)).normalize();
    const order = sphereOrder([...this.nodeMeshes.values()].map((mesh) => mesh.userData.node));
    const dirs = sphereDirections(order.length);
    const world = new THREE.Vector3();
    order.forEach((node, i) => {
      const mesh = this.nodeMeshes.get(node.id);
      const [x, y, z] = dirs[i];
      // Viewer space (x right, y up, -z ahead) to the room, then into the graph's own space.
      world.copy(eye).addScaledVector(right, x * SPHERE.radius).addScaledVector(ahead, -z * SPHERE.radius);
      world.y += y * SPHERE.radius;
      mesh.userData.start.copy(mesh.position);
      mesh.userData.target.copy(this.content.worldToLocal(world));
    });
    for (const label of this.labels) {
      label.userData.base ||= label.scale.clone();
      label.scale.copy(label.userData.base).multiplyScalar(SPHERE.labelScale / this.worldScaleX());
    }
    this.settle = 0;
    this.settleSeconds = SPHERE.seconds;
  }

  worldScaleX() { this.root.updateWorldMatrix(true, false); return this.root.getWorldScale(this.worldScale).x || 1; }

  paintSort() {
    const label = SORT_MODES.find((mode) => mode.id === this.sortMode)?.label || 'Hubs';
    this.sortButton.material.map?.dispose();
    this.sortButton.material.map = buttonTexture(`Sort: ${label} ▸`, HOLO.cyanCss, { width: 516, height: 100, size: 30 });
    this.sortButton.material.needsUpdate = true;
  }

  /** Arrange the graph (see SORT_MODES). Dragged node positions are released. */
  setSort(mode) {
    if (!SORT_MODES.some((item) => item.id === mode)) return 'Hubs';
    this.sortMode = mode;
    this.pinned.clear();
    this.paintSort();
    this.setGraph(this.source || this.graph);
    return SORT_MODES.find((item) => item.id === mode).label;
  }

  /**
   * Keep only the indicators of one legend kind ('ip', 'server'…) from the current context, or
   * every indicator for null. The legend outlines the chosen kind. Returns how many are shown.
   */
  setKindFilter(kind) {
    this.kindFilter = legendLabel(kind) ? kind : null;
    if (!this.legendMaps.has(this.kindFilter)) this.legendMaps.set(this.kindFilter, legendTexture(this.kindFilter));
    this.legend.material.map = this.legendMaps.get(this.kindFilter);
    this.legend.material.needsUpdate = true;
    this.setGraph(this.source || this.graph);
    return this.graph.nodes.length;
  }

  /** Remove an indicator from the graph (until Reset). */
  hide(id) {
    this.hidden.add(id);
    this.extra.delete(id);
    this.setGraph(this.source || this.graph);
  }

  /** Add an indicator by hand; it joins the graph unlinked until a hunt links it. */
  addIndicator(entity) {
    const id = `${entity.type}:${entity.value}`;
    this.hidden.delete(id);
    if (!(this.source || this.graph).nodes.some((node) => node.id === id)) {
      this.extra.set(id, { id, type: entity.type, value: entity.value, alerts: [], maxSeverity: 'low', manual: true });
    }
    this.setGraph(this.source || this.graph);
    return id;
  }

  /** Removed and added indicators, for saving; restored with restoreEdits. */
  get edits() { return { hidden: [...this.hidden], added: [...this.extra.values()].map(({ type, value }) => ({ type, value })) }; }

  restoreEdits(edits) {
    if (!edits) return;
    for (const id of Array.isArray(edits.hidden) ? edits.hidden : []) if (typeof id === 'string' && id.length < 300) this.hidden.add(id);
    for (const entity of Array.isArray(edits.added) ? edits.added : []) {
      if (typeof entity?.type === 'string' && typeof entity?.value === 'string' && entity.value.length < 260) {
        const id = `${entity.type}:${entity.value}`;
        this.extra.set(id, { id, type: entity.type, value: entity.value, alerts: [], maxSeverity: 'low', manual: true });
      }
    }
  }

  clearEdits() {
    this.hidden.clear();
    this.extra.clear();
    this.setGraph(this.source || this.graph);
  }

  /** Move one node to a world point (while it is dragged) and pin it there. */
  moveNode(id, world) {
    const mesh = this.nodeMeshes.get(id);
    if (!mesh) return;
    const local = this.content.worldToLocal(this.tmpMove.copy(world));
    mesh.position.copy(local);
    mesh.userData.start.copy(local);
    mesh.userData.target.copy(local);
    if (!this.pinned.has(id)) this.pinned.set(id, new THREE.Vector3());
    this.pinned.get(id).copy(local);
  }

  /** Pinned node positions, for saving: [[id, [x, y, z]], ...]. */
  get pins() { return [...this.pinned].map(([id, p]) => [id, p.toArray().map((n) => Math.round(n * 1000) / 1000)]); }

  /** Restore saved pins (ignores anything malformed); takes effect on the next setGraph. */
  restorePins(list) {
    if (!Array.isArray(list)) return;
    for (const entry of list) {
      if (!Array.isArray(entry) || typeof entry[0] !== 'string' || !Array.isArray(entry[1])) continue;
      const [x, y, z] = entry[1];
      if ([x, y, z].every((n) => Number.isFinite(n) && Math.abs(n) < 5)) this.pinned.set(entry[0], new THREE.Vector3(x, y, z));
    }
  }

  /** Forget dragged positions and lay the graph out again. */
  clearPins() {
    this.pinned.clear();
    this.setGraph(this.source || this.graph);
  }

  setOpacity(value) {
    this.opacity = value;
    this.applyHighlight();
  }

  /** Emphasize nodes whose ids are in the set (null clears). */
  setHighlight(nodeIds, origin) {
    if (origin && this.nodeMeshes.has(origin)) {this.pulse.position.copy(this.nodeMeshes.get(origin).position);this.pulseAge=0;this.pulse.visible=true;}
    this.highlight = nodeIds ? new Set(nodeIds) : null;
    this.applyHighlight();
  }

  applyHighlight() {
    const on = (id) => !this.highlight || this.highlight.has(id);
    const o = this.opacity;
    this.title.material.opacity = o;
    this.grid.material.opacity = (this.highlight ? 0.1 : 0.16) * o;
    this.legend.material.opacity = 0.85 * o;
    this.base.setOpacity(o);
    if (this.flow) this.flow.material.opacity = 0.95 * o;
    for (const [id, mesh] of this.nodeMeshes) {
      const data=mesh.userData;
      data.sprite.material.opacity=o*(on(id)?1:.28);
      data.scale=this.highlight && on(id)?1.25:1;
    }
    for (const button of this.buttons) button.material.opacity = o;
    updateGraphLabels(this.labels, this.highlight, this.hoverId, o);
    if (this.lines) this.lines.material.opacity = (this.highlight ? 0.18 : 0.45) * o;
    if (this.flow) {
      const colors = this.flow.geometry.attributes.color;
      this.pairs.forEach((pair, index) => {
        const lit = on(pair.from) && on(pair.to) ? 1 : 0.06;
        for (let p = 0; p < PARTICLES_PER_EDGE * TRAIL.length; p += 1) {
          const i = (index * PARTICLES_PER_EDGE * TRAIL.length + p) * 3;
          for (let c = 0; c < 3; c += 1) colors.array[i + c] = this.baseColors[i + c] * lit;
        }
      });
      colors.needsUpdate = true;
    }
  }

  setHover(mesh) {
    const id = mesh?.userData.id ?? null;
    if (id === this.hoverId) return;
    this.hoverId = id;
    updateGraphLabels(this.labels, this.highlight, id, this.opacity);
  }

  update(dt,time,camera) {
    this.base.update(time);
    if (!this.flow) return;
    this.settle=Math.min(1,this.settle+(this.reduceMotion?1:dt/(this.settleSeconds||1)));
    if(this.settle>=1)this.settleSeconds=1;
    const grow=this.sphere?SPHERE.scale/this.worldScaleX():1; // far nodes are drawn larger
    const k=1-(1-this.settle)**3;
    for(const mesh of this.nodeMeshes.values()){
      const d=mesh.userData;
      mesh.position.lerpVectors(d.start,d.target,k);
      mesh.scale.setScalar(d.radius*(this.hoverId===d.id?1.5:d.scale)*grow);
      d.sprite.position.copy(mesh.position);
      d.sprite.scale.setScalar(mesh.scale.x*2.9);
    }
    if (this.settle < 1 || this.relatedMarkers.length) this.placeRelated();
    this.root.updateWorldMatrix(true,false);
    this.root.getWorldScale(this.worldScale);
    let count=0;
    // Screen space goes first to the hovered entity, then to hosts, then to the rest.
    for(let pass=0;pass<3;pass++) for(const label of this.labels){
      const d=label.userData,hovered=d.nodeId===this.hoverId;
      if((pass===0)!==hovered || (pass===1)!==(!hovered && d.hub))continue;
      label.visible=false;
      if(count>=12 || (!hovered && this.highlight && !this.highlight.has(d.nodeId))) continue;
      label.position.copy(d.mesh.position);label.position.y+=(d.mesh.userData.radius+.04)*grow;
      this.viewPoint.copy(label.position).applyMatrix4(this.root.matrixWorld).applyMatrix4(camera.matrixWorldInverse);
      const depth=-this.viewPoint.z;
      if(depth<=.05)continue;
      this.viewPoint.applyMatrix4(camera.projectionMatrix);
      const w=label.scale.x*this.worldScale.x*camera.projectionMatrix.elements[0]/(2*depth);
      const h=label.scale.y*this.worldScale.y*camera.projectionMatrix.elements[5]/(2*depth);
      const rect=d.rect;
      rect.left=this.viewPoint.x-w;rect.right=this.viewPoint.x+w;rect.top=this.viewPoint.y-h;rect.bottom=this.viewPoint.y+h;
      if(rect.right < -1 || rect.left>1 || rect.bottom < -1 || rect.top>1)continue;
      label.visible=reserveLabel(rect,this.placed,count);
      if(label.visible){count++;d.hit.position.copy(label.position);d.hit.scale.set(label.scale.x/2,label.scale.y/2,label.scale.x/2);}
      label.material.opacity=this.opacity*Math.min(1,2.2/depth);
    }
    if(this.pulse.visible){
      this.pulseAge+=dt;this.pulse.scale.setScalar(.4+3*this.pulseAge);
      this.pulse.material.opacity=Math.max(0,1-this.pulseAge)*this.opacity;
      this.pulse.visible=!this.reduceMotion && this.pulseAge<1;
    }
    const flow=this.flow.geometry.attributes.position, lines=this.lines.geometry.attributes.position;
    camera.getWorldPosition(this.eyeLocal);this.content.worldToLocal(this.eyeLocal);
    for(let j=0;j<this.pairs.length;j++){
      const pair=this.pairs[j],a=pair.a,b=pair.b, bend=.18*a.distanceTo(b);
      const base=j*(12+2), centre=this.sphere?this.sphere.centre:null;
      for(let i=0;i<12;i++){
        arcPoint(lines,(base+i)*2,a,b,bend,i/12,centre);arcPoint(lines,(base+i)*2+1,a,b,bend,(i+1)/12,centre);
      }
      // Arrowhead at 60% of the way, pointing from source to target, flat toward the viewer.
      arcPoint(this.arrowAttr,0,a,b,bend,0.6,centre);arcPoint(this.arrowAttr,1,a,b,bend,0.56,centre);
      const tip=this.arrowTip.fromBufferAttribute(this.arrowAttr,0),back=this.arrowBack.fromBufferAttribute(this.arrowAttr,1);
      const dir=this.arrowDir.subVectors(tip,back).normalize();
      const side=this.arrowSide.subVectors(this.eyeLocal,tip).cross(dir).normalize().multiplyScalar(0.016);
      const foot=back.copy(tip).addScaledVector(dir,-0.028);
      lines.setXYZ((base+12)*2,tip.x,tip.y,tip.z);lines.setXYZ((base+12)*2+1,foot.x+side.x,foot.y+side.y,foot.z+side.z);
      lines.setXYZ((base+13)*2,tip.x,tip.y,tip.z);lines.setXYZ((base+13)*2+1,foot.x-side.x,foot.y-side.y,foot.z-side.z);
      for(let i=0;i<PARTICLES_PER_EDGE;i++){
        const spark=j*PARTICLES_PER_EDGE+i;
        const head=(this.phases[spark]+time*pair.speed)%1;
        for(let k=0;k<TRAIL.length;k++) arcPoint(flow,spark*TRAIL.length+k,a,b,bend,Math.max(0,head-k*TRAIL_GAP),centre);
      }
    }
    this.flow.geometry.setDrawRange(0,flow.count);
    flow.needsUpdate=lines.needsUpdate=true;
    this.lines.frustumCulled=this.flow.frustumCulled=false;
  }

  level() {
    // Project the saved front direction onto the floor before restoring manual yaw.
    this.root.rotation.set(0, floorHeading(this.root.quaternion), 0);
  }

  /** Put the graph back where it started. */
  resetTransform() {
    this.root.position.copy(GRAPH_HOME);
    this.root.scale.setScalar(1);
    this.root.rotation.set(0, Math.atan2(-GRAPH_HOME.x, -GRAPH_HOME.z), 0);
  }

  get targets() { return this.pickList; }
}
