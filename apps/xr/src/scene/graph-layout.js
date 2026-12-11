// Hub-and-orbit layout: hosts sit on an inner ring, the entities seen with one host orbit it
// on the outward side, entities shared by several hosts sit between them, and the rest form an
// outer ring. The result is a disc facing the analyst (x right, y up) with a little depth per
// entity type, so it reads like a diagram rather than a hairball. Sorted ids and fixed
// arithmetic make it deterministic: the same alerts always give the same picture.
const DEPTH = { host: 0, user: 0.07, ip: 0.05, domain: 0.09, process: -0.05, file: -0.08, hash: -0.1 };
const TYPE_ORDER = ['user', 'process', 'file', 'hash', 'ip', 'domain'];
const HUB_RING = 0.24, ORBIT = 0.15, OUTER = 0.46, MIN_GAP = 0.07;

export function graphLayout(nodes, edges, radius = 0.5) {
  const ids = nodes.map(node => node.id).sort();
  const byId = new Map(nodes.map(node => [node.id, node]));
  const near = new Map(ids.map(id => [id, new Set()]));
  const link = (a, b) => { if (a !== b && near.has(a) && near.has(b)) { near.get(a).add(b); near.get(b).add(a); } };
  for (const edge of edges) link(edge.from, edge.to);
  const byAlert = new Map();
  for (const id of ids) for (const alert of byId.get(id).alerts || []) {
    if (!byAlert.has(alert)) byAlert.set(alert, []);
    byAlert.get(alert).push(id);
  }
  for (const group of byAlert.values()) for (let i = 0; i < group.length; i++) for (let j = i + 1; j < group.length; j++) link(group[i], group[j]);

  const typeOf = id => byId.get(id).type;
  let hubs = ids.filter(id => typeOf(id) === 'host');
  if (!hubs.length) hubs = [...ids].sort((a, b) => near.get(b).size - near.get(a).size || (a < b ? -1 : 1)).slice(0, Math.min(3, ids.length)).sort();
  const hubSet = new Set(hubs);
  const points = new Map();
  const ring = hubs.length === 1 ? 0 : hubs.length === 2 ? HUB_RING * 0.8 : HUB_RING;
  hubs.forEach((id, i) => {
    const angle = Math.PI / 2 - i * 2 * Math.PI / hubs.length;
    points.set(id, [ring * Math.cos(angle), ring * Math.sin(angle), DEPTH[typeOf(id)] ?? 0]);
  });

  const order = (a, b) => (TYPE_ORDER.indexOf(typeOf(a)) - TYPE_ORDER.indexOf(typeOf(b))) || (a < b ? -1 : 1);
  const single = new Map(hubs.map(id => [id, []]));
  const shared = new Map();
  const loose = [];
  for (const id of ids) {
    if (hubSet.has(id)) continue;
    const mine = [...near.get(id)].filter(other => hubSet.has(other)).sort();
    if (mine.length === 1) single.get(mine[0]).push(id);
    else if (mine.length > 1) { const key = mine.join('|'); if (!shared.has(key)) shared.set(key, []); shared.get(key).push(id); }
    else loose.push(id);
  }

  for (const [hub, children] of single) {
    children.sort(order);
    const [hx, hy] = points.get(hub);
    const centred = Math.hypot(hx, hy) < 1e-6;
    const facing = centred ? Math.PI / 2 : Math.atan2(hy, hx);
    const span = centred ? 2 * Math.PI : Math.min(Math.PI * 1.25, 0.55 * Math.max(1, children.length));
    const crowded = children.length > (centred ? 9 : 5);
    children.forEach((id, i) => {
      const step = centred ? i / children.length : (children.length === 1 ? 0.5 : i / (children.length - 1));
      const angle = facing + (step - (centred ? 0 : 0.5)) * span;
      const r = ORBIT * (crowded && i % 2 ? 1.45 : 1);
      points.set(id, [hx + r * Math.cos(angle), hy + r * Math.sin(angle), DEPTH[typeOf(id)] ?? 0]);
    });
  }
  for (const key of [...shared.keys()].sort()) {
    const members = shared.get(key).sort(order);
    const anchors = key.split('|').map(id => points.get(id));
    const mx = anchors.reduce((sum, p) => sum + p[0], 0) / anchors.length * 0.45;
    const my = anchors.reduce((sum, p) => sum + p[1], 0) / anchors.length * 0.45;
    const length = Math.hypot(mx, my) || 1;
    members.forEach((id, i) => {
      const offset = (i - (members.length - 1) / 2) * MIN_GAP;
      points.set(id, [mx - (my / length) * offset, my + (mx / length) * offset, DEPTH[typeOf(id)] ?? 0]);
    });
  }
  loose.sort(order).forEach((id, i) => {
    const angle = Math.PI / 2 + (i + 0.5) * 2 * Math.PI / loose.length;
    points.set(id, [OUTER * Math.cos(angle), OUTER * Math.sin(angle), DEPTH[typeOf(id)] ?? 0]);
  });

  // Push apart anything closer than MIN_GAP on the disc; hubs move half as much.
  for (let step = 0; step < 40; step++) {
    let moved = false;
    for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
      const a = points.get(ids[i]), b = points.get(ids[j]);
      let dx = b[0] - a[0], dy = b[1] - a[1];
      let d = Math.hypot(dx, dy);
      if (d >= MIN_GAP) continue;
      if (d < 1e-6) { dx = Math.cos(i + j); dy = Math.sin(i + j); d = 1; }
      const push = (MIN_GAP - d) / 2;
      const wa = hubSet.has(ids[i]) ? 0.5 : 1, wb = hubSet.has(ids[j]) ? 0.5 : 1;
      a[0] -= dx / d * push * wa; a[1] -= dy / d * push * wa;
      b[0] += dx / d * push * wb; b[1] += dy / d * push * wb;
      moved = true;
    }
    if (!moved) break;
  }
  const extent = Math.max(0.001, ...[...points.values()].map(p => Math.hypot(...p)));
  const scale = Math.min(1, radius / extent);
  return new Map(ids.map(id => [id, points.get(id).map(n => n * scale)]));
}

// ---- Sort orders (the graph's Sort button) ------------------------------------------------------

export const SORT_MODES = [
  { id: 'hubs', label: 'Hubs', hint: 'hosts on a ring, their indicators around them' },
  { id: 'star', label: 'Star', hint: 'the most connected indicator in the middle' },
  { id: 'constellation', label: 'Constellation', hint: 'a 3D star field; linked indicators pull together' },
  { id: 'tree', label: 'Tree', hint: 'top-down from who started things' },
  { id: 'line', label: 'Linear', hint: 'one line, left to right: user, host, process, address, domain' },
  { id: 'circle', label: 'Circle', hint: 'everything on one ring, grouped by type' },
  { id: 'type', label: 'Type', hint: 'a column per indicator type' },
  { id: 'severity', label: 'Severity', hint: 'rings by alert severity, critical in the middle' },
];
const FLOW = { user: 0, host: 1, process: 2, file: 3, hash: 3, ip: 4, domain: 5 };
const byFlow = (a, b) => (FLOW[a.type] ?? 3) - (FLOW[b.type] ?? 3) || (a.value < b.value ? -1 : a.value > b.value ? 1 : 0);
const degrees = (nodes, edges) => {
  const degree = new Map(nodes.map((node) => [node.id, 0]));
  for (const edge of edges) for (const id of [edge.from, edge.to]) if (degree.has(id)) degree.set(id, degree.get(id) + 1);
  return degree;
};

/** One indicator in the middle (the most connected), the rest on one or two rings around it. */
export function starLayout(nodes, edges, radius = 0.5) {
  const degree = degrees(nodes, edges);
  const sorted = [...nodes].sort((a, b) => degree.get(b.id) - degree.get(a.id) || (a.id < b.id ? -1 : 1));
  const out = new Map();
  if (!sorted.length) return out;
  out.set(sorted[0].id, [0, 0, 0.08]);
  const rest = sorted.slice(1).sort(byFlow);
  const inner = rest.length > 18 ? Math.ceil(rest.length * 0.4) : rest.length;
  rest.forEach((node, i) => {
    const ring = i < inner ? 0 : 1, count = ring ? rest.length - inner : inner, k = ring ? i - inner : i;
    const angle = Math.PI / 2 + (k / Math.max(1, count)) * Math.PI * 2 + ring * 0.2;
    const r = radius * (ring ? 0.95 : rest.length > 18 ? 0.55 : 0.8);
    out.set(node.id, [r * Math.cos(angle), r * Math.sin(angle), DEPTH[node.type] ?? 0]);
  });
  return out;
}

/** Everything on one ring, grouped by type in flow order. */
export function circleLayout(nodes, radius = 0.5) {
  const out = new Map();
  [...nodes].sort(byFlow).forEach((node, i, list) => {
    const angle = Math.PI / 2 - (i / Math.max(1, list.length)) * Math.PI * 2;
    out.set(node.id, [radius * 0.92 * Math.cos(angle), radius * 0.92 * Math.sin(angle), 0]);
  });
  return out;
}

/** One line, left to right in flow order; long lines wrap onto rows. */
export function lineLayout(nodes, radius = 0.5) {
  const out = new Map();
  const sorted = [...nodes].sort(byFlow);
  const perRow = Math.max(1, Math.min(12, Math.ceil(sorted.length / Math.ceil(sorted.length / 12))));
  const rows = Math.ceil(sorted.length / perRow);
  sorted.forEach((node, i) => {
    const row = Math.floor(i / perRow), column = i % perRow;
    const x = perRow === 1 ? 0 : -radius * 0.95 + (column * radius * 1.9) / (perRow - 1);
    const y = rows === 1 ? 0 : radius * 0.6 - (row * radius * 1.2) / (rows - 1);
    out.set(node.id, [x, y + (column % 2 ? -0.03 : 0.03), DEPTH[node.type] ?? 0]);
  });
  return out;
}

/** Top-down tree: roots are indicators nothing points at; each link goes one level down. */
export function treeLayout(nodes, edges, radius = 0.5) {
  const ids = new Set(nodes.map((node) => node.id));
  const children = new Map(nodes.map((node) => [node.id, []]));
  const incoming = new Map(nodes.map((node) => [node.id, 0]));
  for (const edge of edges) {
    if (!ids.has(edge.from) || !ids.has(edge.to) || edge.from === edge.to) continue;
    children.get(edge.from).push(edge.to);
    incoming.set(edge.to, incoming.get(edge.to) + 1);
  }
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const order = (a, b) => byFlow(byId.get(a), byId.get(b));
  let roots = nodes.filter((node) => incoming.get(node.id) === 0).map((node) => node.id).sort(order);
  if (!roots.length && nodes.length) roots = [[...nodes].sort(byFlow)[0].id];
  const level = new Map();
  const queue = roots.map((id) => [id, 0]);
  while (queue.length) {
    const [id, depth] = queue.shift();
    if (level.has(id)) continue;
    level.set(id, depth);
    for (const child of children.get(id).sort(order)) if (!level.has(child)) queue.push([child, depth + 1]);
  }
  for (const node of [...nodes].sort(byFlow)) if (!level.has(node.id)) level.set(node.id, 0); // cycles and leftovers
  const levels = [];
  for (const [id, depth] of level) (levels[depth] ||= []).push(id);
  const out = new Map();
  levels.forEach((list, depth) => {
    list.sort(order).forEach((id, i) => {
      const x = list.length === 1 ? 0 : -radius * 0.95 + (i * radius * 1.9) / (list.length - 1);
      const y = levels.length === 1 ? 0 : radius * 0.9 - (depth * radius * 1.8) / (levels.length - 1);
      out.set(id, [x, y + (i % 2 ? -0.025 : 0.025), DEPTH[byId.get(id).type] ?? 0]);
    });
  });
  return out;
}

/** A 3D star field inside a sphere: linked indicators pull together, all of them push apart. */
export function constellationLayout(nodes, edges, radius = 0.5) {
  const ids = nodes.map((node) => node.id).sort();
  const seed = (id) => { let h = 2166136261; for (const ch of id) h = Math.imul(h ^ ch.charCodeAt(0), 16777619); return () => { h = Math.imul(h ^ (h >>> 15), 2246822507); return (h >>> 0) / 4294967296 - 0.5; }; };
  const points = new Map(ids.map((id) => { const r = seed(id); return [id, [r(), r(), r()]]; }));
  // Sorted, so the same graph always settles the same way whatever order the edges arrive in.
  const links = edges.filter((edge) => points.has(edge.from) && points.has(edge.to)).sort((a, b) => (a.from + a.to < b.from + b.to ? -1 : 1));
  for (let step = 0; step < 60; step++) {
    const force = new Map(ids.map((id) => [id, points.get(id).map((v) => -0.06 * v)]));
    for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
      const a = points.get(ids[i]), b = points.get(ids[j]);
      const d2 = Math.max(0.003, (a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2);
      for (let k = 0; k < 3; k++) { const f = (0.01 * (a[k] - b[k])) / d2; force.get(ids[i])[k] += f; force.get(ids[j])[k] -= f; }
    }
    for (const edge of links) {
      const a = points.get(edge.from), b = points.get(edge.to);
      for (let k = 0; k < 3; k++) { const f = 0.12 * (a[k] - b[k]); force.get(edge.from)[k] -= f; force.get(edge.to)[k] += f; }
    }
    for (const id of ids) points.get(id).forEach((v, k, p) => { p[k] = v + force.get(id)[k] * 0.25; });
  }
  const extent = Math.max(0.001, ...[...points.values()].map((p) => Math.hypot(...p)));
  const out = new Map();
  for (const [id, p] of points) out.set(id, [(p[0] / extent) * radius, (p[1] / extent) * radius, (p[2] / extent) * radius * 0.8]);
  return out;
}
const TYPE_COLUMNS = ['user', 'host', 'process', 'file', 'hash', 'ip', 'domain'];
const SEVERITY_RINGS = { critical: 0.12, high: 0.24, medium: 0.36, low: 0.48 };

/** Columns by indicator type (users, hosts, processes, ...), each sorted by name. */
export function typeLayout(nodes, radius = 0.5) {
  const columns = TYPE_COLUMNS.filter((type) => nodes.some((node) => node.type === type));
  for (const node of nodes) if (!columns.includes(node.type)) columns.push(node.type);
  const out = new Map();
  const width = radius * 1.7, height = radius * 1.7;
  columns.forEach((type, c) => {
    const list = nodes.filter((node) => node.type === type).sort((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
    const x = columns.length === 1 ? 0 : -width / 2 + (c * width) / (columns.length - 1);
    const perColumn = Math.max(1, Math.ceil(list.length / Math.ceil(list.length / 12)));
    list.forEach((node, i) => {
      const sub = Math.floor(i / perColumn), row = i % perColumn;
      const y = height / 2 - (perColumn === 1 ? height / 2 : (row * height) / (perColumn - 1));
      out.set(node.id, [x + sub * 0.05, y, DEPTH[type] ?? 0]);
    });
  });
  return out;
}

/** Rings by the most severe alert an indicator is in: critical at the centre, low outside. */
export function severityLayout(nodes, radius = 0.5) {
  const out = new Map();
  for (const [severity, r] of Object.entries(SEVERITY_RINGS)) {
    const list = nodes.filter((node) => (SEVERITY_RINGS[node.maxSeverity] ? node.maxSeverity : 'low') === severity)
      .sort((a, b) => (a.type + a.value < b.type + b.value ? -1 : 1));
    list.forEach((node, i) => {
      const angle = Math.PI / 2 + (i / Math.max(1, list.length)) * Math.PI * 2;
      out.set(node.id, [r * (radius / 0.5) * Math.cos(angle), r * (radius / 0.5) * Math.sin(angle), DEPTH[node.type] ?? 0]);
    });
  }
  return out;
}

/** Positions for a sort mode (falls back to hubs). */
export function layoutFor(mode, nodes, edges, radius = 0.5) {
  if (mode === 'type') return typeLayout(nodes, radius);
  if (mode === 'severity') return severityLayout(nodes, radius);
  if (mode === 'star') return starLayout(nodes, edges, radius);
  if (mode === 'circle') return circleLayout(nodes, radius);
  if (mode === 'line') return lineLayout(nodes, radius);
  if (mode === 'tree') return treeLayout(nodes, edges, radius);
  if (mode === 'constellation') return constellationLayout(nodes, edges, radius);
  return graphLayout(nodes, edges, radius);
}

/** Ids of the hub nodes the layout put on the inner ring (hosts, or the best-connected nodes). */
export function graphHubs(nodes) {
  return new Set(nodes.filter(node => node.type === 'host').map(node => node.id));
}

// Rectangles are expressed in normalized display coordinates; the first one has priority.
export function reserveLabel(rect,placed,count) {
  for(let i=0;i<count;i++){
    const other=placed[i];
    if(rect.left<other.right && rect.right>other.left && rect.top<other.bottom && rect.bottom>other.top) return false;
  }
  placed[count]=rect;
  return true;
}

/**
 * Constellation 360 (0.9.2): directions around the viewer for `count` nodes, in viewer space
 * (x right, y up, -z ahead), unit length. Points follow a Fibonacci spiral over a band of
 * elevations (from `low` to `high` radians) all the way around, and come back ordered by how close
 * they are to straight ahead at eye level, so the first nodes (the most severe) land in front.
 */
export function sphereDirections(count, { low = -0.42, high = 0.78 } = {}) {
  const out = [];
  if (count <= 0) return out;
  const golden = Math.PI * (3 - Math.sqrt(5));
  const sinLow = Math.sin(low), sinHigh = Math.sin(high);
  for (let i = 0; i < count; i++) {
    const y = sinLow + (sinHigh - sinLow) * ((i + 0.5) / count);
    const r = Math.sqrt(1 - y * y);
    const azimuth = i * golden;
    out.push([r * Math.sin(azimuth), y, -r * Math.cos(azimuth)]);
  }
  // Ahead and level first: smallest angle to (0, 0, -1).
  return out.sort((a, b) => a[2] - b[2] || a[0] - b[0]);
}

/** Order nodes for the 360 view: most severe first, then most alerts, then id (deterministic). */
export function sphereOrder(nodes) {
  const rank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return [...nodes].sort((a, b) => (rank[b.maxSeverity] ?? 0) - (rank[a.maxSeverity] ?? 0) || (b.alerts?.length || 0) - (a.alerts?.length || 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
