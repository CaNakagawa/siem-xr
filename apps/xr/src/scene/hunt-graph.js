// Pure helpers for Hunt mode (no three.js import, so node:test can load them).

const KEY = (entity) => `${entity.type}:${entity.value}`;
// Who acts on whom: a user starts a process on a host, the process connects from a source
// address to a destination, which resolves a domain. Links point from left to right here, so the
// sparks on them travel in that direction. Same-rank indicators keep their column order
// (source address before destination).
export const FLOW_RANK = { user: 0, host: 1, process: 2, file: 3, hash: 3, ip: 4, domain: 5 };
const rank = (id) => FLOW_RANK[id.slice(0, id.indexOf(':'))] ?? 3;

/**
 * Grow the investigation graph with one hunt result: the subject (if any), every indicator in
 * the result rows, links between indicators seen in the same row, and links from the subject to
 * each of them. `graph` is the previous { nodes, edges } (or null). The shape is what the entity
 * graph draws: nodes { id, type, value, alerts, maxSeverity }, edges { from, to }.
 */
export function mergeHuntGraph(graph, result, limit = 60, perRun = PER_RUN) {
  const nodes = new Map((graph?.nodes || []).map((node) => [node.id, { ...node, alerts: [...node.alerts] }]));
  const edges = new Map((graph?.edges || []).map((edge) => [`${edge.from}->${edge.to}`, edge]));
  // One hunt adds at most `perRun` new indicators, nearest the alert's time first, so a busy
  // host's 200 process rows do not bury the investigation. The rest stay in the results table.
  let added = 0;
  const skipped = new Set();
  const add = (entity, tag, severity, always = false) => {
    const id = KEY(entity);
    if (!nodes.has(id)) {
      if (nodes.size >= limit || (!always && added >= perRun)) { skipped.add(id); return null; }
      nodes.set(id, { id, type: entity.type, value: entity.value, alerts: [], maxSeverity: severity });
      if (!always) added++;
    }
    const node = nodes.get(id);
    if (!node.alerts.includes(tag)) node.alerts.push(tag);
    if (severity === 'high') node.maxSeverity = 'high';
    return id;
  };
  const link = (from, to) => { if (from && to && from !== to && !edges.has(`${to}->${from}`)) edges.set(`${from}->${to}`, { from, to }); };
  const oriented = (a, b) => (rank(a) <= rank(b) ? link(a, b) : link(b, a));
  const run = `${result.hunt}#${graph?.runs ?? 0}`;
  const subject = result.subject ? add(result.subject, run, 'high', true) : null;
  const rows = result.rows || [];
  const processOf = [];
  for (const index of rowOrder(result)) {
    const row = rows[index];
    const tag = `${run}/${index}`;
    const ids = (row.entities || []).map((entity) => add(entity, tag, 'medium')).filter(Boolean)
      .map((id, order) => ({ id, order })).sort((a, b) => rank(a.id) - rank(b.id) || a.order - b.order).map((item) => item.id);
    for (let i = 1; i < ids.length; i++) link(ids[i - 1], ids[i]);
    processOf[index] = ids.find((id) => id.startsWith('process:'));
    if (result.tree) {
      // Process tree: parent process -> child process (the nearest row above, one level up).
      for (let up = index - 1; up >= 0; up--) {
        if (rows[up].depth === (row.depth ?? 0) - 1) { link(processOf[up], processOf[index]); break; }
      }
    } else if (subject) {
      for (const id of ids) oriented(subject, id);
    }
  }
  for (const id of nodes.keys()) skipped.delete(id);
  return { nodes: [...nodes.values()], edges: [...edges.values()], runs: (graph?.runs ?? 0) + 1, lastRun: { added, skipped: skipped.size } };
}

/** New indicators one hunt may add to the graph. */
export const PER_RUN = 12;

/**
 * The order rows are merged in: a process tree keeps its order (parents before children); a
 * result anchored on an alert goes nearest that time first; anything else keeps its order.
 */
export function rowOrder(result) {
  const rows = result.rows || [];
  const order = rows.map((_, index) => index);
  const at = Date.parse(result.window?.at || '');
  const column = (result.columns || []).findIndex((c) => c.label === 'Time');
  if (result.tree || !Number.isFinite(at) || column < 0) return order;
  const distance = (index) => { const t = Date.parse(rows[index].cells?.[column] || ''); return Number.isFinite(t) ? Math.abs(t - at) : Infinity; };
  return order.sort((a, b) => distance(a) - distance(b) || a - b);
}

/** What the results panel says about the searched window. */
export function windowLabel(window) {
  if (!window) return '';
  if (!window.from) return `last ${window.hours} h`;
  const when = (iso) => String(iso).slice(5, 16).replace('T', ' ');
  return `${when(window.from)} to ${when(window.to)} UTC · around the alert at ${when(window.at)}`;
}

/** The window of rows a scrolled table shows: { start, end, canUp, canDown }. */
export function tableWindow(total, offset, visible) {
  const start = Math.max(0, Math.min(offset, Math.max(0, total - visible)));
  const end = Math.min(total, start + visible);
  return { start, end, canUp: start > 0, canDown: end < total };
}

/** Lookup types offered in Hunt mode, with a hint for what to type. */
export const LOOKUPS = [
  { type: 'ip', label: 'IP address', hint: '10.20.0.15' },
  { type: 'user', label: 'User', hint: 'CORP\\svc-backup' },
  { type: 'host', label: 'Host', hint: 'WS-FIN-07' },
  { type: 'process', label: 'Process', hint: 'powershell.exe' },
  { type: 'hash', label: 'Hash', hint: 'sha256' },
  { type: 'domain', label: 'Domain', hint: 'example.com' },
];
