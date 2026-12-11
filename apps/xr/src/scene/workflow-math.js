// Playbook workflow: the steps of a playbook (the YAML files on the gateway, served as JSON by
// GET /api/playbooks/<id>) laid out as a flowchart, top to bottom, with the state of a run on it.
//
// No three.js and no canvas here, so node can test it. The panel (huntpanel.js, view
// "workflow") turns the layers and lanes into pixels.
//
// - Layer: the longest path from the first step (a playbook has no loops: playbooks.mjs refuses
//   them), so every arrow points down. One END node closes the chart.
// - Lane: the order inside a layer, by the average lane of the steps that lead to it, so the
//   branches of a question stay side by side and arrows cross as little as possible.
// - State: done, skipped, current, next (one step away from the current one), pending (still
//   reachable), bypassed (no longer reachable on this run) and, with no run, idle.

export const END = 'end';

const targetsOf = (step) => (step.kind === 'ask' ? (step.options || []).map((option) => option.next) : [step.next || END]);

/**
 * Lay out `playbook` ({ steps: [{ id, kind, title, next, options }] }) with the state of `run`
 * ({ current, done, abandoned, path: [{ step, outcome, at, by }] }, or null).
 * Returns { nodes, edges, layers, lanes, current, done }.
 */
export function layoutWorkflow(playbook, run = null) {
  const steps = playbook?.steps || [];
  if (!steps.length) return { nodes: [], edges: [], layers: 0, lanes: 0, current: null, done: false };
  const byId = new Map(steps.map((step) => [step.id, step]));

  // Layer: longest path from the first step. Steps no path reaches (refused by the gateway) go
  // after their position in the file so the chart still draws.
  const layer = new Map([[steps[0].id, 0]]);
  const order = topological(steps, byId);
  for (const id of order) {
    if (!layer.has(id)) layer.set(id, 0);
    for (const target of targetsOf(byId.get(id))) {
      if (target === END || !byId.has(target)) continue;
      layer.set(target, Math.max(layer.get(target) ?? 0, layer.get(id) + 1));
    }
  }
  const last = Math.max(...layer.values()) + 1;
  layer.set(END, last);

  // Lanes: each layer ordered by the average lane of its parents (file order breaks ties).
  const parents = new Map([...byId.keys(), END].map((id) => [id, []]));
  for (const step of steps) for (const target of targetsOf(step)) if (parents.has(target)) parents.get(target).push(step.id);
  const fileIndex = new Map(steps.map((step, index) => [step.id, index]));
  fileIndex.set(END, steps.length);
  const lane = new Map();
  const rows = [];
  for (let l = 0; l <= last; l++) {
    const ids = [...layer.entries()].filter(([, value]) => value === l).map(([id]) => id);
    const weight = (id) => {
      const seen = parents.get(id).filter((parent) => lane.has(parent));
      // A parent's position across its own row, 0 (left) to 1 (right).
      const across = (parent) => (lane.get(parent) + 0.5) / rows[layer.get(parent)].length;
      return seen.length ? seen.reduce((sum, parent) => sum + across(parent), 0) / seen.length : fileIndex.get(id) / steps.length;
    };
    ids.sort((a, b) => weight(a) - weight(b) || fileIndex.get(a) - fileIndex.get(b));
    ids.forEach((id, index) => lane.set(id, index));
    rows.push(ids);
  }

  // State of the run.
  const walked = (run?.path || []).map((entry) => entry.step);
  const outcome = new Map((run?.path || []).map((entry) => [entry.step, entry]));
  const current = run && !run.done ? run.current : null;
  const reachable = new Set();
  if (current) {
    const queue = [current];
    while (queue.length) {
      const id = queue.shift();
      if (reachable.has(id)) continue;
      reachable.add(id);
      if (id !== END && byId.has(id)) queue.push(...targetsOf(byId.get(id)));
    }
  }
  const nextIds = new Set(current && byId.has(current) ? targetsOf(byId.get(current)) : []);
  const stateOf = (id) => {
    if (!run) return 'idle';
    if (id === current) return 'current';
    if (outcome.has(id)) return outcome.get(id).outcome === 'Skipped' ? 'skipped' : 'done';
    if (id === END) return run.done && !run.abandoned ? 'done' : nextIds.has(END) ? 'next' : reachable.has(END) ? 'pending' : 'bypassed';
    if (nextIds.has(id)) return 'next';
    return reachable.has(id) ? 'pending' : 'bypassed';
  };

  const nodes = [...byId.values()].map((step) => ({
    id: step.id, kind: step.kind, title: step.title || step.id, help: step.help || '', step,
    layer: layer.get(step.id), lane: lane.get(step.id), lanes: rows[layer.get(step.id)].length,
    state: stateOf(step.id), outcome: outcome.get(step.id) || null,
  }));
  nodes.push({ id: END, kind: 'end', title: 'End', help: '', step: null, layer: last, lane: 0, lanes: rows[last].length, state: stateOf(END), outcome: null });

  // Arrows: one per next (one per option for a question), the walked ones marked.
  const sequence = [...walked, ...(current ? [current] : run?.done && !run.abandoned ? [END] : [])];
  const taken = new Set(sequence.slice(1).map((id, index) => `${sequence[index]}>${id}`));
  const edges = [];
  for (const step of steps) {
    const labels = step.kind === 'ask' ? step.options.map((option) => option.label) : [''];
    targetsOf(step).forEach((target, index) => {
      if (!layer.has(target)) return;
      const from = step.id;
      const state = taken.has(`${from}>${target}`) ? 'taken' : from === current ? 'next' : (reachable.has(from) || !run) ? 'open' : 'closed';
      edges.push({ from, to: target, label: labels[index] || '', option: step.kind === 'ask' ? index : null, state });
    });
  }
  return { nodes, edges, layers: last + 1, lanes: Math.max(...rows.map((row) => row.length)), current, done: Boolean(run?.done) };
}

/** Steps in an order where every step comes after the steps that lead to it (Kahn). */
function topological(steps, byId) {
  const indegree = new Map(steps.map((step) => [step.id, 0]));
  for (const step of steps) for (const target of targetsOf(step)) if (indegree.has(target)) indegree.set(target, indegree.get(target) + 1);
  const queue = steps.filter((step) => indegree.get(step.id) === 0).map((step) => step.id);
  const out = [];
  while (queue.length) {
    const id = queue.shift();
    out.push(id);
    for (const target of targetsOf(byId.get(id))) {
      if (!indegree.has(target)) continue;
      indegree.set(target, indegree.get(target) - 1);
      if (indegree.get(target) === 0) queue.push(target);
    }
  }
  // A loop (refused by the gateway) leaves steps out: add them in file order.
  for (const step of steps) if (!out.includes(step.id)) out.push(step.id);
  return out;
}

/**
 * Which layers fit on screen: all of them, or a window of `fit` layers that keeps `focus` (the
 * current step's layer) in view, moved by `scroll` layers.
 */
export function visibleLayers(layers, fit, focus = 0, scroll = 0) {
  if (layers <= fit) return { first: 0, count: layers, more: { up: false, down: false } };
  const start = Math.max(0, Math.min(layers - fit, focus - Math.floor(fit / 3) + scroll));
  return { first: start, count: fit, more: { up: start > 0, down: start + fit < layers } };
}
