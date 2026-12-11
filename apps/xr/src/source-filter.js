// Alert source filter (no three.js import, so node:test can load it). The tabs above the header
// show all alerts, only those from one SIEM, or OTHERS: every source without a tab of its own
// (the demo fixtures, the EDR lab, connectors added later). 0.9.2: the entity graph follows the
// chosen tab too (filterGraph), so a crowded graph thins out to that source's indicators.
// The labeled example alerts (source "examples") show only under their own EXAMPLES tab: they
// are never counted or listed under ALL or OTHERS, so ALL holds real alerts only.
// Only configured integrations get a tab (availableTabs): a SIEM tab appears when the gateway
// reports that connector, OTHERS when an unnamed source exists, and EXAMPLES only in training
// mode, so the normal mode has no way to show the example alerts.

export const SOURCE_TABS = [
  { id: 'all', label: 'ALL' },
  { id: 'elastic', label: 'ELASTIC' },
  { id: 'splunk', label: 'SPLUNK' },
  { id: 'wazuh', label: 'WAZUH' },
  { id: 'sentinel', label: 'SENTINEL' },
  { id: 'others', label: 'OTHERS' },
  { id: 'examples', label: 'EXAMPLES' },
];
const NAMED = new Set(['elastic', 'splunk', 'wazuh', 'sentinel', 'examples']); // sources with a tab of their own
const SEPARATE = new Set(['examples']); // sources kept out of ALL

/**
 * The tabs to draw for the configured sources (the gateway's /api/sources list): ALL, one per
 * configured SIEM, OTHERS when some other source (EDR lab, demo fixtures) is configured, and
 * EXAMPLES only when `training` is on and the gateway keeps example alerts.
 */
export function availableTabs(sources = [], { training = false } = {}) {
  const names = new Set(sources.map((source) => String(source.name).toLowerCase()));
  return SOURCE_TABS.filter((tab) => {
    if (tab.id === 'all') return true;
    if (tab.id === 'examples') return training && names.has('examples');
    if (tab.id === 'others') return [...names].some((name) => !NAMED.has(name));
    return names.has(tab.id);
  });
}

/** A stored or requested tab id, or 'all' for anything unknown or not offered (`tabs`). */
export function sourceTab(id, tabs = SOURCE_TABS) {
  return tabs.some((tab) => tab.id === id) ? id : 'all';
}

/** Alerts the current mode may show at all: the examples only in training mode. */
export function forMode(alerts, training) {
  return training ? alerts : alerts.filter((alert) => String(alert.source).toLowerCase() !== 'examples');
}

/** True when `alert` belongs under tab `id`. */
export function matchesSource(alert, id) {
  const source = String(alert?.source || '').toLowerCase();
  if (id === 'others') return !NAMED.has(source);
  if (id === 'all') return !SEPARATE.has(source);
  return source === id;
}

/** Open (not closed) alerts per tab: { all, elastic, splunk, wazuh, sentinel, others, examples }. */
export function sourceCounts(alerts) {
  const counts = Object.fromEntries(SOURCE_TABS.map((tab) => [tab.id, 0]));
  for (const alert of alerts) {
    if (alert.status === 'closed') continue;
    for (const tab of SOURCE_TABS) if (matchesSource(alert, tab.id)) counts[tab.id] += 1;
  }
  return counts;
}

/** A connector's state for the tab's status dot: true (ok), false (error) or null (not configured). */
export function sourceHealth(sources, id) {
  const pick = id === 'all' ? sources.filter((source) => !SEPARATE.has(String(source.name).toLowerCase())) : id === 'others' ? sources.filter((source) => !NAMED.has(String(source.name).toLowerCase())) : null;
  if (pick) return pick.some((source) => source.ok) ? true : pick.some((source) => source.ok === false) ? false : null;
  const source = sources.find((entry) => String(entry.name).toLowerCase() === id);
  return source ? (source.ok ?? null) : null;
}

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * The entity graph for one tab: only indicators of the given alerts, each node's and link's
 * alert list cut to them, and node severity recomputed. `graph` is { nodes, edges } from the
 * gateway; `alerts` the alerts the tab shows. ALL is filtered too, so example alerts' indicators
 * stay off it; `graph` itself comes back when every indicator belongs to the given alerts.
 */
export function filterGraph(graph, alerts, id) {
  if (!graph) return graph;
  const severity = new Map(alerts.map((alert) => [alert.id, alert.severity]));
  const nodes = [];
  for (const node of graph.nodes || []) {
    const kept = (node.alerts || []).filter((alertId) => severity.has(alertId));
    if (!kept.length) continue;
    const maxSeverity = kept.reduce((best, alertId) => ((RANK[severity.get(alertId)] ?? 0) > (RANK[best] ?? 0) ? severity.get(alertId) : best), 'low');
    nodes.push({ ...node, alerts: kept, maxSeverity });
  }
  const ids = new Set(nodes.map((node) => node.id));
  const edges = [];
  for (const edge of graph.edges || []) {
    if (!ids.has(edge.from) || !ids.has(edge.to)) continue;
    const kept = (edge.alerts || []).filter((alertId) => severity.has(alertId));
    if (kept.length || !edge.alerts) edges.push({ ...edge, alerts: kept });
  }
  if (id === 'all' && nodes.length === (graph.nodes || []).length && nodes.every((node, i) => node.alerts.length === graph.nodes[i].alerts?.length)) return graph;
  return { ...graph, nodes, edges };
}
