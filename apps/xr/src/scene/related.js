// Related alerts for the investigation screen (no three.js import, so node:test can load it).
//
// IOC: another alert holds an indicator that is in the investigation graph (same host, user,
// process, file, hash, address or domain). IOA: another alert reports one of the same ATT&CK
// techniques as the alerts under investigation. Closed alerts stay in the history list, but only
// alerts still open get a dashed line in the graph.

const KEY = (entity) => `${entity.type}:${entity.value}`;
export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * @param {object} input
 * @param {string[]} input.focusIds  alerts already under investigation (left out of the result)
 * @param {string[]} input.indicatorKeys  graph node ids, `type:value`
 * @param {string[]} input.techniques  ATT&CK ids of the alerts under investigation
 * @param {object[]} input.alerts  every alert the headset has
 * @returns {{ list: {alert, shared: string[], techniques: string[], open: boolean}[], byIndicator: Map<string, object[]>, total: number }}
 */
export function relatedAlerts({ focusIds = [], indicatorKeys = [], techniques = [], alerts = [], limit = 40 }) {
  const focus = new Set(focusIds);
  const keys = new Set(indicatorKeys);
  const tech = new Set(techniques);
  const list = [];
  const byIndicator = new Map();
  for (const alert of alerts) {
    if (!alert || focus.has(alert.id)) continue;
    const shared = [...new Set((alert.entities || []).map(KEY).filter((key) => keys.has(key)))];
    const sameTechniques = [...new Set((alert.techniques || []).filter((id) => tech.has(id)))];
    if (!shared.length && !sameTechniques.length) continue;
    const open = alert.status !== 'closed';
    list.push({ alert, shared, techniques: sameTechniques, open });
    if (open) for (const key of shared) {
      if (!byIndicator.has(key)) byIndicator.set(key, []);
      byIndicator.get(key).push(alert);
    }
  }
  const score = (item) => [item.open ? 1 : 0, item.shared.length, SEVERITY_ORDER[item.alert.severity] ?? 0, item.techniques.length, Date.parse(item.alert.time) || 0];
  list.sort((a, b) => {
    const x = score(a), y = score(b);
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return y[i] - x[i];
    return 0;
  });
  for (const alerts of byIndicator.values()) alerts.sort((a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) || (Date.parse(b.time) || 0) - (Date.parse(a.time) || 0));
  return { list: list.slice(0, limit), byIndicator, total: list.length };
}

/** The first hunts an investigation runs on its own, from the alert's indicators (at most four). */
export function openingHunts(alert) {
  const first = (type) => alert?.entities?.find((entity) => entity.type === type);
  const plan = [
    ['host', 'host.processes', 'Process activity'],
    ['process', 'process.tree', 'Process tree'],
    ['user', 'user.logons', 'Sign-ins'],
    ['ip', 'ip.connections', 'Connections'],
    ['domain', 'domain.connections', 'Hosts contacting it'],
    ['hash', 'hash.hosts', 'Hosts with this hash'],
  ];
  const out = [];
  for (const [type, id, label] of plan) {
    const entity = first(type);
    if (entity && out.length < 4) out.push({ id, label, entity: { type: entity.type, value: entity.value } });
  }
  return out;
}
