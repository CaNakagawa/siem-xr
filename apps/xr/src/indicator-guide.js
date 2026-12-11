// What an analyst asks about each kind of indicator, in the order they usually ask it. The node
// menu and the indicator details panel list the hunt options in this order, each with the
// question it answers. Pure functions (no three.js), so node:test can load them.

// Hunt ids per indicator type, first question first. Ids not listed keep the gateway's order after these.
const ORDER = {
  host: ['host.processes', 'host.logons', 'host.sessions', 'host.connections', 'host.device', 'alerts'],
  user: ['user.logons', 'user.hosts', 'user.processes', 'alerts'],
  process: ['process.tree', 'process.hosts', 'process.connections', 'alerts'],
  ipInternal: ['ip.devices', 'ip.connections', 'ip.logons', 'alerts'],
  ipExternal: ['ip.virustotal', 'ip.abuseipdb', 'ip.connections', 'ip.logons', 'alerts'],
  hash: ['hash.hosts', 'hash.virustotal', 'alerts'],
  domain: ['domain.connections', 'domain.virustotal', 'alerts'],
};

/** The question each hunt answers, shown under its label. */
export const QUESTION = {
  'host.processes': 'what ran on it around the alert',
  'host.logons': 'who signed in, from where',
  'host.sessions': 'who was logged on at the time',
  'host.connections': 'where it connected around the alert',
  'host.device': 'IP, system and owner',
  'user.logons': 'where and when this account signed in',
  'user.hosts': 'which devices the account used',
  'user.processes': 'what the account ran',
  'process.tree': 'who started it and what it started',
  'process.hosts': 'on which other hosts it ran',
  'process.connections': 'where it connected',
  'ip.devices': 'which device has this address',
  'ip.connections': 'who talked to this address',
  'ip.logons': 'sign-ins coming from this address',
  'ip.virustotal': 'is it known as malicious',
  'ip.abuseipdb': 'has it been reported for abuse',
  'hash.hosts': 'on which hosts this file ran',
  'hash.virustotal': 'is the file known as malicious',
  'domain.connections': 'which hosts contacted it',
  'domain.virustotal': 'is the domain known as malicious',
  alerts: 'other alerts that name it',
};

/** The hunt options in investigation order, without the triage entry (the details panel is that). */
export function orderPivots(type, pivots, scope = '') {
  const key = type === 'ip' ? (scope === 'internal' ? 'ipInternal' : 'ipExternal') : type;
  const wanted = ORDER[key] || [];
  const list = (pivots || []).filter((pivot) => pivot.id !== 'triage');
  const rank = (pivot) => { const at = wanted.indexOf(pivot.id); return at < 0 ? wanted.length : at; };
  return list.map((pivot, index) => ({ pivot, index })).sort((a, b) => rank(a.pivot) - rank(b.pivot) || a.index - b.index).map(({ pivot }) => pivot);
}

/** The second line of a hunt option: why it is off, what it sends out, or the question it answers. */
export function pivotSub(pivot) {
  if (!pivot.available) return pivot.reason || 'not available';
  const question = QUESTION[pivot.id] || '';
  if (pivot.external) return `${question ? `${question} · ` : ''}sends it to ${pivot.external}`;
  return question;
}

/** Internal or external, for an IP address, from the hunt options the gateway offers. */
export const ipScope = (pivots) => ((pivots || []).some((pivot) => pivot.id === 'ip.devices') ? 'internal' : 'external');

/** Alerts that name this indicator, newest first, and how many are still open. */
export function alertsWith(alerts, entity) {
  const value = String(entity.value).toLowerCase();
  const list = (alerts || []).filter((alert) => alert.entities?.some((one) => one.type === entity.type && String(one.value).toLowerCase() === value))
    .sort((a, b) => String(b.time).localeCompare(String(a.time)));
  return { list, open: list.filter((alert) => alert.status !== 'closed').length };
}

/** What the indicator is linked to in the graph, grouped by type: [{ type, values }]. */
export function neighbours(graph, nodeId) {
  const byId = new Map((graph?.nodes || []).map((node) => [node.id, node]));
  const groups = new Map();
  for (const edge of graph?.edges || []) {
    const other = edge.from === nodeId ? edge.to : edge.to === nodeId ? edge.from : null;
    const node = other && byId.get(other);
    if (!node) continue;
    if (!groups.has(node.type)) groups.set(node.type, []);
    if (!groups.get(node.type).includes(node.value)) groups.get(node.type).push(node.value);
  }
  return [...groups].map(([type, values]) => ({ type, values }));
}
