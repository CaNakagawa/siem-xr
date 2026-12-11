// Which icon an indicator gets (no canvas or three.js, so node:test can load it).

const SERVER_NAME = /^(srv|svr|dc|ad|sql|db|web|mail|exch|fs|file|app|vm|esx|hv|nas|backup|prx|proxy)[-_\d]|(^|[-_])(srv|server|dc\d*)([-_\d]|$)/i;

/** Icon kind for an indicator: user (person or e-mail), host (server or monitor), and so on. */
export function iconKind(type, value = '') {
  const text = String(value);
  switch (type) {
    case 'user': return /@/.test(text) ? 'email' : 'person';
    case 'host': return SERVER_NAME.test(text) ? 'server' : 'monitor';
    case 'process': return 'process';
    case 'file': return 'file';
    case 'hash': return 'hash';
    case 'ip': return 'ip';
    case 'domain': return 'domain';
    default: return 'dot';
  }
}

/** Icon kinds in legend order, with their labels. */
export const ICON_LEGEND = [
  ['person', 'user'], ['email', 'e-mail'], ['monitor', 'workstation'], ['server', 'server'],
  ['process', 'process'], ['file', 'file'], ['hash', 'hash'], ['ip', 'IP'], ['domain', 'domain'],
];

// ---- Legend filter (2026-12-10) -------------------------------------------------------------
// The legend under the graph title is also a filter: tap a kind (IP, server, e-mail…) and the
// graph keeps only the indicators of that kind from the current context; tap it again for all.

/** Label of a legend kind ('ip' -> 'IP'), or null. */
export const legendLabel = (kind) => ICON_LEGEND.find(([id]) => id === kind)?.[1] ?? null;

/** The graph's nodes of one legend kind; all of them when kind is null. */
export function nodesOfKind(nodes, kind) {
  if (!kind) return nodes;
  return nodes.filter((node) => iconKind(node.type, node.value) === kind);
}

/** Tapping the active kind clears the filter; tapping another one switches to it. */
export const toggleKind = (current, kind) => (current === kind ? null : kind);

/**
 * Horizontal spans of the legend items on a canvas `width` wide, centred, in legend order:
 * [{ kind, label, x0, x1 }]. `textWidth(label)` measures a label; each item adds the icon and gaps.
 */
export function legendSpans(textWidth, width) {
  const widths = ICON_LEGEND.map(([, label]) => textWidth(label) + 52);
  let x = (width - widths.reduce((sum, w) => sum + w, 0)) / 2;
  return ICON_LEGEND.map(([kind, label], i) => {
    const span = { kind, label, x0: x, x1: x + widths[i] };
    x += widths[i];
    return span;
  });
}
