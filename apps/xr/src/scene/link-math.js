// Pure helpers for the light links (no three.js import, so node:test can load them).

/** Height of a link's arc above the straight line: more for longer links, within limits. */
export function arcLift(distance) {
  return Math.min(0.45, 0.12 + 0.18 * distance);
}

/** Point t (0..1) on the quadratic Bézier a → b with control c. Writes into out ({x,y,z}). */
export function quadraticPoint(a, c, b, t, out) {
  const u = 1 - t;
  out.x = u * u * a.x + 2 * u * t * c.x + t * t * b.x;
  out.y = u * u * a.y + 2 * u * t * c.y + t * t * b.y;
  out.z = u * u * a.z + 2 * u * t * c.z + t * t * b.z;
  return out;
}

const RANK = { critical: 4, high: 3, medium: 2, low: 1 };

/**
 * The alerts that most need attention, for the detail panel when nothing is selected: not
 * closed, most severe first, then oldest first (they have waited longest), then by id.
 */
export function priorityQueue(alerts, limit = 6) {
  return alerts
    .filter((alert) => alert.status !== 'closed')
    .sort((a, b) => (RANK[b.severity] || 0) - (RANK[a.severity] || 0)
      || Date.parse(a.time) - Date.parse(b.time)
      || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .slice(0, limit);
}

/** Row geometry of the priority list on the 1024 × 1152 detail canvas. */
export const QUEUE_ROWS = { top: 172, step: 148, height: 130, canvas: 1152 };

/** Index of the priority row under texture coordinate v (0 at the bottom), or -1. Each row
 * owns its full step, including the gap below it, so an imprecise hand ray still selects. */
export function queueRowAt(v, count) {
  const y = (1 - v) * QUEUE_ROWS.canvas - QUEUE_ROWS.top;
  if (y < 0) return -1;
  const index = Math.floor(y / QUEUE_ROWS.step);
  return index < count ? index : -1;
}
