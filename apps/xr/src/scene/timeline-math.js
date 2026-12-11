// Pure layout for the case timeline (no three.js import, so node:test can load it).

export const LANES = ['alert', 'event', 'hunt', 'note'];

/**
 * Place events on a horizontal strip `width` units wide: x proportional to time (with a small
 * margin), one lane per kind. Events at the same moment are nudged apart so each stays tappable.
 * Returns { items: [{ event, x, lane }], start, end, ticks: [{ x, time }] }.
 */
export function timelineLayout(events, width, { margin = 0.04, minGap = 0.012, ticks = 6 } = {}) {
  const times = events.map((event) => Date.parse(event.time)).filter(Number.isFinite);
  if (!times.length) return { items: [], start: null, end: null, ticks: [] };
  let start = Math.min(...times), end = Math.max(...times);
  if (end - start < 60_000) { start -= 30_000; end += 30_000; } // a single moment still gets a readable span
  const span = end - start;
  const left = width * margin, usable = width * (1 - 2 * margin);
  const lastX = new Map();
  const items = events
    .map((event) => ({ event, t: Date.parse(event.time) }))
    .filter((item) => Number.isFinite(item.t))
    .sort((a, b) => a.t - b.t)
    .map(({ event, t }) => {
      // Journal entries (actions, playbook steps) share the notes lane: what the analysts did.
      const lane = Math.max(0, LANES.indexOf(event.kind === 'action' || event.kind === 'playbook' || event.kind === 'context' ? 'note' : event.kind));
      let x = left + ((t - start) / span) * usable;
      const previous = lastX.get(lane);
      if (previous !== undefined && x - previous < width * minGap) x = previous + width * minGap;
      lastX.set(lane, x);
      return { event, x: Math.min(x, width - left / 2), lane };
    });
  const tickList = Array.from({ length: ticks }, (_, i) => ({ x: left + (i / (ticks - 1)) * usable, time: new Date(start + (i / (ticks - 1)) * span).toISOString() }));
  return { items, start: new Date(start).toISOString(), end: new Date(end).toISOString(), ticks: tickList };
}

/** The item nearest to (x, lane) within `reach` (same units as x), or null. */
export function nearestItem(items, x, lane, reach) {
  let best = null, bestDistance = reach;
  for (const item of items) {
    const distance = Math.abs(item.x - x) + (item.lane === lane ? 0 : reach * 0.6);
    if (distance < bestDistance) { best = item; bestDistance = distance; }
  }
  return best;
}

/** A short label for a tick: date when the span is days, time of day otherwise. */
export function tickLabel(iso, spanMs) {
  const date = new Date(iso);
  if (spanMs > 2 * 86_400_000) return date.toISOString().slice(5, 10);
  if (spanMs > 6 * 3_600_000) return `${date.toISOString().slice(5, 10)} ${date.toISOString().slice(11, 16)}`;
  return date.toISOString().slice(11, 19);
}
