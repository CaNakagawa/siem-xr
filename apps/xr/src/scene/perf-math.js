// Pure helpers for the performance readout (no three.js import, so node:test can load them).

export const FPS_TARGET = 72; // the Quest 3 browser's default refresh rate

/** Summary of frame intervals (ms): average fps and the slowest frame. */
export function frameStats(intervals) {
  if (!intervals.length) return { fps: 0, worstMs: 0 };
  const total = intervals.reduce((sum, ms) => sum + ms, 0);
  return { fps: (1000 * intervals.length) / total, worstMs: Math.max(...intervals) };
}
