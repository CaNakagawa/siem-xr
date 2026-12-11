// Pure helpers for moving and resizing windows (no three.js import, so node:test can load them).

export const SCALE_LIMITS = { min: 0.4, max: 3 };

/**
 * New scale while dragging a resize handle: the window grows by the ratio of the handle's
 * current distance from the window centre to its distance when the drag started.
 */
export function resizeScale(startScale, startDistance, distance, { min, max } = SCALE_LIMITS) {
  const ratio = distance / Math.max(startDistance, 0.02);
  return Math.min(max, Math.max(min, startScale * ratio));
}

/** One wheel notch on the desktop: scroll up to grow, down to shrink, within the limits. */
export function wheelScale(scale, deltaY, { min, max } = SCALE_LIMITS) {
  return Math.min(max, Math.max(min, scale * Math.exp(-deltaY * 0.0012)));
}


/** Keep the heading of a saved orientation, even for a graph formerly tilted at the viewer. */
export function floorHeading({ x, y, z, w }) {
  const frontX = 2 * (x * z + w * y);
  const frontZ = 1 - 2 * (x * x + y * y);
  if (Math.hypot(frontX, frontZ) > 1e-6) return Math.atan2(frontX, frontZ);
  // A vertical front has no heading. Use the horizontal right axis instead.
  return Math.atan2(2 * (w * y - x * z), 1 - 2 * (y * y + z * z));
}
