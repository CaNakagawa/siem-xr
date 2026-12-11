// Floor areas (0.9.3), the math part (no three.js import, so node:test can load it). Each window
// marks its area on the floor; pointing at that area and dragging slides the window across the
// room, at the same height. Vectors are plain {x, y, z}.

export const FLOOR = { y: 0.006, near: 0.5, far: 8 };

/**
 * Where a ray meets the floor plane at height `y`. A ray that points level or upward (or
 * would meet the floor beyond `far` metres) gives the point `far` metres away horizontally in
 * its direction, so dragging toward the horizon sends the window far without jumping to infinity.
 */
export function floorPoint(origin, direction, y = FLOOR.y, far = FLOOR.far) {
  const level = Math.hypot(direction.x, direction.z) || 1;
  if (direction.y < -1e-3) {
    const t = (y - origin.y) / direction.y;
    const point = { x: origin.x + direction.x * t, y, z: origin.z + direction.z * t };
    if (t >= 0 && Math.hypot(point.x - origin.x, point.z - origin.z) <= far) return point;
  }
  return { x: origin.x + (direction.x / level) * far, y, z: origin.z + (direction.z / level) * far };
}

/** Keep a floor position between `near` and `far` metres (horizontally) from the analyst. */
export function clampAround(point, head, near = FLOOR.near, far = FLOOR.far) {
  const dx = point.x - head.x, dz = point.z - head.z;
  const d = Math.hypot(dx, dz);
  if (d < 1e-6) return { x: head.x, y: point.y, z: head.z - near };
  const k = Math.min(far, Math.max(near, d)) / d;
  return { x: head.x + dx * k, y: point.y, z: head.z + dz * k };
}

/** Heading (radians around the vertical) of a window whose front faces `forward`. */
export function floorYaw(forward) {
  return Math.atan2(forward.x, forward.z);
}
