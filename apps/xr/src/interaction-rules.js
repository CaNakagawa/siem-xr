// Decisions shared by the XR client and its offline regression tests.
export const MIN_OPACITY = 0.1;

export function windowOpacity(globalOpacity, windowSetting) {
  return Math.max(MIN_OPACITY, globalOpacity * windowSetting);
}

const FLING_SPEED = { xr: 1.3, mouse: 2.0 }; // metres per second at release

export function isAlertThrow(kind, pointerType, speed) {
  return kind === 'alert' && speed > FLING_SPEED[pointerType];
}

export function throwStatus(right, up) {
  if (Math.abs(up) > Math.abs(right)) return up > 0 ? 'escalated' : 'closed';
  return right > 0 ? 'escalated' : 'acknowledged';
}
