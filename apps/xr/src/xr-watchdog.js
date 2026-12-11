// Immersive-session watchdog (2026-12-10). On Quest 3 the boundary (Guardian) setup pauses the
// browser's immersive activity whenever the headset is outside the saved boundary. When it lets
// go, Quest Browser 157 often does not restart the session: WebXR still says 'visible' but no
// XR frame arrives, so the headset shows a black or frozen picture and nothing in the room can be
// reached. The page cannot draw anything then, so the only way out is to end the session and
// tell the analyst, on the page, why and what to do.
//
// Only time spent 'visible' counts. While 'hidden' (headset off, a system flow in front) or
// 'visible-blurred' (system menu open) frames may legitimately stop, and every change of state
// starts the clock again, so a Guardian pause that resumes normally is never cut short.
// Pure (no three.js, no DOM), so node:test can load it.

/** How long a 'visible' session may go without an XR frame before it is ended. */
export const XR_STALL_MS = 15000;

/**
 * Tracks XR frame delivery for one session. Call frame() from session.requestAnimationFrame,
 * visibility(state) on every visibilitychange, and stalled() from a timer.
 */
export function createXrWatchdog({ stallMs = XR_STALL_MS, now = () => performance.now() } = {}) {
  let last = now();
  let state = 'visible';
  return {
    frame() { last = now(); },
    visibility(next) { state = next; last = now(); },
    stalled() { return state === 'visible' && now() - last > stallMs; },
  };
}

/** Shown on the page after the watchdog ended a stalled session. */
export const XR_STALL_MESSAGE = 'The headset paused the immersive view and it did not come back, often because of the boundary (Guardian) prompt. Check the boundary where you are, then enter again.';
