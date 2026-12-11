// Pure logic for pressing flat controls with the tip of the index finger, like a real button
// (no three.js import, so node:test can load it).
//
// z is the fingertip's distance in front of the control's surface, in metres (negative once it
// has passed through). A press fires once when the tip goes from in front (armed) to the
// surface; it re-arms only after the tip pulls back, so resting a finger on a button does not
// repeat, and a short cooldown absorbs tracking jitter.

export const POKE = {
  press: 0.006,    // tip within 6 mm of the surface (or through it) presses
  release: 0.02,   // pull back 2 cm to press again
  hover: 0.06,     // highlight within 6 cm
  behind: -0.04,   // ignore controls the finger is already 4 cm behind (reached around them)
  margin: 0.008,   // forgiving edges: 8 mm outside the control still counts
  cooldown: 0.35,  // seconds
  minRadius: 0.015, // a small round target (graph node) is at least 1.5 cm to the finger
};

/** Next state for one hand on one control. Returns { armed, until, pressed }. */
export function pokeStep(state, z, time) {
  const armed = state.armed || z > POKE.release;
  if (armed && z <= POKE.press && z >= POKE.behind && time >= state.until) {
    return { armed: false, until: time + POKE.cooldown, pressed: true };
  }
  // Touching without a press (cooldown, or reached from behind) disarms until the tip pulls back.
  return { armed: armed && z > POKE.press, until: state.until, pressed: false };
}

/** Whether a point (x, y) in the control's own units lies on a w × h control, edges forgiven. */
export function onControl(x, y, w, h, scale = 1) {
  const m = POKE.margin / Math.max(scale, 1e-6);
  return Math.abs(x) <= w / 2 + m && Math.abs(y) <= h / 2 + m;
}
