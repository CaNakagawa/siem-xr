// Wrist dials (0.9.3): an alternative to pointing, made of combined hand gestures. No three.js
// import, so node:test can load it. Vectors are plain {x, y, z}.
//
// With Wrist dials on (Room controls), a ring is drawn around each tracked wrist:
//   right wrist turned clockwise / counter-clockwise   -> focus jumps to the next / previous item
//   left wrist turned clockwise                        -> open the focused item's menu
//   left wrist turned counter-clockwise                -> close the open menu
//   a quick fist (close and open the hand)             -> click: right selects the focused item,
//                                                         left goes back
//   right fist held on the focused item                -> hold it: the right wrist stops navigating,
//                                                         and bringing the hands together or apart
//                                                         (or turning the left wrist) brings the
//                                                         item closer or sends it farther
//
// "Clockwise" is as the analyst sees it, looking along the forearm toward the fingers.
//
// 0.9.4: the right wrist moves only inside one window at a time (the alert wall, the graph, the
// details panel, the source tabs...), the one you look at; look at another window and the next
// turn starts there. Before, one list mixed every window in view and the focus jumped around.

export const DIAL = {
  step: 0.45, // radians of wrist roll per focus step (about 26 degrees)
  cooldown: 0.12, // seconds between two steps
  click: 0.4, // a fist opened again within this many seconds is a click
  hold: 0.45, // a fist kept closed this long holds the focused item
  fistIn: 0.62, // curl above this closes the fist ...
  fistOut: 0.42, // ... and below this opens it again (hysteresis)
  maxRollRate: 9, // rad/s: faster changes are tracking glitches, not a turn of the wrist
};

const dot = (a, b) => a.x * b.x + a.y * b.y + a.z * b.z;
const cross = (a, b) => ({ x: a.y * b.z - a.z * b.y, y: a.z * b.x - a.x * b.z, z: a.x * b.y - a.y * b.x });
const sub = (a, b) => ({ x: a.x - b.x, y: a.y - b.y, z: a.z - b.z });
const scale = (a, s) => ({ x: a.x * s, y: a.y * s, z: a.z * s });
const length = (a) => Math.hypot(a.x, a.y, a.z);
const norm = (a) => { const l = length(a) || 1; return scale(a, 1 / l); };
const reject = (v, axis) => sub(v, scale(axis, dot(v, axis))); // v without its component along axis

/** Shortest signed difference between two angles, in (-PI, PI]. */
export function angleDelta(from, to) {
  return Math.atan2(Math.sin(to - from), Math.cos(to - from));
}

/**
 * The wrist's roll around the forearm: the signed angle from a reference direction (the world up
 * seen across the forearm) to the back of the hand (`handUp`, the opposite of the palm normal).
 * Positive is clockwise for the analyst looking along `forward` (toward the fingertips).
 */
export function rollAngle(forward, handUp, worldUp = { x: 0, y: 1, z: 0 }) {
  const f = norm(forward);
  let reference = reject(worldUp, f);
  // Forearm pointing straight up or down: measure from the horizontal forward instead.
  if (length(reference) < 0.15) reference = reject({ x: 0, y: 0, z: -1 }, f);
  const a = norm(reference), b = norm(reject(handUp, f));
  // Right-hand rule around f: positive is counter-clockwise seen from the fingertips, so clockwise
  // for the analyst, who looks along f.
  return Math.atan2(dot(cross(a, b), f), dot(a, b));
}

/**
 * How closed the hand is, 0 (open) to 1 (fist), from the middle, ring and little fingers: each
 * fingertip's distance to the wrist divided by its knuckle's distance to the wrist. An open
 * finger reaches about 1.9 times as far as its knuckle, a curled one about 0.75. A pinch keeps
 * these three fingers out, so it is not a fist.
 */
export function fingerCurl(wrist, knuckles, tips) {
  let ratio = 0;
  for (let i = 0; i < tips.length; i++) ratio += length(sub(tips[i], wrist)) / Math.max(length(sub(knuckles[i], wrist)), 0.02);
  ratio /= tips.length;
  return Math.min(1, Math.max(0, (1.8 - ratio) / 0.9));
}

/**
 * One wrist's dial: turns roll and curl samples into steps, clicks and holds.
 * update() returns { steps, twist, click, holdStart, holdEnd, fist }:
 *   steps     -1, 0 or +1 focus steps this sample (only while the hand is open)
 *   twist     the roll change this sample (radians, + clockwise), whatever the hand does
 *   click     true when a quick fist ended
 *   holdStart true when a fist has been held long enough; holdEnd when it opens after that
 */
export class DialTracker {
  constructor() { this.reset(); }

  reset() {
    this.roll = null; this.time = 0; this.turn = 0; this.until = 0;
    this.fist = false; this.fistSince = 0; this.holding = false;
  }

  update(time, { valid, roll, curl }) {
    const out = { steps: 0, twist: 0, click: false, holdStart: false, holdEnd: false, fist: this.fist };
    if (!valid) {
      if (this.holding) out.holdEnd = true;
      this.reset();
      out.fist = false;
      return out;
    }
    // Fist with hysteresis.
    const wasFist = this.fist;
    if (!this.fist && curl >= DIAL.fistIn) { this.fist = true; this.fistSince = time; }
    else if (this.fist && curl <= DIAL.fistOut) this.fist = false;
    if (this.fist && !this.holding && time - this.fistSince >= DIAL.hold) { this.holding = true; out.holdStart = true; }
    if (wasFist && !this.fist) {
      if (this.holding) out.holdEnd = true;
      else if (time - this.fistSince <= DIAL.click) out.click = true;
      this.holding = false;
    }
    out.fist = this.fist;
    // Roll.
    if (this.roll !== null) {
      const delta = angleDelta(this.roll, roll);
      const dt = Math.max(time - this.time, 1 / 120);
      if (Math.abs(delta) / dt <= DIAL.maxRollRate) {
        out.twist = delta;
        if (this.fist || wasFist) this.turn = 0; // closing the hand rolls the wrist a little: not a step
        else {
          this.turn += delta;
          if (Math.abs(this.turn) >= DIAL.step && time >= this.until) {
            out.steps = Math.sign(this.turn);
            this.turn -= Math.sign(this.turn) * DIAL.step;
            this.until = time + DIAL.cooldown;
          } else if (time < this.until) this.turn = Math.sign(this.turn) * Math.min(Math.abs(this.turn), DIAL.step);
        }
      }
    }
    this.roll = roll; this.time = time;
    return out;
  }
}

/**
 * Order focusable items like reading a page: rows from the top, left to right within a row.
 * `items` carry view-space x (right) and y (up), e.g. the direction to each item divided by its
 * depth. Items within `row` of each other vertically share a row.
 */
export function readingOrder(items, row = 0.08) {
  const sorted = [...items].sort((a, b) => b.y - a.y);
  const rows = [];
  for (const item of sorted) {
    const current = rows[rows.length - 1];
    if (current && Math.abs(current.y - item.y) <= row) current.items.push(item);
    else rows.push({ y: item.y, items: [item] });
  }
  return rows.flatMap((r) => r.items.sort((a, b) => a.x - b.x));
}

/**
 * Which window the right wrist moves in. `items` carry `group` (the window) and view-space x, y;
 * `current` is the focused item's group; `gazed` is the window straight ahead of the eyes (the
 * first window the centre of view hits), which wins when it has items. Otherwise the current
 * window is kept while one of its items is within `stick` of the item nearest the centre of view,
 * so a glance at the edge does not switch; else the window with that nearest item wins.
 * Returns the group name, or null with no items.
 */
export function chooseScope(items, current, gazed = null, stick = 0.1) {
  const nearest = new Map();
  for (const item of items) {
    const r = Math.hypot(item.x, item.y);
    if (!nearest.has(item.group) || r < nearest.get(item.group)) nearest.set(item.group, r);
  }
  if (!nearest.size) return null;
  if (gazed && nearest.has(gazed)) return gazed;
  let best = null;
  for (const [group, r] of nearest) if (best === null || r < nearest.get(best)) best = group;
  if (current && nearest.has(current) && nearest.get(current) <= nearest.get(best) + stick) return current;
  return best;
}

/** The next index on a circular selector of `count` items; -1 (nothing focused) starts at the ends. */
export function stepIndex(index, steps, count) {
  if (!count) return -1;
  if (index < 0) return steps > 0 ? 0 : count - 1;
  return ((index + steps) % count + count) % count;
}

/**
 * Distance of a held item from the head after the hands moved: hands brought together pull it
 * closer, hands moved apart push it away, and the left wrist's turn adds fine control.
 * Metres, kept between `near` and `far`.
 */
export function holdDistance(start, separation0, separation, leftTurn, { gain = 4, turnGain = 0.6, near = 0.35, far = 6 } = {}) {
  const hands = separation0 == null || separation == null ? 0 : (separation - separation0) * gain;
  return Math.min(far, Math.max(near, start + hands + leftTurn * turnGain));
}
