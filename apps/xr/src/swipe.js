// Hand swipes (no three.js import, so node:test can load it). A swipe is a hand that is not
// holding a pinch (a real select, not a relaxed thumb near the index), moving sideways fast enough
// and far enough within a short window, like brushing something aside.
//
// 0.9.0: the motion is the wrist's own displacement in the room (world x/z), measured along the
// viewer's current right. Before, the wrist was projected onto the head's right axis on every
// frame, so turning the head with still hands looked like a swipe. A swipe during which the head
// turned more than `maxTurn` is also ignored: turning the whole body carries the hands with it.
//
// 0.9.5 (the slap came back on head turns): turning the head takes the hands out of the Quest's
// camera view, so tracking drops and the hand reappears somewhere else; the jump between the last
// sample before the gap and the first after it read as a fast slap, and the head's turn during the
// gap was never sampled. Now a gap in the samples, or a hand outside the view, starts over; the
// head's turn is sampled every frame on its own (HeadTurn) over a longer window; and the head's
// own sideways movement is subtracted from the wrist's.

// Tuned on the Quest 3: a relaxed slap covers about 0.2 m in 0.25 s, and hand tracking may drop
// a frame or two mid-motion, so the window is generous and the thresholds moderate.
export const SWIPE = { window: 0.35, distance: 0.16, speed: 0.6, cooldown: 0.8, maxTurn: 0.2, gap: 0.1, headWindow: 0.6 };

const angleBetween = (a, b) => Math.abs(Math.atan2(Math.sin(a - b), Math.cos(a - b)));

/**
 * How far the head turned recently: push the head's yaw every frame (whatever the hands do);
 * `turn` is the largest difference from the newest yaw within the last `SWIPE.headWindow` seconds.
 */
export class HeadTurn {
  constructor() { this.samples = []; }
  push(time, yaw) {
    this.samples.push({ time, yaw });
    while (this.samples.length && time - this.samples[0].time > SWIPE.headWindow) this.samples.shift();
    return this.turn;
  }
  get turn() {
    const last = this.samples[this.samples.length - 1];
    return last ? Math.max(0, ...this.samples.map((s) => angleBetween(s.yaw, last.yaw))) : 0;
  }
}

export class SwipeDetector {
  constructor() { this.samples = []; this.until = 0; }

  /** Forget the motion so far (the hand was lost). */
  reset() { this.samples.length = 0; }

  /**
   * Add a sample; returns 'left' or 'right' when a swipe completes, otherwise null.
   * @param {number} time seconds
   * @param {{x: number, z: number, yaw?: number, rx?: number, rz?: number, hx?: number, hz?: number,
   *   headTurn?: number, inView?: boolean}} hand wrist position in the room (metres), the head's
   *   yaw (radians), the viewer's horizontal right (unit x/z; defaults to +x), the head's position
   *   (its movement is taken out of the wrist's), the head's recent turn (HeadTurn), and whether
   *   the hand is in front of the eyes, where the cameras track it well
   * @param {boolean} pinching
   */
  push(time, hand, pinching) {
    if (pinching || hand.inView === false) { this.samples.length = 0; return null; }
    const yaw = hand.yaw ?? 0;
    const last = this.samples[this.samples.length - 1];
    if (last && time - last.time > SWIPE.gap) this.samples.length = 0; // tracking dropped: the hand may reappear anywhere
    this.samples.push({ time, x: hand.x - (hand.hx ?? 0), z: hand.z - (hand.hz ?? 0), yaw });
    while (this.samples.length && time - this.samples[0].time > SWIPE.window) this.samples.shift();
    if (time < this.until || this.samples.length < 3) return null;
    const first = this.samples[0];
    if ((hand.headTurn ?? 0) > SWIPE.maxTurn || this.samples.some((s) => angleBetween(s.yaw, first.yaw) > SWIPE.maxTurn)) return null;
    const now = this.samples[this.samples.length - 1];
    const rx = hand.rx ?? 1, rz = hand.rz ?? 0;
    const dx = (now.x - first.x) * rx + (now.z - first.z) * rz;
    const dt = time - first.time;
    if (dt <= 0 || Math.abs(dx) < SWIPE.distance || Math.abs(dx) / dt < SWIPE.speed) return null;
    this.until = time + SWIPE.cooldown;
    this.samples.length = 0;
    return dx < 0 ? 'left' : 'right';
  }
}

/** What a swipe means: right hand sweeping right to left goes back, left hand left to right goes forward. */
export function swipeCommand(handedness, direction) {
  if (handedness === 'right' && direction === 'left') return 'back';
  if (handedness === 'left' && direction === 'right') return 'forward';
  return null;
}
