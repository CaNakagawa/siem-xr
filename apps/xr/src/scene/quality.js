export const QUALITY = ['Low','Medium','High'];

// Automatic effects level (0.9.6). Every two seconds it looks at the share of late frames: a frame
// is late when it took clearly longer than one display interval (1000 / hz), which in a headset
// means a missed refresh. Many late frames step the level down; ten seconds with almost none step
// it back up.
//
// Before 0.9.6 it compared the median frame time to 80% of the interval to step up again. In a
// headset frames are locked to the display, so the median is always one whole interval and the
// level never came back: one slow moment (loading, a big graph) left the room on Low for the rest
// of the session, with every animation stopped.
export const AUTO = { window: 2000, late: 1.1, down: 0.25, calm: 0.05, recover: 10000 };

export class AutoQuality {
  constructor() {
    this.level=2; this.count=0; this.lateCount=0; this.elapsed=0; this.headroom=0;
  }
  sample(ms,hz=72) {
    if (!(ms>0) || !Number.isFinite(ms)) return QUALITY[this.level];
    this.count++; this.elapsed+=ms;
    if (ms>(1000/hz)*AUTO.late) this.lateCount++;
    if (this.elapsed<AUTO.window) return QUALITY[this.level];
    const late=this.lateCount/this.count;
    if (late>AUTO.down) { this.level=Math.max(0,this.level-1); this.headroom=0; }
    else if (late<AUTO.calm) {
      this.headroom+=this.elapsed;
      if (this.headroom>=AUTO.recover) { this.level=Math.min(2,this.level+1); this.headroom=0; }
    } else this.headroom=0;
    this.elapsed=0; this.count=0; this.lateCount=0;
    return QUALITY[this.level];
  }
}

// Reduce motion. 'system' follows prefers-reduced-motion; 'on' and 'off' are the analyst's
// own choice and win over it (before, a system preference greyed the button out). With it on, the
// graph flow, the 360 spread and every transition stop: the cause of "no animations in the headset"
// on 2026-12-04 was a saved Reduce motion, so the button now says On or Off.
// Before this the saved value was a boolean (true = on, false = no choice).
export const motionChoice = (saved) => (['on', 'off', 'system'].includes(saved) ? saved : saved === true ? 'on' : 'system');
export const reducedMotion = (choice, systemReduce) => choice === 'on' || (choice === 'system' && Boolean(systemReduce));
/** The button flips what you see now, and the result becomes your own choice. */
export const toggleMotion = (choice, systemReduce) => (reducedMotion(choice, systemReduce) ? 'off' : 'on');
/** Seconds a transition may advance in one frame, so a slow frame cannot swallow it. */
export const TRANSITION_STEP = 1 / 30;
