// First-run guide (phase 1): three short steps the first time a headset enters the room. Each
// step stays until the analyst does it (select an alert, run a hunt, set a status), and the
// guide never comes back once finished or skipped (per device, in localStorage), unless training
// mode or Settings → Replay restarts it.

export const GUIDE_KEY = 'siemxr.guide.v1';

export const GUIDE_STEPS = [
  { event: 'select', text: 'Welcome. Point at an alert card and pinch to open it.' },
  { event: 'hunt', text: 'Tap an indicator (host, user, IP…) under the wall, then a hunt option.' },
  { event: 'status', text: 'Set a status: throw the card, or use the buttons in the detail. Undo is in the palm menu.' },
];

/**
 * @param {{ storage?: Storage|null, show: (text: string) => void, done?: (skipped: boolean) => void }} options
 */
export function createGuide({ storage = null, show, done = () => {} }) {
  const read = () => { try { return storage?.getItem(GUIDE_KEY) || ''; } catch { return ''; } };
  const write = (value) => { try { storage?.setItem(GUIDE_KEY, value); } catch { /* private mode: the guide may show again */ } };
  let step = read() ? GUIDE_STEPS.length : -1;
  const guide = {
    /** True while a step is waiting for the analyst. */
    get active() { return step >= 0 && step < GUIDE_STEPS.length; },
    get step() { return step; },
    /** Start on entering the room; does nothing once the guide was finished or skipped. */
    start() {
      if (step !== -1) return false;
      step = 0;
      show(GUIDE_STEPS[0].text);
      return true;
    },
    /** Show the current step again (the toast fades; the room calls this from time to time). */
    remind() { if (guide.active) show(GUIDE_STEPS[step].text); },
    /** Something happened in the room: select, hunt or status. Moves on when it is the awaited one. */
    notify(event) {
      if (!guide.active || GUIDE_STEPS[step].event !== event) return false;
      step += 1;
      if (step < GUIDE_STEPS.length) show(GUIDE_STEPS[step].text);
      else { write('done'); show('You are set. The palm menu has the rest; More ▸ holds the extra modes.'); done(false); }
      return true;
    },
    /** Training mode and Settings → Replay: run the steps again, even after they were finished. */
    restart() {
      try { storage?.removeItem(GUIDE_KEY); } catch { /* nothing kept */ }
      step = 0;
      show(GUIDE_STEPS[0].text);
      return true;
    },
    skip() {
      if (!guide.active && step !== -1) return;
      step = GUIDE_STEPS.length;
      write('skipped');
      done(true);
    },
  };
  return guide;
}
