// Each array occupies one full row beneath the percentage steppers and the hint.
export const VIEW_ACTION_ROWS = [
  [['preset:room', 'Room layout'], ['preset:desk', 'Desk layout']],
  [['recenter', 'Recenter room'], ['place', 'Place wall']],
  [['ring', 'Command ring'], ['audio', 'Audio ticks']],
  [['motion', 'Reduce motion'], ['text', 'Text size']],
  [['font', 'Font'], ['close', 'Hide']],
  [['ai:provider', 'AI'], ['ai:context', 'AI sees']],
  [['floor', 'Floor areas'], ['dials', 'Wrist dials']],
  [[null, 'Effects']],
  ['Low', 'Medium', 'High', 'Auto'].map(level => ['effects:' + level, level]),
];

/** Whether a Mixed reality stepper is already at its supported limit. */
export function viewStepDisabled(key, delta, state) {
  const immersion = key === 'immersion';
  const current = immersion ? state.immersion : key === 'all' ? state.global : state.windows[key];
  return (immersion && state.immersionLocked)
    || (delta === '+' ? current >= 1 : current <= (immersion ? 0 : 0.1));
}
