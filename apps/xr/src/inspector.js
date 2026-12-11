import { paintAlert } from './alert-canvas.js';
import { SEVERITY_COLORS } from './scene/theme.js';

let selected = null;
let context = {};
/** context: { alsoOn } (alert-facts.js). */
export function showInspector(alert, extra = {}) {
  const panel = document.getElementById('inspector');
  panel.hidden = !alert;
  if (selected?.id !== alert?.id) panel.scrollTop = 0;
  const previous = selected?.id;
  selected = alert;
  context = extra || {};
  const canvas = document.getElementById('inspect-canvas');
  const feedback = document.getElementById('inspect-feedback');
  if (feedback && previous !== alert?.id) feedback.hidden = true; // a message belongs to the alert it was about
  if (!alert) { canvas.width = 1; return; }
  paint(canvas);
  panel.style.setProperty('--severity', SEVERITY_COLORS[alert.severity]);
  for (const button of panel.querySelectorAll('[data-status]')) button.disabled = button.dataset.status === alert.status;
}

/**
 * Draw the open alert as wide as the panel shows it, divided by the page's Text size: the canvas is
 * stretched to the panel, so its 14 px text shows at 14 px times the Text size in a narrow panel too.
 */
let paintedWidth = 0;
function paint(canvas) {
  const shown = canvas.clientWidth || canvas.parentElement?.clientWidth || 320;
  const textSize = parseFloat(getComputedStyle(document.documentElement).fontSize) / 16 || 1;
  paintedWidth = shown;
  paintAlert(canvas, selected, false, '', { ...context, width: Math.max(200, shown / textSize) });
}
// Repaint when the panel changes width (window resized, Text size changed).
if (typeof ResizeObserver === 'function' && typeof document !== 'undefined') {
  const canvas = document.getElementById('inspect-canvas');
  if (canvas) new ResizeObserver(() => { if (selected && Math.abs(canvas.clientWidth - paintedWidth) > 2) paint(canvas); }).observe(canvas);
}

/** What the last action did, in words, at the top of the panel (and read out by screen readers). */
let lastMessage = '';
export function inspectorFeedback(message) {
  const feedback = document.getElementById('inspect-feedback');
  if (!feedback || message === lastMessage) return; // only a new message: an old one stays with its alert
  lastMessage = message;
  if (!selected) return; // said while no alert was open: not about the next one
  feedback.textContent = message;
  feedback.hidden = !message;
}

/** Undo is offered beside the status buttons while there is something to undo. */
export function setInspectorUndo(canUndo) {
  const button = document.getElementById('inspect-undo');
  if (button) button.disabled = !canUndo;
}
