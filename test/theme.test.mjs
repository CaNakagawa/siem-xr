import test from 'node:test';
import assert from 'node:assert/strict';
import { contrast, SEVERITY_COLORS, SEVERITY_SIDES, ENTITY_COLORS, STATUS_COLORS, HOLO, ease } from '../apps/xr/src/scene/theme.js';
test('severity marks retain contrast over dark glass and glass composited over white', () => {
  for (const color of Object.values(SEVERITY_COLORS)) {
    for (const backdrop of ['#041020','#27313f']) assert.ok(contrast(color, backdrop) >= 4.5);
  }
  assert.equal(new Set(Object.values(SEVERITY_SIDES)).size, 4);
  assert.equal(contrast('#ffffff','#000000'),21);
});
test('all motion curves preserve both endpoints', () => {
  for (const curve of Object.values(ease)) {
    assert.ok(Math.abs(curve(0)) < 1e-9);
    assert.equal(curve(1),1);
  }
});

// Display rule 4: colour means severity. Before 2026-12-10 an
// escalated badge was the high orange, a process node nearly so, an IP node the low blue.
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
const chroma = (hex) => Math.max(...rgb(hex)) - Math.min(...rgb(hex));
function hue(hex) {
  const [r, g, b] = rgb(hex), max = Math.max(r, g, b), d = max - Math.min(r, g, b);
  if (!d) return 0;
  const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return (h * 60 + 360) % 360;
}
const hueGap = (a, b) => Math.min(Math.abs(hue(a) - hue(b)), 360 - Math.abs(hue(a) - hue(b)));

test('colour = severity: nothing else is a saturated severity hue', () => {
  const others = { ...Object.fromEntries(Object.entries(ENTITY_COLORS).map(([k, v]) => [`entity ${k}`, v])),
    ...Object.fromEntries(Object.entries(STATUS_COLORS).map(([k, v]) => [`status ${k}`, v])),
    accent: HOLO.accent, quiet: HOLO.quiet };
  for (const [name, color] of Object.entries(others)) {
    const nearest = Math.min(...Object.values(SEVERITY_COLORS).map((s) => hueGap(color, s)));
    assert.ok(chroma(color) < 0.3 || nearest >= 25, `${name} ${color} looks like a severity (hue gap ${nearest.toFixed(0)}°)`);
    assert.ok(contrast(color, '#041020') >= 4, `${name} ${color} readable on the glass`);
  }
});

test('statuses differ by lightness: escalated brightest, closed dimmest', () => {
  const l = (hex) => contrast(hex, '#000000');
  assert.ok(l(STATUS_COLORS.escalated) > l(STATUS_COLORS.acknowledged));
  assert.ok(l(STATUS_COLORS.acknowledged) > l(STATUS_COLORS.open));
  assert.ok(l(STATUS_COLORS.open) > l(STATUS_COLORS.closed));
});
