import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../apps/xr/index.html', import.meta.url), 'utf8');
const toolbar = html.slice(html.indexOf('<header id="toolbar"'), html.indexOf('</header>'));
const settings = html.slice(html.indexOf('<dialog id="settings"'), html.indexOf('</dialog>', html.indexOf('<dialog id="settings"')));

test('simulated data (training mode) is chosen only in Settings', () => {
  assert.doesNotMatch(toolbar, /<select|name="mode"/, 'no mode switch in the toolbar');
  assert.match(toolbar, /id="training-badge"[^>]*hidden/, 'the toolbar only shows that training mode is on');
  assert.match(settings, /<legend>Mode and simulated data<\/legend>/);
  assert.match(settings, /value="normal"> Normal: live alerts only, no simulated data/);
  assert.match(settings, /value="training"> Training \/ tutorial: adds simulated example alerts/);
});

test('the page code no longer looks for a toolbar mode switch', () => {
  const boot = readFileSync(new URL('../apps/xr/src/bootstrap.js', import.meta.url), 'utf8');
  assert.doesNotMatch(boot, /mode-select/);
  assert.match(boot, /input\[name="mode"\]/, 'Settings still reads and writes the mode');
});
