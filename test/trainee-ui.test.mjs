import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { viewStepDisabled } from '../apps/xr/src/scene/viewpanel-layout.js';
import { frameMeter } from '../apps/xr/src/scene/debug.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFile(resolve(ROOT, path), 'utf8');

test('trainee can leave alert detail without selecting a status action', async () => {
  const html = await read('apps/xr/index.html');
  const css = await read('apps/xr/src/style.css');
  assert.match(html, /id="inspect-back"[^>]*>Return to the queue<\/button>/);
  assert.match(html, /data-status="closed"[^>]*>Close…<\/button>/);
  assert.match(html, /data-status="acknowledged"[^>]*>Take it<\/button>/);
  assert.match(html, /role="group" aria-label="Triage status actions"/);
  assert.match(css, /#inspect-back[\s\S]*?@media \(max-width: 620px\)[\s\S]*?#inspect-back[^}]*width:\s*100%/);
});

test('pairing and offline help put trainee guidance first and host instructions in closed disclosures', async () => {
  const html = await read('apps/xr/index.html');
  const offline = await read('apps/xr/offline.html');
  assert.match(html, /Enter the 8-digit code your trainer gives you/);
  assert.match(html, /<details[^>]*id="pairing-host-help"/);
  assert.match(html, /<summary>For the trainer \/ host<\/summary>/);
  assert.match(html, /placeholder="8-digit code"/);
  assert.match(html, /Lost connection to the training server\./);
  assert.match(html, /If this keeps happening, ask your trainer\./);
  assert.match(html, /<details[^>]*id="gateway-host-help"/);
  assert.match(html, /<p role="status">Your current view may be out of date/);
  assert.match(offline, /Lost connection to the training server\./);
  assert.match(offline, /<details[^>]*id="offline-host-help"/);
  assert.match(offline, /Try again/);
  assert.match(await read('apps/xr/sw.js'), /const CACHE = 'siemxr-shell-v3'/);
});

test('RDP-unavailable copy reassures the trainee and keeps host setup in a collapsed section', async () => {
  const html = await read('apps/xr/index.html');
  const desktop = await read('apps/xr/src/desktop.js');
  assert.match(html, /id="remote-close"[^>]*>Back to alerts/);
  assert.doesNotMatch(html.match(/<button[^>]*id="remote-close"[^>]*>/)?.[0] || '', /secondary/);
  assert.match(html, /id="remote-host-help"[^>]*hidden/);
  assert.match(html, /<summary>For the trainer \/ host<\/summary>/);
  assert.match(desktop, /Remote desktop isn't available in this session\. Your alerts are still here\./);
  assert.match(desktop, /Your alerts are still here\./);
});

test('Mixed reality view names the two concepts and explains them', async () => {
  const source = await read('apps/xr/src/scene/viewpanel.js');
  const layout = await read('apps/xr/src/scene/viewpanel-layout.js');
  assert.match(source, /Real room visibility/);
  assert.match(source, /Window transparency/);
  assert.match(source, /More backdrop = less room/);
  assert.match(source, /Less window opacity = more room/);
  assert.match(layout, /Place wall/);
  assert.equal(viewStepDisabled('immersion', '-', { immersion: 0, immersionLocked: false }), true);
  assert.equal(viewStepDisabled('immersion', '+', { immersion: 1, immersionLocked: false }), true);
  assert.equal(viewStepDisabled('immersion', '+', { immersion: 0.5, immersionLocked: true }), true);
  assert.equal(viewStepDisabled('graph', '-', { windows: { graph: 0.1 } }), true);
  assert.equal(viewStepDisabled('graph', '+', { windows: { graph: 0.8 } }), false);
});

test('developer counters stay opt-in and the simulated wall is visibly labeled', async (t) => {
  const oldLocation = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const oldDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const output = { id: '', textContent: '' };
  globalThis.location = { search: '' };
  globalThis.document = { createElement: () => output, body: { append() {} } };
  t.after(() => {
    if (oldLocation) Object.defineProperty(globalThis, 'location', oldLocation); else delete globalThis.location;
    if (oldDocument) Object.defineProperty(globalThis, 'document', oldDocument); else delete globalThis.document;
  });
  assert.equal(frameMeter({}), null);
  globalThis.location.search = '?debug=1';
  assert.equal(typeof frameMeter({}), 'function');
  assert.equal(output.id, 'render-counters');
  const css = await read('apps/xr/src/style.css');
  const perfHud = await read('apps/xr/src/scene/perfhud.js');
  assert.match(perfHud, /this\.sprite\.visible = false/);
  // The label text lives on <body data-caption> so the page language can translate it.
  assert.match(css, /body\.sim-passthrough::after \{[^}]*content: attr\(data-caption\)/);
  assert.match(await read('apps/xr/index.html'), /<body data-caption="Pale wall = simulated room \(desktop preview\)">/);
  assert.match(await read('apps/xr/src/scene/textures.js'), /Select an alert to see its details\./);
});

