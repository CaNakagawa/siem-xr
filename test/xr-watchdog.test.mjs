import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createXrWatchdog, XR_STALL_MS } from '../apps/xr/src/xr-watchdog.js';

const clock = () => { let t = 0; return { now: () => t, advance: (ms) => { t += ms; } }; };

test('a visible session without XR frames for longer than the limit is stalled', () => {
  const c = clock();
  const dog = createXrWatchdog({ now: c.now });
  c.advance(XR_STALL_MS);
  assert.equal(dog.stalled(), false, 'exactly the limit is not yet a stall');
  c.advance(1);
  assert.equal(dog.stalled(), true);
});

test('frames keep the session alive', () => {
  const c = clock();
  const dog = createXrWatchdog({ now: c.now });
  for (let i = 0; i < 100; i++) { c.advance(1000); dog.frame(); }
  assert.equal(dog.stalled(), false);
});

test('hidden and blurred sessions are never stalled, however long', () => {
  const c = clock();
  const dog = createXrWatchdog({ now: c.now });
  dog.visibility('hidden'); // headset off, or the Guardian in front
  c.advance(10 * XR_STALL_MS);
  assert.equal(dog.stalled(), false);
  dog.visibility('visible-blurred'); // system menu open
  c.advance(10 * XR_STALL_MS);
  assert.equal(dog.stalled(), false);
});

test('coming back to visible starts the clock again: a Guardian pause that resumes is not cut short', () => {
  const c = clock();
  const dog = createXrWatchdog({ now: c.now });
  c.advance(XR_STALL_MS - 1000);
  dog.visibility('hidden');
  c.advance(20000);
  dog.visibility('visible');
  c.advance(XR_STALL_MS - 1);
  assert.equal(dog.stalled(), false);
  c.advance(2);
  assert.equal(dog.stalled(), true, 'still no frame a full window after it came back: the browser did not resume');
});

test('the room starts the watchdog on each immersive session and reports a stall on the page', () => {
  const main = readFileSync(new URL('../apps/xr/src/main.js', import.meta.url), 'utf8');
  const start = main.slice(main.indexOf('await renderer.xr.setSession(session);'), main.indexOf('onStart(mode, session);'));
  assert.match(start, /watchSession\(session\)/, 'every session is watched once it is set');
  const watch = main.slice(main.indexOf('function watchSession'));
  assert.match(watch, /session\.requestAnimationFrame\(tick\)/, 'its own XR frame callback measures delivery');
  assert.match(watch, /sessionNote\(XR_STALL_MESSAGE\)[\s\S]*session\.end\(\)/, 'says why on the page, then ends the session');
});
