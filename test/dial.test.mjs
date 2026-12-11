import test from 'node:test';
import assert from 'node:assert/strict';
import { DIAL, DialTracker, rollAngle, fingerCurl, readingOrder, stepIndex, holdDistance, angleDelta, chooseScope } from '../apps/xr/src/dial.js';
import { floorPoint, clampAround, floorYaw } from '../apps/xr/src/floor-math.js';

const forward = { x: 0, y: 0, z: -1 }; // forearm pointing away from the analyst

test('roll is zero with the back of the hand up and clockwise is positive (0.9.3)', () => {
  assert.ok(Math.abs(rollAngle(forward, { x: 0, y: 1, z: 0 })) < 1e-9);
  // Looking along -z, clockwise turns the back of the hand from up toward the right (+x).
  assert.ok(Math.abs(rollAngle(forward, { x: 1, y: 0, z: 0 }) - Math.PI / 2) < 1e-9);
  assert.ok(Math.abs(rollAngle(forward, { x: -1, y: 0, z: 0 }) + Math.PI / 2) < 1e-9);
  // Forearm straight up still gives a defined angle.
  assert.ok(Number.isFinite(rollAngle({ x: 0, y: 1, z: 0 }, { x: 0, y: 0, z: 1 })));
});

test('finger curl separates an open hand and a pinch from a fist', () => {
  const wrist = { x: 0, y: 0, z: 0 };
  const knuckles = [{ x: 0, y: 0, z: -0.09 }, { x: 0.02, y: 0, z: -0.085 }, { x: 0.04, y: 0, z: -0.075 }];
  const open = [{ x: 0, y: 0, z: -0.175 }, { x: 0.02, y: 0, z: -0.165 }, { x: 0.04, y: 0, z: -0.14 }];
  const fist = [{ x: 0, y: -0.035, z: -0.055 }, { x: 0.02, y: -0.035, z: -0.05 }, { x: 0.04, y: -0.03, z: -0.045 }];
  assert.ok(fingerCurl(wrist, knuckles, open) < DIAL.fistOut);
  assert.ok(fingerCurl(wrist, knuckles, fist) > DIAL.fistIn);
});

function run(samples) {
  const dial = new DialTracker();
  return samples.map(([time, roll, curl, valid = true]) => dial.update(time, { valid, roll, curl }));
}

test('turning the wrist steps once per detent, in the turn direction', () => {
  const out = [];
  for (let i = 0; i <= 30; i++) out.push([i / 60, i * 0.05, 0.1]); // 1.5 rad clockwise over 0.5 s
  const steps = run(out).map((e) => e.steps);
  assert.equal(steps.filter((s) => s === 1).length, 3);
  assert.equal(steps.filter((s) => s === -1).length, 0);
  const back = [];
  for (let i = 0; i <= 12; i++) back.push([i / 60, -i * 0.05, 0.1]);
  assert.equal(run(back).filter((e) => e.steps === -1).length, 1);
});

test('small tremor and tracking jumps do not step', () => {
  const tremor = [];
  for (let i = 0; i < 120; i++) tremor.push([i / 60, Math.sin(i) * 0.15, 0.1]);
  assert.equal(run(tremor).filter((e) => e.steps).length, 0);
  // A 2 rad jump in one frame is a glitch.
  assert.equal(run([[0, 0, 0.1], [1 / 60, 2, 0.1], [2 / 60, 2, 0.1]]).filter((e) => e.steps).length, 0);
});

test('a quick fist is a click, a held fist starts and ends a hold, and a fist never steps', () => {
  const click = run([[0, 0, 0.1], [0.05, 0, 0.8], [0.25, 0, 0.8], [0.3, 0, 0.2]]);
  assert.equal(click.filter((e) => e.click).length, 1);
  assert.equal(click.filter((e) => e.holdStart).length, 0);

  const hold = [[0, 0, 0.1], [0.05, 0, 0.8]];
  for (let i = 1; i <= 40; i++) hold.push([0.05 + i / 60, i * 0.05, 0.8]); // turning while closed
  hold.push([0.8, 2, 0.2]);
  const events = run(hold);
  assert.equal(events.filter((e) => e.holdStart).length, 1);
  assert.equal(events.filter((e) => e.holdEnd).length, 1);
  assert.equal(events.filter((e) => e.click).length, 0);
  assert.equal(events.filter((e) => e.steps).length, 0);
  assert.ok(events.some((e) => e.twist > 0)); // the turn is still reported, for zoom
});

test('losing the hand while holding ends the hold', () => {
  const events = run([[0, 0, 0.9], [0.6, 0, 0.9], [0.7, 0, 0.9, false]]);
  assert.equal(events.filter((e) => e.holdStart).length, 1);
  assert.equal(events.at(-1).holdEnd, true);
});

test('reading order goes row by row, left to right, and the selector wraps', () => {
  const items = [{ id: 'c', x: 0.3, y: 0.5 }, { id: 'a', x: -0.3, y: 0.52 }, { id: 'b', x: 0, y: 0.49 }, { id: 'd', x: -0.2, y: 0.1 }];
  assert.deepEqual(readingOrder(items).map((i) => i.id), ['a', 'b', 'c', 'd']);
  assert.equal(stepIndex(-1, 1, 4), 0);
  assert.equal(stepIndex(-1, -1, 4), 3);
  assert.equal(stepIndex(3, 1, 4), 0);
  assert.equal(stepIndex(0, -1, 4), 3);
  assert.equal(stepIndex(0, 1, 0), -1);
});

test('held items come closer when the hands come together and go farther apart', () => {
  assert.ok(holdDistance(2, 0.4, 0.3, 0) < 2);
  assert.ok(holdDistance(2, 0.4, 0.5, 0) > 2);
  assert.ok(holdDistance(2, null, null, 0.5) > 2); // left wrist turn alone
  assert.equal(holdDistance(2, 0.6, 0, 0), 0.35);
  assert.equal(holdDistance(2, 0.1, 5, 0), 6);
  assert.ok(Math.abs(angleDelta(3, -3) - (2 * Math.PI - 6)) < 1e-9);
});

test('floor areas: a downward ray meets the floor, a level ray stops at the far limit', () => {
  const head = { x: 0, y: 1.6, z: 0 };
  const p = floorPoint(head, { x: 0, y: -0.8, z: -0.6 }, 0);
  assert.ok(Math.abs(p.z + 1.2) < 1e-9 && p.y === 0);
  const far = floorPoint(head, { x: 1, y: 0.2, z: 0 }, 0, 8);
  assert.deepEqual(far, { x: 8, y: 0, z: 0 });
  assert.deepEqual(clampAround({ x: 0, y: 0, z: -0.1 }, head, 0.5, 8), { x: 0, y: 0, z: -0.5 });
  assert.deepEqual(clampAround({ x: 0, y: 0, z: -20 }, head, 0.5, 8), { x: 0, y: 0, z: -8 });
  assert.ok(Math.abs(floorYaw({ x: 1, y: 0, z: 0 }) - Math.PI / 2) < 1e-9);
});

test('the right wrist moves inside the window you look at, and keeps it while you still look at it', () => {
  const items = [
    { group: 'alerts', x: -0.5, y: 0.1 }, { group: 'alerts', x: -0.3, y: 0.1 },
    { group: 'graph', x: 0.05, y: -0.02 }, { group: 'graph', x: 0.3, y: 0 },
  ];
  assert.equal(chooseScope(items, null), 'graph', 'nothing focused: the window at the centre of view');
  assert.equal(chooseScope(items, 'alerts'), 'graph', 'looked away from the alerts: switch');
  const near = [{ group: 'alerts', x: 0.1, y: 0 }, { group: 'graph', x: 0.05, y: 0 }];
  assert.equal(chooseScope(near, 'alerts'), 'alerts', 'still looking near the alerts: keep them');
  assert.equal(chooseScope(near, 'graph', 'alerts'), 'alerts', 'the window straight ahead wins');
  assert.equal(chooseScope(near, 'alerts', 'remote'), 'alerts', 'a gazed window without items is ignored');
  assert.equal(chooseScope([], 'alerts'), null);
  assert.equal(chooseScope(items, 'details'), 'graph', 'a window no longer in view is dropped');
});
