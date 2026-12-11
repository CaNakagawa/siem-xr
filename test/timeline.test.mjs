// Case timeline layout: time-proportional x, one lane per kind, nudged duplicates, nearest pick.

import test from 'node:test';
import assert from 'node:assert/strict';
import { timelineLayout, nearestItem, tickLabel, LANES } from '../apps/xr/src/scene/timeline-math.js';

const at = (minutes) => new Date(Date.UTC(2026, 10, 27, 10, minutes)).toISOString();

test('events sit in time order on their lane, inside the margins', () => {
  const events = [
    { time: at(30), kind: 'note', title: 'n' },
    { time: at(0), kind: 'alert', title: 'a' },
    { time: at(60), kind: 'hunt', title: 'h' },
    { time: 'garbage', kind: 'event', title: 'skipped' },
  ];
  const { items, ticks, start, end } = timelineLayout(events, 1000);
  assert.equal(items.length, 3, 'invalid times are skipped');
  assert.deepEqual(items.map((item) => item.event.title), ['a', 'n', 'h']);
  assert.ok(Math.abs(items[0].x - 40) < 1e-6 && Math.abs(items[2].x - 960) < 1e-6);
  assert.ok(Math.abs(items[1].x - 500) < 1e-6, 'halfway in time is halfway across');
  assert.equal(items[1].lane, LANES.indexOf('note'));
  assert.equal(ticks.length, 6);
  assert.equal(start, at(0)); assert.equal(end, at(60));
});

test('simultaneous events stay apart, a single moment gets a span, picks find the nearest', () => {
  const same = [0, 1, 2].map((i) => ({ time: at(5), kind: 'event', title: `e${i}` }));
  const { items } = timelineLayout(same, 1000);
  assert.ok(items[1].x - items[0].x >= 12 - 1e-9 && items[2].x - items[1].x >= 12 - 1e-9);
  assert.equal(nearestItem(items, items[2].x + 2, items[2].lane, 40).event.title, 'e2');
  assert.equal(nearestItem(items, 900, 0, 40), null);
  assert.deepEqual(timelineLayout([], 100).items, []);
  assert.equal(tickLabel(at(5), 3_600_000), '10:05:00');
  assert.equal(tickLabel(at(5), 5 * 86_400_000), '11-27');
});
