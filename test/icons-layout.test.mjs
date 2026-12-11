import test from 'node:test';
import assert from 'node:assert/strict';
import { iconKind } from '../apps/xr/src/scene/icon-kind.js';
import { typeLayout, severityLayout, layoutFor } from '../apps/xr/src/scene/graph-layout.js';

test('indicators get recognisable icons', () => {
  assert.equal(iconKind('user', 'CORP\\svc-backup'), 'person');
  assert.equal(iconKind('user', 'an***#4617@example.test'), 'email');
  assert.equal(iconKind('host', 'SRV-FILE-01'), 'server');
  assert.equal(iconKind('host', 'DC-01'), 'server');
  assert.equal(iconKind('host', 'WS-FIN-07'), 'monitor');
  assert.equal(iconKind('domain', 'c2.example'), 'domain');
  assert.equal(iconKind('weird', 'x'), 'dot');
});

test('sort by type puts each type in its own column; by severity puts critical in the middle', () => {
  const nodes = [
    { id: 'user:a', type: 'user', value: 'a', maxSeverity: 'low' }, { id: 'host:h', type: 'host', value: 'h', maxSeverity: 'critical' },
    { id: 'host:g', type: 'host', value: 'g', maxSeverity: 'high' }, { id: 'ip:1', type: 'ip', value: '1', maxSeverity: 'medium' },
  ];
  const byType = typeLayout(nodes);
  assert.ok(byType.get('user:a')[0] < byType.get('host:h')[0] && byType.get('host:h')[0] < byType.get('ip:1')[0]);
  assert.equal(byType.get('host:g')[0], byType.get('host:h')[0], 'same column');
  assert.ok(byType.get('host:g')[1] > byType.get('host:h')[1], 'sorted by name, top down');
  const bySeverity = severityLayout(nodes);
  const r = (id) => Math.hypot(bySeverity.get(id)[0], bySeverity.get(id)[1]);
  assert.ok(r('host:h') < r('host:g') && r('host:g') < r('ip:1') && r('ip:1') < r('user:a'));
  assert.equal(layoutFor('nope', nodes, []).size, 4, 'unknown sort falls back to hubs');
  for (const layout of [byType, bySeverity]) for (const p of layout.values()) assert.ok(p.every(Number.isFinite) && Math.hypot(p[0], p[1]) <= 0.61);
});

import { starLayout, circleLayout, lineLayout, treeLayout, constellationLayout } from '../apps/xr/src/scene/graph-layout.js';
import { SwipeDetector, swipeCommand } from '../apps/xr/src/swipe.js';

test('the other arrangements are bounded, deterministic, and shaped as named', () => {
  const nodes = ['user:u', 'host:h', 'process:p', 'process:c', 'ip:1', 'domain:d'].map((id) => ({ id, type: id.split(':')[0], value: id.split(':')[1] }));
  const edges = [{ from: 'user:u', to: 'host:h' }, { from: 'host:h', to: 'process:p' }, { from: 'process:p', to: 'process:c' }, { from: 'process:p', to: 'ip:1' }, { from: 'ip:1', to: 'domain:d' }];
  const star = starLayout(nodes, edges);
  assert.deepEqual(star.get('process:p').slice(0, 2), [0, 0], 'the most connected indicator is the centre');
  const line = lineLayout(nodes);
  assert.ok(line.get('user:u')[0] < line.get('host:h')[0] && line.get('host:h')[0] < line.get('ip:1')[0] && line.get('ip:1')[0] < line.get('domain:d')[0]);
  const tree = treeLayout(nodes, edges);
  assert.ok(tree.get('user:u')[1] > tree.get('host:h')[1] && tree.get('host:h')[1] > tree.get('process:p')[1] && tree.get('process:p')[1] > tree.get('process:c')[1], 'each link goes one level down');
  const circle = circleLayout(nodes);
  for (const p of circle.values()) assert.ok(Math.abs(Math.hypot(p[0], p[1]) - 0.46) < 1e-9);
  const sky = constellationLayout(nodes, edges);
  assert.deepEqual(sky, constellationLayout([...nodes].reverse(), [...edges].reverse()));
  assert.ok([...sky.values()].some((p) => Math.abs(p[2]) > 0.05), 'it uses depth');
  for (const layout of [star, line, tree, circle, sky]) for (const p of layout.values()) assert.ok(p.every(Number.isFinite) && Math.hypot(...p) <= 0.56);
});

test('swipes need an open hand moving fast and far; each command maps to one hand', () => {
  const run = (xs, pinching = false, dt = 0.04) => { const d = new SwipeDetector(); let out = null; xs.forEach((x, i) => { out = d.push(i * dt, { x, z: -0.4 }, pinching) || out; }); return out; };
  assert.equal(run([0.3, 0.22, 0.12, 0.02, -0.06]), 'left');
  assert.equal(run([-0.2, -0.1, 0.0, 0.1]), 'right');
  assert.equal(run([0.3, 0.22, 0.12, 0.02, -0.06], true), null, 'not while pinching');
  assert.equal(run([0.3, 0.28, 0.26, 0.24, 0.22]), null, 'too short');
  assert.equal(run([0.3, 0.2, 0.1, 0.0], false, 0.2), null, 'too slow');
  assert.equal(run([0.2, 0.15, 0.1, 0.06, 0.02], false, 0.07), 'left', 'a relaxed slap: 0.18 m in 0.28 s');
  assert.equal(run([0.2, 0.15, 0.1, 0.06, 0.02], true, 0.07), null, 'not while holding a pinch');
  assert.equal(swipeCommand('right', 'left'), 'back');

  assert.equal(swipeCommand('left', 'right'), 'forward');
  assert.equal(swipeCommand('left', 'left'), null);
});

test('turning the head with still hands is not a swipe (0.9.0)', () => {
  // A still wrist 0.4 m in front; the head turns 40 degrees in 0.2 s. The old detector projected
  // the wrist on the head's right axis each frame and saw 0.26 m of sideways motion.
  const d = new SwipeDetector();
  let out = null;
  for (let i = 0; i <= 5; i++) {
    const yaw = (i / 5) * 0.7;
    out = d.push(i * 0.04, { x: 0, z: -0.4, yaw, rx: Math.cos(yaw), rz: -Math.sin(yaw) }, false) || out;
  }
  assert.equal(out, null, 'still hand, turning head');
  // Turning the body carries the hand: the wrist moves in the room, but the head turned too.
  const body = new SwipeDetector();
  out = null;
  for (let i = 0; i <= 5; i++) {
    const yaw = (i / 5) * 0.7;
    out = body.push(i * 0.04, { x: -0.4 * Math.sin(yaw), z: -0.4 * Math.cos(yaw), yaw, rx: Math.cos(yaw), rz: -Math.sin(yaw) }, false) || out;
  }
  assert.equal(out, null, 'whole body turning');
  // A real slap with the head still, facing -z (right is +x), in world coordinates.
  const slap = new SwipeDetector();
  out = null;
  [0.2, 0.15, 0.1, 0.06, 0.02].forEach((x, i) => { out = slap.push(i * 0.07, { x, z: -0.4, yaw: 0, rx: 1, rz: 0 }, false) || out; });
  assert.equal(out, 'left');
  // The same slap while facing +x (right is +z): motion along world z.
  const turned = new SwipeDetector();
  out = null;
  [0.2, 0.15, 0.1, 0.06, 0.02].forEach((z, i) => { out = turned.push(i * 0.07, { x: 0.4, z, yaw: -Math.PI / 2, rx: 0, rz: 1 }, false) || out; });
  assert.equal(out, 'left');
});

test('head turns that take the hand out of tracking are not a slap (0.9.5)', async () => {
  const { HeadTurn, SWIPE } = await import('../apps/xr/src/swipe.js');
  const slap = (samples) => { const d = new SwipeDetector(); let out = null; for (const [t, x, extra = {}] of samples) out = d.push(t, { x, z: -0.4, yaw: 0, rx: 1, rz: 0, ...extra }, false) || out; return out; };
  // The hand is lost for 0.2 s while the head turns, then reappears 25 cm away: a jump, not a slap.
  assert.equal(slap([[0, 0], [0.03, 0], [0.06, 0], [0.26, 0.25], [0.29, 0.25], [0.32, 0.25]]), null);
  // A hand outside the view (where tracking guesses) starts over.
  assert.equal(slap([[0, 0.2, { inView: false }], [0.07, 0.15, { inView: false }], [0.14, 0.1], [0.21, 0.06], [0.28, 0.02]]), null);
  // The head turned recently (sampled every frame, hands or not): ignored.
  const head = new HeadTurn();
  [0, 0.1, 0.2, 0.3].forEach((t, i) => head.push(t, i * 0.12));
  assert.ok(head.turn > SWIPE.maxTurn);
  assert.equal(slap([[0, 0.2], [0.07, 0.15], [0.14, 0.1], [0.21, 0.06], [0.28, 0.02, { headTurn: head.turn }]]), null);
  // Leaning (the head and the hands move together) is not a slap; the same hand motion with a still head is.
  assert.equal(slap([0.2, 0.15, 0.1, 0.06, 0.02].map((x, i) => [i * 0.07, x, { hx: x }])), null);
  assert.equal(slap([0.2, 0.15, 0.1, 0.06, 0.02].map((x, i) => [i * 0.07, x, { hx: 0, inView: true, headTurn: 0.05 }])), 'left');
});
