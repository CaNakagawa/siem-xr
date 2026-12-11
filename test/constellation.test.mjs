import test from 'node:test';
import assert from 'node:assert/strict';
import { sphereDirections, sphereOrder } from '../apps/xr/src/scene/graph-layout.js';
import { parseVoiceCommand } from '../apps/xr/src/voice-commands.js';

test('Constellation 360: unit directions all around the viewer, most-ahead first', () => {
  const dirs = sphereDirections(40);
  assert.equal(dirs.length, 40);
  for (const [x, y, z] of dirs) assert.ok(Math.abs(Math.hypot(x, y, z) - 1) < 1e-9);
  const quadrants = new Set(dirs.map(([x, , z]) => `${x >= 0}${z >= 0}`));
  assert.equal(quadrants.size, 4, 'covers front, back, left and right');
  for (let i = 1; i < dirs.length; i++) assert.ok(dirs[i][2] >= dirs[i - 1][2], 'ordered from straight ahead to behind');
  assert.ok(dirs[0][2] < -0.9, 'the first one is nearly straight ahead');
  const elevations = dirs.map(([, y]) => Math.asin(y));
  assert.ok(Math.min(...elevations) >= -0.42 - 1e-9 && Math.max(...elevations) <= 0.78 + 1e-9, 'inside the band');
  assert.deepEqual(sphereDirections(0), []);
  assert.deepEqual(sphereDirections(7), sphereDirections(7), 'deterministic');
});

test('Constellation 360 puts the most severe indicators first', () => {
  const order = sphereOrder([
    { id: 'b', maxSeverity: 'low', alerts: [1] },
    { id: 'a', maxSeverity: 'critical', alerts: [1] },
    { id: 'c', maxSeverity: 'critical', alerts: [1, 2, 3] },
  ]);
  assert.deepEqual(order.map((n) => n.id), ['c', 'a', 'b']);
});

test('voice: constellation and source tabs (EN/PT)', () => {
  assert.equal(parseVoiceCommand('room, constelação'), 'constellation');
  assert.equal(parseVoiceCommand('voltar ao grafo'), 'graph');
  assert.equal(parseVoiceCommand('mostrar splunk'), 'source:splunk');
  assert.equal(parseVoiceCommand('show elastic'), 'source:elastic');
  assert.equal(parseVoiceCommand('outras fontes'), 'source:others');
  assert.equal(parseVoiceCommand('todos os alertas'), 'source:all');
  assert.equal(parseVoiceCommand('splunk is down again today'), null, 'not a whole phrase');
});
