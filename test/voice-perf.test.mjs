// Voice commands: fixed phrases in English and Portuguese, whole-phrase matches only.
// Performance readout maths.

import test from 'node:test';
import assert from 'node:assert/strict';
import { parseVoiceCommand } from '../apps/xr/src/voice-commands.js';
import { frameStats, FPS_TARGET } from '../apps/xr/src/scene/perf-math.js';

test('voice: known phrases map to commands, in both languages, with a wake word or filler', () => {
  assert.equal(parseVoiceCommand('Back'), 'back');
  assert.equal(parseVoiceCommand('room, go back please'), 'back');
  assert.equal(parseVoiceCommand('Voltar'), 'back');
  assert.equal(parseVoiceCommand('sala avançar'), 'forward');
  assert.equal(parseVoiceCommand('exit hunt mode'), 'exit-hunt', 'longest phrase wins over "hunt"');
  assert.equal(parseVoiceCommand('modo hunt'), 'hunt');
  assert.equal(parseVoiceCommand('linha do tempo'), 'timeline');
  assert.equal(parseVoiceCommand('Relatório!'), 'report');
  assert.equal(parseVoiceCommand('esconder alertas'), 'hide-alerts');
});

test('voice: anything else does nothing (no free text becomes an action)', () => {
  assert.equal(parseVoiceCommand('they went back home'), null);
  assert.equal(parseVoiceCommand('delete all alerts'), null);
  assert.equal(parseVoiceCommand('back back back back back back'), null);
  assert.equal(parseVoiceCommand(''), null);
  assert.equal(parseVoiceCommand(undefined), null);
});

test('performance: fps from frame intervals and the worst frame', () => {
  assert.deepEqual(frameStats([]), { fps: 0, worstMs: 0 });
  const { fps, worstMs } = frameStats([13.9, 13.9, 13.9, 30]);
  assert.ok(Math.abs(fps - 4000 / 71.7) < 1e-9);
  assert.equal(worstMs, 30);
  assert.equal(FPS_TARGET, 72);
});
