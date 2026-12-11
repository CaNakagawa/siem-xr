import test from 'node:test';
import assert from 'node:assert/strict';
import {AutoQuality} from '../apps/xr/src/scene/quality.js';
const sample=(controller,ms,frames,rate=72)=>{let level;for(let i=0;i<frames;i++)level=controller.sample(ms,rate);return level;};
test('Auto starts high and steps down once per overloaded two-second window',()=>{
  const q=new AutoQuality();
  assert.equal(sample(q,20,99),'High');assert.equal(q.sample(20),'Medium');
  assert.equal(sample(q,20,100),'Low');
});
test('recovery requires ten continuous seconds of headroom for each step',()=>{
  const q=new AutoQuality();sample(q,20,200);
  assert.equal(sample(q,10,999),'Low');assert.equal(q.sample(10),'Medium');
  assert.equal(sample(q,10,1000),'High');
});
test('0.9.6: frames locked to the headset display (exactly one interval) recover from Low',()=>{
  const q=new AutoQuality();sample(q,1000/36,300); // a slow moment: every other refresh missed
  assert.equal(q.sample(1000/36),'Low');
  assert.equal(sample(q,1000/72,72*12),'Medium'); // vsync-locked: median is the whole interval
  assert.equal(sample(q,1000/72,72*12),'High');
});
test('a few late frames reset recovery without stepping down; isolated stalls do not downgrade',()=>{
  const q=new AutoQuality();sample(q,20,100);
  sample(q,10,800);
  for(let i=0;i<40;i++){sample(q,10,9);q.sample(30);} // 10% late: no step either way
  assert.equal(sample(q,10,200),'Medium');
  const high=new AutoQuality();sample(high,10,150);assert.equal(high.sample(510),'High');
  assert.equal(sample(high,12.5,160,90),'Medium');
});

import { motionChoice, reducedMotion, toggleMotion, TRANSITION_STEP } from '../apps/xr/src/scene/quality.js';
test('Reduce motion follows the system until the analyst chooses, then the choice wins', () => {
  assert.equal(motionChoice(undefined), 'system');
  assert.equal(motionChoice(false), 'system'); // the old boolean default, not a choice
  assert.equal(motionChoice(true), 'on');
  assert.equal(motionChoice('off'), 'off');
  assert.equal(motionChoice('bogus'), 'system');
  assert.equal(reducedMotion('system', true), true);
  assert.equal(reducedMotion('system', false), false);
  assert.equal(reducedMotion('off', true), false, 'a headset that reports reduced motion can still animate');
  assert.equal(reducedMotion('on', false), true);
  assert.equal(toggleMotion('system', true), 'off');
  assert.equal(toggleMotion('off', true), 'on');
  assert.equal(toggleMotion('system', false), 'on');
});
test('a slow frame cannot finish a transition (0.45 s link growth needs at least 14 frames)', () => {
  assert.ok(TRANSITION_STEP <= 1 / 30);
  assert.ok(Math.ceil(0.45 / TRANSITION_STEP) >= 14);
  assert.ok(1 / 72 < TRANSITION_STEP, 'normal headset frames run at full speed');
});
