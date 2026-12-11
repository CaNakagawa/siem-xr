import test from 'node:test';
import assert from 'node:assert/strict';
import {hourlySeries,counterValue} from '../apps/xr/src/scene/kpi.js';
test('60 minute buckets include both ends and exclude stale and future records',()=>{
  const now=Date.UTC(2026,10,23,12,30,10);
  const times=[now,now-59*60000,now-60*60000,now+1];
  const bins=hourlySeries(times.map(t=>({severity:'high',time:new Date(t).toISOString()})),now);
  assert.equal(bins.high.length,60);assert.equal(bins.high[0],1);assert.equal(bins.high[59],1);
  assert.equal(bins.high.reduce((a,b)=>a+b),2);
});
test('integer counters interpolate increasing and decreasing totals without overshoot',()=>{
  assert.deepEqual([-.2,.5,1.2].map(k=>counterValue(0,8,k)),[0,7,8]);
  assert.equal(counterValue(8,0,.5),1);
});
