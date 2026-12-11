// A tiny tween runner driven by the render loop. No timers: every animation advances in
// tick(dt), so animations pause with the page and stay in step with XR frames.

const active = new Set();

import { ease } from './theme.js';
export { ease };

/**
 * Run update(easedK, k) every frame for `duration` seconds.
 * Returns a handle with cancel(). Passing `owner` cancels the owner's previous tween with the same key.
 */
export function tween(duration, update, { curve = ease.outCubic, done, owner, key = 'tween' } = {}) {
  if (owner?.userData?.[key]) owner.userData[key].cancel();
  const job = { elapsed: 0, duration: Math.max(duration, 0.001), update, curve, done };
  const handle = { cancel: () => active.delete(job) };
  if (owner) owner.userData[key] = handle;
  active.add(job);
  return handle;
}

const jobs=[];
export function tick(dt,instant=false) {
  jobs.length=0;
  for(const job of active)jobs.push(job);
  for (const job of jobs) {
    job.elapsed = instant?job.duration:job.elapsed+dt;
    const k = Math.min(1, job.elapsed / job.duration);
    job.update(job.curve(k), k);
    if (k >= 1) {
      active.delete(job);
      job.done?.();
    }
  }
}
