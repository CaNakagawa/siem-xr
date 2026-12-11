export const LEVELS = ['critical','high','medium','low'];

export function hourlySeries(alerts, now) {
  const end = Math.floor(now / 60000);
  const buckets = Object.fromEntries(LEVELS.map(level => [level,Array(60).fill(0)]));
  for (const alert of alerts) {
    const timestamp = Date.parse(alert.time);
    const offset = Math.floor(timestamp / 60000) - end + 59;
    if (timestamp <= now && offset >= 0 && offset < 60 && buckets[alert.severity]) buckets[alert.severity][offset]++;
  }
  return buckets;
}

export function counterValue(from,to,fraction) {
  const k=Math.min(1,Math.max(0,fraction));
  return Math.round(from+(to-from)*(1-(1-k)**3));
}

/**
 * The oldest alert nobody has taken yet (status open), as { minutes, alert, count }, or null.
 * "Oldest untaken: 42 min" in the header is the queue's waiting time at a glance.
 */
export function oldestUntaken(alerts, now = Date.now()) {
  let oldest = null;
  let count = 0;
  for (const alert of alerts) {
    if ((alert.status || 'open') !== 'open') continue;
    const time = Date.parse(alert.time);
    if (!Number.isFinite(time)) continue;
    count += 1;
    if (!oldest || time < Date.parse(oldest.time)) oldest = alert;
  }
  return oldest ? { minutes: Math.max(0, Math.floor((now - Date.parse(oldest.time)) / 60000)), alert: oldest, count } : null;
}

/** "42 min", "3 h 05", "2 d 4 h". */
export function waitText(minutes) {
  if (minutes < 60) return `${minutes} min`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)} h ${String(minutes % 60).padStart(2, '0')}`;
  return `${Math.floor(minutes / 1440)} d ${Math.floor((minutes % 1440) / 60)} h`;
}
