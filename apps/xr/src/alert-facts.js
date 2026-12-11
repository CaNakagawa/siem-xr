// What the alert detail shows (step 2 of the investigation flow: what fired, on
// what, and why it is suspicious), in one order for the headset panel and the desktop inspector.
// Pure functions, no three.js, so node:test can load them.

import { techniqueLabel } from './attack-names.js';
import { verdictLine } from './triage-reasons.js';

/** "2026-12-10 03:04 UTC": the header and the hunt windows are in UTC too. */
export function utcText(iso) {
  const time = Date.parse(iso);
  return Number.isFinite(time) ? `${new Date(time).toISOString().slice(0, 16).replace('T', ' ')} UTC` : String(iso || '');
}

/** "42 min ago", "3 h ago", "2 d ago". */
export function ago(iso, now = Date.now()) {
  const minutes = Math.max(0, Math.round((now - Date.parse(iso)) / 60000));
  if (!Number.isFinite(minutes)) return '';
  if (minutes < 1) return 'now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
}

// Short evidence labels for the narrow label column.
// One plain-language line per ATT&CK technique family: what the alert may mean and what to check
// first. For analysts who do not read the technique names yet (Aprendiz profiles, 2026-12-11).
// A hint, not a verdict.
const PLAIN = {
  T1003: 'Someone may be reading passwords from memory. Check who ran it and where that account signs in next.',
  T1021: 'A login to another machine over the network. Check that this user normally connects to that host.',
  T1027: 'A hidden or encoded command. Decode it and check what it runs.',
  T1036: 'A program dressed up as a normal one. Check its path and what started it.',
  T1046: 'A scan for open services on the network. Check whether this host is an approved scanner.',
  T1047: 'Remote management (WMI) ran a command. Check that an administrator expected it.',
  T1053: 'A scheduled task, which can run a program again later. Check what it runs and who created it.',
  T1055: 'Code was put into another running program. Check that program and what started it.',
  T1059: 'A script or shell ran a command. Read the command line and check that the user expected it.',
  T1070: 'Logs or files were removed, maybe to hide what happened. Check what went and who removed it.',
  T1071: 'Network traffic that may be a remote-control channel. Check the destination and how often it repeats.',
  T1078: 'A real account used in an unusual way. Check with the account owner that it was them.',
  T1105: 'A file was downloaded onto the host. Check the file and where it came from.',
  T1110: 'Many password attempts. Check whether one of them worked.',
  T1190: 'A public service may have been attacked. Check the request and the server logs.',
  T1204: 'A user opened a file or link that started something. Check the file and what it started.',
  T1486: 'Files may be being encrypted (ransomware). Escalate now and check the host.',
  T1490: 'Backups or shadow copies were deleted, often a step before ransomware. Escalate and check the host.',
  T1543: 'A new service or system process was created. Check what it runs.',
  T1547: 'Something set itself to start with the system. Check what it runs.',
  T1566: 'A phishing message. Check who else received it and who opened it.',
  T1569: 'A program was started as a system service. Check what it runs and who started it.',
};
const PLAIN_DEFAULT = 'A detection rule matched this activity. Check whether the user or the owner of the host expected it.';

/** The plain-language line for an alert, from its first technique with one (MEANS in the detail). */
export function plainMeaning(alert) {
  for (const technique of alert.techniques || []) {
    const line = PLAIN[String(technique).toUpperCase().trim().split('.')[0]];
    if (line) return line;
  }
  return PLAIN_DEFAULT;
}

const SHORT = { 'Command line': 'CMD LINE', Parent: 'PARENT', 'Target file': 'FILE', Registry: 'REGISTRY', 'Dest. port': 'PORT', URL: 'URL' };

/**
 * The labelled rows of an alert's detail, in reading order: when, how often, who took it and the
 * verdict, what it may mean in plain words, the evidence (the values that made the rule fire, up to two lines each), the rule and
 * the techniques by name. Each row: { label, value, lines (max lines), strong (white) }.
 */
export function detailRows(alert, now = Date.now()) {
  const rows = [{ label: 'TIME', value: `${utcText(alert.time)} · ${ago(alert.time, now)}` }];
  if (alert.groupCount > 1) rows.push({ label: 'REPEATS', value: `${alert.groupCount} alerts, first ${ago(alert.groupOldest, now)} · actions apply to all`, strong: true });
  const verdict = verdictLine({ verdict: alert.statusVerdict, reason: alert.statusReason });
  const status = alert.status || 'open';
  rows.push({ label: 'STATUS', value: status === 'open' ? 'open · nobody has taken it' : `${status}${alert.statusBy ? ` by ${alert.statusBy}` : ''}${verdict ? ` · ${verdict}` : ''}` });
  rows.push({ label: 'MEANS', value: plainMeaning(alert), lines: 3 });
  for (const item of (alert.evidence || []).slice(0, 4)) {
    rows.push({ label: SHORT[item.label] || String(item.label).toUpperCase().slice(0, 9), value: item.value, lines: 2, strong: true });
  }
  rows.push({ label: 'RULE', value: alert.rule || '—' });
  const techniques = (alert.techniques || []).slice(0, 3);
  techniques.forEach((technique, index) => rows.push({ label: index ? '' : 'ATT&CK', value: techniqueLabel(technique) }));
  if ((alert.techniques || []).length > 3) rows.push({ label: '', value: `+${alert.techniques.length - 3} more` });
  rows.push({ label: 'SOURCE', value: alert.source });
  return rows;
}

/**
 * Other open alerts that name this alert's host and user: "WS-FIN-07: 2 other open alerts". The
 * first sign that it is not alone, before any triage. [{ type, value, open }], hosts first.
 */
export function alsoOn(alerts, alert) {
  const out = [];
  for (const type of ['host', 'user']) {
    for (const entity of (alert.entities || []).filter((one) => one.type === type).slice(0, 2)) {
      const value = String(entity.value).toLowerCase();
      const ids = new Set(alert.groupIds || [alert.id]);
      const open = (alerts || []).filter((other) => !ids.has(other.id) && other.status !== 'closed'
        && other.entities?.some((one) => one.type === type && String(one.value).toLowerCase() === value)).length;
      if (open) out.push({ type, value: entity.value, open });
    }
  }
  return out;
}

/**
 * Step 5 (scope): how far it went, from the investigation graph. "2 hosts · 1 user · 6 indicators"
 * (indicators: every other node: process, hash, address, domain, file...). Hidden nodes excluded.
 */
export function scopeText(graph, hidden = new Set()) {
  const nodes = (graph?.nodes || []).filter((node) => !hidden.has(node.id));
  const count = (test) => nodes.filter(test).length;
  const hosts = count((node) => node.type === 'host');
  const users = count((node) => node.type === 'user');
  const others = nodes.length - hosts - users;
  const part = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;
  return nodes.length ? [part(hosts, 'host'), part(users, 'user'), part(others, 'indicator')].join(' · ') : '';
}
