// Hunting: fixed, read-only searches that the headset can ask for by name. The headset sends
// a hunt id and an indicator (type + value); the gateway validates both, runs its own query
// templates against the configured sources, and returns rows. It never accepts a query.
//
// Every hunt is written once, over four normalized record types, and each backend only has to
// fetch records of a type with simple equality filters:
//   processes   { time, host, user, process, parent, commandLine, pid, ppid, hash }
//   logons      { time, host, user, srcIp, result: success|failure, logonType }
//   connections { time, host, srcIp, destIp, destPort, domain, process, bytesOut }
//   devices     { host, ip, os, owner, role }
// The backends that fetch those records live in hunt-backends.mjs (synthetic telemetry, EDR lab,
// Splunk, Elasticsearch, Wazuh); hunt files (hunt-files.mjs) are the second engine, which runs a
// platform's own query and maps its rows. Optional external reputation
// lookups (AbuseIPDB, VirusTotal) run only for public indicators and only when their keys are
// set: they send the indicator to that service.

import path from 'node:path';
import { maskValue } from '../../../packages/schema/index.mjs';
import { checkBaseUrl, loadCa, request } from '../../../packages/connectors/lib/http.mjs';
import { parseExport, splunkAuthorization } from '../../../packages/connectors/splunk.mjs';
import { wazuhAuthorization } from '../../../packages/connectors/wazuh.mjs';
import { TACTICS, tacticOrder, loadHuntFiles, watchHuntDirs, renderSplunk, renderSearch, renderKql, splunkReady, flattenAggs, rowFor } from './hunt-files.mjs';
import { sentinelClient } from '../../../packages/connectors/sentinel.mjs';
import { IPV4, ECS, PRIVATE_GLOBS, lower, fixtureBackend, edrLabBackend, splunkBackend, elasticBackend, wazuhBackend, timeRange, splunkTimes, ignoreClauses, dropAgentRows } from './hunt-backends.mjs';
// The record backends moved to hunt-backends.mjs; re-exported for callers of this module.
export * from './hunt-backends.mjs';

const bad = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode, code: 'hunt_error' });

// ---- Indicators ------------------------------------------------------------------------------

const PATTERNS = {
  ip: (v) => IPV4.test(v) || (/^[0-9a-f:]{2,39}$/i.test(v) && ipv6Words(v) !== null),
  host: (v) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(v),
  user: (v) => /^[A-Za-z0-9._@\\ *#$-]{1,80}$/.test(v),
  process: (v) => /^[A-Za-z0-9][A-Za-z0-9._ ()+-]{0,79}$/.test(v),
  hash: (v) => /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v),
  domain: (v) => /^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(v),
  file: (v) => /^[^"|`\x00-\x1f]{1,260}$/.test(v),
};
export const ENTITY_TYPES = Object.keys(PATTERNS);

/**
 * A process indicator as the hunts use it: the executable's name. Alerts often carry the full
 * path (Sysmon Image, Wazuh data.win.eventdata.image), which hunts match by name.
 */
export function huntValue(type, value) {
  if (type !== 'process' || typeof value !== 'string' || !/[\\/]/.test(value)) return value;
  return value.split(/[\\/]/).pop();
}

export function validIndicator(type, value) {
  return typeof value === 'string' && Object.hasOwn(PATTERNS, type) && PATTERNS[type](value);
}

/**
 * The eight 16-bit words of an IPv6 address, or null when it is not one. Accepts "::", a dotted
 * IPv4 tail (::ffff:10.0.0.1, as SIEM rows may carry) and a zone (fe80::1%eth0).
 */
function ipv6Words(ip) {
  let text = String(ip).toLowerCase().split('%')[0];
  const lastColon = text.lastIndexOf(':');
  if (lastColon < 0) return null;
  const last = text.slice(lastColon + 1);
  if (last.includes('.')) {
    if (!IPV4.test(last)) return null;
    const [a, b, c, d] = last.split('.').map(Number);
    text = `${text.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const parts = (s) => (s === '' ? [] : s.split(':'));
  const head = parts(halves[0]);
  const tail = halves.length === 2 ? parts(halves[1]) : [];
  if (halves.length === 1 ? head.length !== 8 : head.length + tail.length > 7) return null;
  const words = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
  return words.every((word) => /^[0-9a-f]{1,4}$/.test(word)) ? words.map((word) => parseInt(word, 16)) : null;
}

const embeddedIpv4 = (high, low) => `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;

/**
 * Private, loopback, link-local, carrier-grade NAT, and every IPv6 address that is not global
 * unicast. IPv6 forms that carry an IPv4 address (::ffff:a00:1, 64:ff9b::, 6to4) are judged by
 * that address. Anything that does not read as an address counts as private, so it never leaves.
 */
export function isPrivateIp(ip) {
  if (IPV4.test(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }
  const w = ipv6Words(ip);
  if (!w) return true;
  if (w.slice(0, 5).every((word) => word === 0) && w[5] === 0xffff) return isPrivateIp(embeddedIpv4(w[6], w[7])); // IPv4-mapped
  if (w[0] === 0x64 && w[1] === 0xff9b && w.slice(2, 6).every((word) => word === 0)) return isPrivateIp(embeddedIpv4(w[6], w[7])); // NAT64
  if (w[0] === 0x2002) return isPrivateIp(embeddedIpv4(w[1], w[2])); // 6to4
  if (w[0] === 0x2001 && w[1] === 0x0db8) return true; // documentation
  return (w[0] & 0xe000) !== 0x2000; // only 2000::/3 is global unicast
}

const PRIVATE_SUFFIXES = ['.local', '.lan', '.internal', '.corp', '.home', '.test', '.example', '.invalid', '.localhost', '.intranet'];
/** A domain that may be looked up on a public reputation service (not an internal name). */
export function isPublicDomain(domain) {
  const lower = domain.toLowerCase();
  return !PRIVATE_SUFFIXES.some((suffix) => lower.endsWith(suffix)) && !/(^|\.)example\.(com|net|org)$/.test(lower);
}

// ---- Catalogue -------------------------------------------------------------------------------

/** Pivots on one indicator. scope: internal/external narrows IP hunts; external: needs a key. */
export const PIVOTS = [
  { id: 'alerts', label: 'Alerts with this indicator', types: ENTITY_TYPES },
  { id: 'ip.devices', label: 'Related devices', types: ['ip'], scope: 'internal', needs: ['devices', 'connections'], span: 'context' },
  { id: 'ip.connections', label: 'Connections', types: ['ip'], needs: ['connections'] },
  { id: 'ip.logons', label: 'Sign-ins from this address', types: ['ip'], needs: ['logons'], span: 'context' },
  { id: 'ip.abuseipdb', label: 'AbuseIPDB report', types: ['ip'], scope: 'external', external: 'abuseipdb' },
  { id: 'ip.virustotal', label: 'Reputation (VirusTotal)', types: ['ip'], scope: 'external', external: 'virustotal' },
  { id: 'host.device', label: 'Device profile', types: ['host'], needs: ['devices'], span: 'context' },
  { id: 'host.processes', label: 'Process activity', types: ['host'], needs: ['processes'] },
  { id: 'host.connections', label: 'Network connections', types: ['host'], needs: ['connections'] },
  { id: 'host.logons', label: 'Sign-ins on this host', types: ['host'], needs: ['logons'], span: 'context' },
  { id: 'host.sessions', label: 'Sessions on this host', types: ['host'], needs: ['logons'], span: 'context' },
  { id: 'user.logons', label: 'Sign-ins', types: ['user'], needs: ['logons'], span: 'context' },
  { id: 'user.hosts', label: 'Hosts used', types: ['user'], needs: ['logons', 'processes'], span: 'context' },
  { id: 'user.processes', label: 'Processes started', types: ['user'], needs: ['processes'] },
  { id: 'process.tree', label: 'Process tree', types: ['process'], needs: ['processes'] },
  { id: 'process.hosts', label: 'Hosts running it', types: ['process'], needs: ['processes'], span: 'spread' },
  { id: 'process.connections', label: 'Its network connections', types: ['process'], needs: ['connections'] },
  { id: 'hash.hosts', label: 'Hosts with this hash', types: ['hash'], needs: ['processes'], span: 'spread' },
  { id: 'hash.virustotal', label: 'File reputation (VirusTotal)', types: ['hash'], external: 'virustotal' },
  { id: 'domain.connections', label: 'Hosts contacting it', types: ['domain'], needs: ['connections'], span: 'spread' },
  { id: 'domain.virustotal', label: 'Domain reputation (VirusTotal)', types: ['domain'], scope: 'external', external: 'virustotal' },
];

/** What a source must collect for each kind of hunt data (the empty-result explanation). */
const NEEDS_TEXT = {
  logons: 'sign-in events (Windows 4624/4625, Linux auth logs, Entra sign-ins)',
  connections: 'network events (Sysmon 3 and 22, firewall, proxy or DNS logs)',
  processes: 'process events (Sysmon 1, Windows 4688, EDR telemetry)',
  devices: 'a device inventory (Wazuh agents, Defender devices, a CMDB lookup)',
};
/** Why a hunt that ran found nothing, without claiming that nothing happened. */
export function emptyReason(entry, sources, window) {
  const needs = (entry.needs || []).map((need) => NEEDS_TEXT[need]).filter(Boolean);
  const from = sources.length ? sources.join(', ') : 'the sources';
  const span = typeof window === 'number' ? `in the last ${window} h` : windowText(window);
  return `${from} returned no rows ${span}. An empty result is not proof that nothing happened${needs.length ? `: this hunt needs ${needs.join(' or ')} in the SIEM` : ''}.`;
}

/** An alert time the gateway accepts as an anchor: a valid time, not in the future, at most a year old. */
export function anchorTime(at, now = Date.now()) {
  if (typeof at !== 'string' || at.length > 40) return null;
  const time = Date.parse(at);
  if (!Number.isFinite(time) || time > now + 5 * 60_000 || time < now - 366 * 86_400_000) return null;
  return time;
}
/**
 * The window of one hunt: the last `hours`, or a span around an alert's time. What happened at
 * that moment (processes, connections) is `around` minutes either side. Who was there (sign-ins,
 * sessions, the device) looks back a day, since a sign-in at 8:00 still counts at 15:00. Where else
 * it was seen (other hosts with this hash) looks back the whole gateway window.
 */
export function huntWindow(hours, limit, at, around, now = Date.now(), span = 'moment') {
  const anchor = anchorTime(at, now);
  if (anchor === null) return { hours, limit };
  const before = span === 'spread' ? hours * 60 : span === 'context' ? Math.min(hours * 60, Math.max(around, 24 * 60)) : around;
  return { hours, limit, from: anchor - before * 60_000, to: Math.min(now, anchor + around * 60_000), at: anchor, around, before };
}
/** What the panel says about a window. */
export function windowView(window) {
  if (!Number.isFinite(window.from)) return { hours: window.hours };
  const iso = (ms) => new Date(ms).toISOString();
  return { hours: window.hours, from: iso(window.from), to: iso(window.to), at: iso(window.at), around: window.around, before: window.before };
}
/** "in the last 24 h" or "between 14:45 and 15:45 UTC (30 min around the alert)". */
export function windowText(view) {
  if (!view?.from) return `in the last ${view?.hours ?? '?'} h`;
  const when = (iso) => iso.slice(0, 16).replace('T', ' ');
  const lead = view.before && view.before !== view.around ? `${view.before >= 120 ? `${Math.round(view.before / 60)} h` : `${view.before} min`} before to ${view.around} min after the alert` : `${view.around} min around the alert`;
  return `between ${when(view.from)} and ${when(view.to)} UTC (${lead})`;
}

/** Standard SOC searches for Hunt mode: no indicator needed. */
export const STANDARD = [
  { id: 'soc.failed-logons', tactics: ['credential-access'], label: 'Failed sign-ins (brute force, spraying)', group: 'Identity', needs: ['logons'] },
  { id: 'soc.lateral-movement', tactics: ['lateral-movement'], label: 'Lateral movement (SMB, RPC, RDP, WinRM, SSH)', group: 'Network', needs: ['connections'] },
  { id: 'soc.external-connections', tactics: ['command-and-control'], label: 'Outbound to external addresses', group: 'Network', needs: ['connections'] },
  { id: 'soc.beaconing', tactics: ['command-and-control'], label: 'Possible beaconing (regular intervals)', group: 'Network', needs: ['connections'] },
  { id: 'soc.recent-connections', tactics: ['command-and-control'], label: 'Network communications (last hour)', group: 'Network', needs: ['connections'], hours: 1 },
  { id: 'soc.office-child', tactics: ['execution'], label: 'Office apps starting shells or scripts', group: 'Endpoint', needs: ['processes'] },
  { id: 'soc.encoded-powershell', tactics: ['execution'], label: 'Encoded PowerShell', group: 'Endpoint', needs: ['processes'] },
  { id: 'soc.lsass-access', tactics: ['credential-access'], label: 'Credential dumping (LSASS)', group: 'Endpoint', needs: ['processes'] },
  { id: 'soc.scheduled-tasks', tactics: ['persistence'], label: 'Scheduled tasks created', group: 'Endpoint', needs: ['processes'] },
  { id: 'soc.shadow-copy', tactics: ['impact'], label: 'Shadow copy deletion', group: 'Endpoint', needs: ['processes'] },
  { id: 'soc.rare-processes', tactics: ['execution'], label: 'Rare processes (one host only)', group: 'Endpoint', needs: ['processes'] },
];

const scopeOf = (type, value) => (type === 'ip' ? (isPrivateIp(value) ? 'internal' : 'external')
  : type === 'domain' ? (isPublicDomain(value) ? 'external' : 'internal') : null);

/**
 * Why a hunt cannot run here, or null: an external lookup without its key, or a search whose
 * record types no configured source serves (`datasets`: what the backends can fetch).
 */
function unavailable(hunt, externals, datasets) {
  if (hunt.external) return externals[hunt.external] ? null : 'needs an API key: control page → Settings → Reputation lookups, then restart the gateway';
  if (datasets && hunt.needs && !hunt.needs.some((dataset) => datasets.has(dataset))) return `no configured source has ${hunt.needs.join(' or ')} records`;
  return null;
}

/**
 * Pivots offered for an indicator. External lookups without their key are left out (an
 * integration appears only once it is configured); searches no source can serve are listed but
 * marked, with why.
 */
export function pivotsFor(type, value, externals, datasets) {
  const scope = scopeOf(type, value);
  return PIVOTS.filter((pivot) => pivot.types.includes(type) && (!pivot.scope || !scope || pivot.scope === scope) && (!pivot.external || externals?.[pivot.external]))
    .map((pivot) => {
      const reason = unavailable(pivot, externals, datasets);
      return { id: pivot.id, label: pivot.label, external: pivot.external || null, available: !reason, ...(reason ? { reason } : {}) };
    });
}

// ---- External reputation (opt-in) --------------------------------------------------------------

async function externalLookup(service, keys, type, value) {
  if (service === 'abuseipdb') {
    const response = await request(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, {
      headers: { key: keys.abuseipdb, accept: 'application/json' }, timeoutMs: 10000, maxBytes: 256 * 1024,
    });
    const data = JSON.parse(response.body).data || {};
    return [
      ['Abuse confidence', `${data.abuseConfidenceScore ?? '?'} / 100`], ['Reports (90 days)', data.totalReports],
      ['Last reported', data.lastReportedAt || 'never'], ['Country', data.countryCode], ['ISP', data.isp],
      ['Usage', data.usageType], ['Domain', data.domain], ['Tor exit', data.isTor ? 'yes' : 'no'],
    ];
  }
  const kind = { ip: 'ip_addresses', hash: 'files', domain: 'domains' }[type];
  const response = await request(`https://www.virustotal.com/api/v3/${kind}/${encodeURIComponent(value)}`, {
    headers: { 'x-apikey': keys.virustotal, accept: 'application/json' }, timeoutMs: 10000, maxBytes: 2 * 1024 * 1024,
  });
  const attributes = JSON.parse(response.body).data?.attributes || {};
  const stats = attributes.last_analysis_stats || {};
  return [
    ['Malicious', stats.malicious ?? 0], ['Suspicious', stats.suspicious ?? 0], ['Harmless', stats.harmless ?? 0], ['Undetected', stats.undetected ?? 0],
    ['Reputation', attributes.reputation], ['Name', attributes.meaningful_name || attributes.type_description],
    ['Owner', attributes.as_owner || attributes.registrar], ['Country', attributes.country],
    ['Categories', attributes.categories ? Object.values(attributes.categories).slice(0, 3).join(', ') : undefined],
  ];
}

// ---- Hunts -----------------------------------------------------------------------------------

const col = (key, label, type) => ({ key, label, ...(type ? { type } : {}) });
const C = {
  time: col('time', 'Time'), host: col('host', 'Host', 'host'), user: col('user', 'User', 'user'),
  process: col('process', 'Process', 'process'), parent: col('parent', 'Parent', 'process'),
  cmd: col('commandLine', 'Command line'), src: col('srcIp', 'Source', 'ip'), dest: col('destIp', 'Destination', 'ip'),
  port: col('destPort', 'Port'), domain: col('domain', 'Domain', 'domain'), result: col('result', 'Result'),
  type: col('logonType', 'Type'), bytes: col('bytesOut', 'Bytes out'), source: col('source', 'Source'),
};
const byTime = (a, b) => String(b.time || '').localeCompare(String(a.time || ''));
const OFFICE = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe', 'mspub.exe']);
const SHELLS = new Set(['powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe']);
const LATERAL_PORTS = new Set([22, 135, 139, 445, 3389, 5985, 5986]);

function groupBy(rows, keyOf) {
  const groups = new Map();
  for (const row of rows) {
    const key = keyOf(row);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  return groups;
}
const span = (rows) => {
  const times = rows.map((row) => row.time).filter(Boolean).sort();
  return { first: times[0], last: times[times.length - 1] };
};

/** Process tree around a process name: ancestors up the chain and descendants below, per host. */
function processTree(all, name) {
  const lowerName = lower(name);
  const out = [];
  for (const [host, records] of groupBy(all, (row) => row.host)) {
    const focus = records.filter((row) => lower(row.process) === lowerName);
    if (!focus.length) continue;
    const byPid = new Map(records.filter((row) => row.pid !== undefined).map((row) => [String(row.pid), row]));
    const parentOf = (row) => (row.ppid !== undefined && byPid.get(String(row.ppid)))
      || records.find((other) => other !== row && lower(other.process) === lower(row.parent) && String(other.time) <= String(row.time));
    const childrenOf = (row) => records.filter((other) => other !== row && (row.pid !== undefined && other.ppid !== undefined
      ? String(other.ppid) === String(row.pid) : lower(other.parent) === lower(row.process) && String(other.time) >= String(row.time)));
    const seen = new Set();
    for (const target of focus) {
      if (seen.has(target)) continue;
      const chain = [];
      for (let node = parentOf(target), guard = 0; node && guard < 8; node = parentOf(node), guard++) chain.unshift(node);
      if (!chain.length && target.parent) chain.push({ host, process: target.parent, synthetic: true });
      chain.forEach((node, depth) => { if (!seen.has(node)) out.push({ ...node, host, depth, role: 'ancestor' }); seen.add(node); });
      const walk = (node, depth) => {
        if (seen.has(node) || depth > chain.length + 4) return;
        seen.add(node);
        out.push({ ...node, host, depth, role: node === target ? 'focus' : 'child' });
        childrenOf(node).sort((a, b) => String(a.time).localeCompare(String(b.time))).forEach((child) => walk(child, depth + 1));
      };
      walk(target, chain.length);
    }
  }
  return out;
}

const HUNTS = {
  async 'ip.devices'(ctx, ip) {
    const devices = (await ctx.fetch('devices', { ip })).map((row) => ({ ...row, relation: 'Assigned this address' }));
    const talkers = await ctx.fetch('connections', { ip });
    const seen = new Set(devices.map((row) => lower(row.host)));
    for (const [host, rows] of groupBy(talkers, (row) => row.host)) {
      if (seen.has(lower(host))) continue;
      seen.add(lower(host));
      const toIt = rows.some((row) => row.destIp === ip);
      devices.push({ host, ip: rows[0].srcIp, relation: toIt ? `Connected to it (${rows.length}×)` : `Received connections (${rows.length}×)`, source: rows[0].source });
    }
    return { columns: [C.host, col('ip', 'Address', 'ip'), col('role', 'Role'), col('os', 'OS'), col('relation', 'Relation'), col('lastSeen', 'Last seen'), C.source], rows: devices };
  },
  async 'ip.connections'(ctx, ip) { return { columns: [C.time, C.host, C.src, C.dest, C.port, C.domain, C.process, C.bytes], rows: (await ctx.fetch('connections', { ip })).sort(byTime) }; },
  async 'ip.logons'(ctx, ip) { return { columns: [C.time, C.user, C.host, C.result, C.type], rows: (await ctx.fetch('logons', { srcIp: ip })).sort(byTime) }; },
  async 'host.device'(ctx, host) { return { columns: [C.host, col('ip', 'Address', 'ip'), col('role', 'Role'), col('os', 'OS'), col('owner', 'Owner', 'user'), col('lastSeen', 'Last seen'), C.source], rows: await ctx.fetch('devices', { host }) }; },
  async 'host.processes'(ctx, host) { return { columns: [C.time, C.user, C.process, C.parent, C.cmd], rows: (await ctx.fetch('processes', { host })).sort(byTime) }; },
  async 'host.connections'(ctx, host) { return { columns: [C.time, C.src, C.dest, C.port, C.domain, C.process, C.bytes], rows: (await ctx.fetch('connections', { host })).sort(byTime) }; },
  async 'host.sessions'(ctx, host) {
    // The lab records carry sign-ins only (no sign-outs): each successful one is a session opened.
    const rows = (await ctx.fetch('logons', { host })).filter((row) => row.result === 'success').map((row) => ({ ...row, event: 'session opened' })).sort(byTime);
    return { columns: [C.time, C.user, C.src, col('event', 'Event'), C.type], rows };
  },
  async 'host.logons'(ctx, host) { return { columns: [C.time, C.user, C.src, C.result, C.type], rows: (await ctx.fetch('logons', { host })).sort(byTime) }; },
  async 'user.logons'(ctx, user) { return { columns: [C.time, C.host, C.src, C.result, C.type], rows: (await ctx.fetch('logons', { user })).sort(byTime) }; },
  async 'user.processes'(ctx, user) { return { columns: [C.time, C.host, C.process, C.parent, C.cmd], rows: (await ctx.fetch('processes', { user })).sort(byTime) }; },
  async 'user.hosts'(ctx, user) {
    const rows = [...await ctx.fetch('logons', { user }), ...await ctx.fetch('processes', { user })];
    return {
      columns: [C.host, col('events', 'Events'), col('first', 'First seen'), col('last', 'Last seen')],
      rows: [...groupBy(rows, (row) => row.host)].map(([host, list]) => ({ host, events: list.length, ...span(list) })).sort((a, b) => b.events - a.events),
    };
  },
  async 'process.tree'(ctx, name) {
    const own = await ctx.fetch('processes', { process: name });
    const children = await ctx.fetch('processes', { parent: name });
    const hosts = new Set([...own, ...children].map((row) => row.host));
    // The process's own runs and its children are kept even when a busy host's newest records
    // (the per-host limit) no longer reach back to them.
    const all = [...own, ...children];
    const key = (row) => `${row.host}|${row.time}|${row.pid}|${row.process}`;
    const have = new Set(all.map(key));
    for (const host of hosts) for (const row of await ctx.fetch('processes', { host })) if (!have.has(key(row))) { have.add(key(row)); all.push(row); }
    return { tree: true, columns: [col('process', 'Process', 'process'), C.host, C.user, C.time, C.cmd], rows: processTree(all, name) };
  },
  async 'process.hosts'(ctx, name) {
    const rows = await ctx.fetch('processes', { process: name });
    return {
      columns: [C.host, col('users', 'Users'), col('events', 'Runs'), col('last', 'Last seen')],
      rows: [...groupBy(rows, (row) => row.host)].map(([host, list]) => ({ host, users: [...new Set(list.map((row) => row.user))].join(', '), events: list.length, last: span(list).last })),
    };
  },
  async 'process.connections'(ctx, name) { return { columns: [C.time, C.host, C.dest, C.port, C.domain, C.bytes], rows: (await ctx.fetch('connections', { process: name })).sort(byTime) }; },
  async 'hash.hosts'(ctx, hash) { return { columns: [C.time, C.host, C.user, C.process, C.cmd], rows: (await ctx.fetch('processes', { hash })).sort(byTime) }; },
  async 'domain.connections'(ctx, domain) { return { columns: [C.time, C.host, C.src, C.dest, C.port, C.process, C.bytes], rows: (await ctx.fetch('connections', { domain })).sort(byTime) }; },

  async 'soc.failed-logons'(ctx) {
    const failed = (await ctx.fetch('logons', { result: 'failure' })).filter((row) => row.result === 'failure');
    // Without an address or a user (some syslog failures carry neither), failures group per host.
    const rows = [...groupBy(failed, (row) => `${row.srcIp || ''}|${row.user || ''}|${row.srcIp || row.user ? '' : row.host}`)].map(([, list]) => ({
      srcIp: list[0].srcIp, user: list[0].user, host: [...new Set(list.map((row) => row.host))].join(', '), failures: list.length, ...span(list),
    })).filter((row) => row.failures >= 2).sort((a, b) => b.failures - a.failures);
    return { columns: [C.src, C.user, col('host', 'Target', 'host'), col('failures', 'Failures'), col('first', 'First'), col('last', 'Last')], rows };
  },
  async 'soc.lateral-movement'(ctx) {
    const rows = (await ctx.fetch('connections', { destPort: { in: [...LATERAL_PORTS].map(String) } })).filter((row) => LATERAL_PORTS.has(Number(row.destPort)) && row.destIp && isPrivateIp(row.destIp) && row.srcIp && isPrivateIp(row.srcIp));
    return { columns: [C.time, C.host, C.src, C.dest, C.port, C.process], rows: rows.sort(byTime) };
  },
  async 'soc.external-connections'(ctx) {
    const rows = (await ctx.fetch('connections', { destIp: { notLike: PRIVATE_GLOBS } })).filter((row) => row.destIp && !isPrivateIp(row.destIp));
    return {
      columns: [C.dest, C.domain, col('hosts', 'Hosts'), col('count', 'Connections'), col('bytes', 'Bytes out'), col('last', 'Last')],
      rows: [...groupBy(rows, (row) => row.destIp)].map(([destIp, list]) => ({
        destIp, domain: list.find((row) => row.domain)?.domain, hosts: [...new Set(list.map((row) => row.host))].join(', '),
        count: list.length, bytes: list.reduce((sum, row) => sum + (Number(row.bytesOut) || 0), 0), last: span(list).last,
      })).sort((a, b) => b.count - a.count),
    };
  },
  async 'soc.beaconing'(ctx) {
    const rows = [];
    for (const [, list] of groupBy(await ctx.fetch('connections', {}), (row) => `${row.host}|${row.destIp}`)) {
      if (list.length < 5) continue;
      const times = list.map((row) => Date.parse(row.time)).filter(Number.isFinite).sort((a, b) => a - b);
      const gaps = times.slice(1).map((time, i) => time - times[i]);
      const mean = gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length;
      const deviation = Math.sqrt(gaps.reduce((sum, gap) => sum + (gap - mean) ** 2, 0) / gaps.length);
      if (mean > 0 && deviation / mean < 0.35) rows.push({ host: list[0].host, destIp: list[0].destIp, domain: list.find((row) => row.domain)?.domain, count: list.length, interval: `${Math.round(mean / 60000)} min`, jitter: `${Math.round((deviation / mean) * 100)}%` });
    }
    return { columns: [C.host, C.dest, C.domain, col('count', 'Connections'), col('interval', 'Interval'), col('jitter', 'Jitter')], rows };
  },
  async 'soc.recent-connections'(ctx) {
    // Every conversation of the window (one hour), one row per host, destination and port.
    const rows = [...groupBy(await ctx.fetch('connections', {}), (row) => `${lower(row.host)}|${row.destIp || row.domain}|${row.destPort || ''}`)].map(([, list]) => ({
      host: list[0].host, srcIp: list[0].srcIp, destIp: list[0].destIp, destPort: list[0].destPort, domain: list.find((row) => row.domain)?.domain,
      process: list.find((row) => row.process)?.process, count: list.length, bytes: list.reduce((sum, row) => sum + (Number(row.bytesOut) || 0), 0), last: span(list).last,
    })).sort((a, b) => String(b.last).localeCompare(String(a.last)) || b.count - a.count);
    return { columns: [C.host, C.src, C.dest, C.port, C.domain, C.process, col('count', 'Connections'), col('bytes', 'Bytes out'), col('last', 'Last')], rows };
  },
  async 'soc.office-child'(ctx) {
    const rows = (await ctx.fetch('processes', { parent: { in: [...OFFICE] }, process: { in: [...SHELLS] } })).filter((row) => OFFICE.has(lower(row.parent)) && SHELLS.has(lower(row.process)));
    return { columns: [C.time, C.host, C.user, C.parent, C.process, C.cmd], rows: rows.sort(byTime) };
  },
  async 'soc.encoded-powershell'(ctx) {
    const rows = (await ctx.fetch('processes', { process: { in: ['powershell.exe', 'pwsh.exe'] }, commandLine: { like: ['* -e *', '* -en *', '* -enc *', '* -enco*', '* -ec *', '* -encodedcommand *'] } }))
      .filter((row) => /^(powershell|pwsh)(\.exe)?$/i.test(row.process || '') && /\s-(e|en|enc|ec|enco\w*|encodedcommand)\s/i.test(` ${row.commandLine || ''} `));
    return { columns: [C.time, C.host, C.user, C.parent, C.cmd], rows: rows.sort(byTime) };
  },
  async 'soc.lsass-access'(ctx) {
    const rows = (await ctx.fetch('processes', { commandLine: { like: ['*comsvcs*minidump*', '*procdump*lsass*', '*sekurlsa*', '*lsass.dmp*'] } }))
      .filter((row) => /comsvcs(\.dll)?.*minidump|procdump.*lsass|sekurlsa|lsass\.dmp/i.test(row.commandLine || ''));
    return { columns: [C.time, C.host, C.user, C.process, C.parent, C.cmd], rows: rows.sort(byTime) };
  },
  async 'soc.scheduled-tasks'(ctx) {
    const rows = (await ctx.fetch('processes', { process: { in: ['schtasks.exe'] }, commandLine: { like: ['*/create*'] } }))
      .filter((row) => /^schtasks(\.exe)?$/i.test(row.process || '') && /\/create/i.test(row.commandLine || ''));
    return { columns: [C.time, C.host, C.user, C.parent, C.cmd], rows: rows.sort(byTime) };
  },
  async 'soc.shadow-copy'(ctx) {
    const rows = (await ctx.fetch('processes', { commandLine: { like: ['*vssadmin*delete*shadows*', '*wmic*shadowcopy*delete*', '*wbadmin*delete*catalog*', '*bcdedit*recoveryenabled*no*'] } }))
      .filter((row) => /vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|wbadmin.*delete\s+catalog|bcdedit.*recoveryenabled\s+no/i.test(row.commandLine || ''));
    return { columns: [C.time, C.host, C.user, C.process, C.parent, C.cmd], rows: rows.sort(byTime) };
  },
  async 'soc.rare-processes'(ctx) {
    const all = await ctx.fetch('processes', {});
    const rows = [...groupBy(all, (row) => lower(row.process))].filter(([, list]) => new Set(list.map((row) => row.host)).size === 1)
      .map(([, list]) => ({ process: list[0].process, host: list[0].host, user: list[0].user, parent: list[0].parent, count: list.length, commandLine: list[0].commandLine }))
      .sort((a, b) => a.count - b.count || String(a.process).localeCompare(String(b.process)));
    return { columns: [C.process, C.host, C.user, C.parent, col('count', 'Runs'), C.cmd], rows };
  },
};


/**
 * Replace known user names inside free text (command lines, paths such as C:\Users\<name>, titles)
 * with their masked form (0.9.7). Matches the full name and, from three characters, its bare name
 * without domain or DOMAIN\ prefix; case-insensitive, longest first.
 */
export function userScrubber(users, mask) {
  const pairs = new Map();
  for (const user of new Set(users.filter(Boolean).map(String))) {
    const masked = mask(user);
    pairs.set(user.toLowerCase(), masked);
    const at = user.indexOf('@');
    const local = at > 0 ? user.slice(0, at) : user;
    const name = local.slice(local.lastIndexOf('\\') + 1);
    const maskedName = masked.slice(masked.lastIndexOf('\\') + 1).split('@')[0];
    if (name.length >= 3 && !pairs.has(name.toLowerCase())) pairs.set(name.toLowerCase(), maskedName);
  }
  if (!pairs.size) return (text) => text;
  // Whole words only (not inside a longer name or word).
  const pattern = new RegExp(`(?<![A-Za-z0-9])(?:${[...pairs.keys()].sort((a, b) => b.length - a.length).map((key) => key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?![A-Za-z0-9])`, 'gi');
  return (text) => String(text).replace(pattern, (found) => pairs.get(found.toLowerCase()) ?? found);
}

/** Turn typed columns and row objects into display cells plus the indicators each row holds. */
export function present(columns, rows, mask = (value) => value, scrub = (text) => text) {
  return rows.slice(0, 200).map((row) => {
    const cells = columns.map((column) => {
      const value = row[column.key];
      if (value === undefined || value === null || value === '') return '';
      // Free text (command lines, titles) may name a user; typed indicators are kept as they are,
      // so a host that shares its name with a user can still be pivoted on.
      if (column.type === 'user') return String(value).split(', ').map((one) => mask(one)).join(', '); // a list of users masks each
      return column.type ? String(value).slice(0, 300) : scrub(String(value)).slice(0, 300);
    });
    const entities = [];
    columns.forEach((column, index) => {
      if (column.type && cells[index] && !String(cells[index]).includes(', ')) entities.push({ type: column.type, value: cells[index] });
    });
    return { cells, entities, ...(row.depth !== undefined ? { depth: row.depth, role: row.role } : {}) };
  });
}

// ---- Hunt files (hunt-files.mjs) ----------------------------------------------------------------

/** Splunk export search, read-only, over the hunt window. */
async function splunkExport(splunk, spl, window) {
  const body = new URLSearchParams({ search: spl, output_mode: 'json', ...splunkTimes(window) }).toString();
  const response = await request(`${checkBaseUrl(splunk.url, 'SPLUNK_URL')}/services/search/v2/jobs/export`, {
    method: 'POST',
    headers: { authorization: splunkAuthorization(splunk), 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(body) },
    body, ca: loadCa(splunk.caFile), servername: splunk.tlsServername || undefined, timeoutMs: 60000,
  });
  const { rows, messages } = parseExport(response.body);
  const fatal = messages.find((message) => ['FATAL', 'ERROR'].includes(message.type));
  if (fatal && rows.length === 0) throw new Error(`Splunk: ${String(fatal.text).slice(0, 160)}`);
  return rows;
}

/** Runs one hunt file on its platform: the rendered query, the gateway's window and row limit. */
const sentinelClients = new WeakMap(); // config.sentinel -> client (one cached token per workspace)

/** The window of one hunt: its own (hours in the file or the catalogue) when shorter than the gateway's. */
export const huntHours = (own, hours) => (Number.isInteger(own) && own > 0 ? Math.min(own, hours) : hours);

export async function runHuntFile(hunt, value, config, { hours: gatewayHours, limit, from, to }) {
  const hours = huntHours(hunt.hours, gatewayHours);
  // An anchored window (around an alert) keeps its span; otherwise the hunt's own hours apply.
  const window = Number.isFinite(from) && Number.isFinite(to) ? { hours, limit, from, to } : { hours, limit };
  const ignore = ignoreClauses(hunt, config.hunt.ignoreProcesses);
  if (hunt.platform === 'sentinel') {
    if (!sentinelClients.has(config.sentinel)) sentinelClients.set(config.sentinel, sentinelClient(config.sentinel));
    const kql = `${renderKql(hunt, value).trim()}${ignore.kql}\n| take ${limit}`;
    const rows = await sentinelClients.get(config.sentinel).query(kql, { minutes: hours * 60, from: window.from, to: window.to, timeoutMs: 60000 });
    return { rows: rows.map((row) => rowFor(hunt, row)), query: kql };
  }
  if (hunt.platform === 'splunk') {
    const rendered = renderSplunk(hunt, value, config.hunt.splunk).trim();
    const spl = `${rendered.startsWith('|') ? rendered : `search ${rendered}`}${ignore.spl} | head ${limit}`;
    const rows = await splunkExport(config.splunk, spl, window);
    return { rows: rows.map((row) => rowFor(hunt, row)), query: spl };
  }
  const wazuh = hunt.platform === 'wazuh';
  const source = wazuh ? config.wazuh : config.elastic;
  const index = hunt.index || (wazuh ? config.hunt.wazuhIndex : config.hunt.elasticIndex);
  const body = renderSearch(hunt, value);
  const query = { bool: { filter: [timeRange(window), ...(body.query ? [body.query] : [])], ...(ignore.dsl ? { must_not: [ignore.dsl] } : {}) } };
  const aggs = Boolean(body.aggs);
  const search = aggs ? { size: 0, query, aggs: body.aggs }
    : { size: limit, query, sort: body.sort || [{ '@timestamp': { order: 'desc', unmapped_type: 'date' } }], _source: [...new Set(hunt.columns.flatMap((column) => [].concat(column.field)))] };
  const text = JSON.stringify(search);
  const response = await request(`${checkBaseUrl(source.url, wazuh ? 'WAZUH_URL' : 'ELASTIC_URL')}/${encodeURI(index)}/_search?ignore_unavailable=true`, {
    method: 'POST',
    headers: { authorization: wazuh ? wazuhAuthorization(source) : `ApiKey ${source.apiKey}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(text) },
    body: text, ca: loadCa(source.caFile), servername: source.tlsServername || undefined, timeoutMs: 60000,
  });
  const parsed = JSON.parse(response.body);
  const records = aggs ? flattenAggs(parsed.aggregations).slice(0, limit) : (parsed.hits?.hits || []).map((hit) => hit._source || {});
  return { rows: records.map((record) => rowFor(hunt, record)), query: `${index} ${JSON.stringify(aggs ? { query, aggs: body.aggs } : query)}` };
}

/** Whether the gateway has credentials for a platform. */
export function platformReady(config, platform) {
  if (platform === 'splunk') return Boolean(config.splunk?.url && (config.splunk.token || (config.splunk.username && config.splunk.password)));
  if (platform === 'wazuh') return Boolean(config.wazuh?.url && config.wazuh.username && config.wazuh.password);
  if (platform === 'elastic') return Boolean(config.elastic?.url && config.elastic.apiKey);
  if (platform === 'sentinel') return Boolean(config.sentinel?.workspaceId && config.sentinel.clientId && config.sentinel.clientSecret);
  return false;
}

const ENGINE_ONLY = new Set(['alerts', 'process.tree', ...PIVOTS.filter((pivot) => pivot.external).map((pivot) => pivot.id)]);
/** Gateway hunts that a hunt file may not replace. */
export const isReservedHunt = (id) => ENGINE_ONLY.has(id);

/** Union of several column lists by key, in first-seen order. */
function unionColumns(lists) {
  const out = [];
  for (const columns of lists) for (const column of columns) if (!out.some((one) => one.key === column.key)) out.push(column);
  return out;
}

export function createHunting(config, { alertsFor, maskSalt = '', log = console } = {}) {
  const backends = [];
  if (config.hunt.fixtures) {
    try { backends.push(fixtureBackend(config.hunt.telemetryFile)); } catch (error) { log.warn?.(`[hunt] telemetry fixtures not loaded: ${error.message}`); }
  }
  if (config.splunk?.token || (config.splunk?.username && config.splunk?.password)) backends.push(splunkBackend(config.splunk, config.hunt.splunk));
  if (config.elastic?.apiKey) backends.push(elasticBackend(config.elastic, config.hunt.elasticIndex));
  if (config.edrLab?.token) backends.push(edrLabBackend(config.edrLab));
  if (config.wazuh?.username && config.wazuh?.password) backends.push(wazuhBackend(config.wazuh, config.hunt.wazuhIndex));
  // SIEMs run hunt files; the built-in record hunts run only on the lab sources (synthetic
  // telemetry, EDR lab), and the process tree, which links records, runs on every source.
  const labBackends = backends.filter((backend) => backend.name === 'fixtures' || backend.name === 'edr-lab');
  const externals = { abuseipdb: config.hunt.abuseipdbKey || '', virustotal: config.hunt.virustotalKey || '' };
  const limits = { hours: config.hunt.hours, limit: config.hunt.limit };

  const dirs = [{ dir: config.hunt.builtinDir, origin: 'built-in' }, { dir: config.hunt.cacheDir, origin: 'repository' }, { dir: config.hunt.dir, origin: 'custom' }].filter((entry) => entry.dir);
  let files = { hunts: new Map(), problems: [] };
  function reload() {
    files = loadHuntFiles(dirs);
    for (const id of files.hunts.keys()) {
      if (!ENGINE_ONLY.has(id)) continue;
      files.problems.push({ file: Object.values(files.hunts.get(id).platforms)[0].file, error: `"${id}" is a gateway hunt and cannot be replaced by a file` });
      files.hunts.delete(id);
    }
    for (const problem of files.problems) log.warn?.(`[hunt] ${problem.file}: ${problem.error}`);
    return { hunts: files.hunts.size, problems: files.problems };
  }
  reload();

  /** The catalogue: gateway hunts, with hunt files over and after them. */
  function entries() {
    const map = new Map();
    for (const pivot of PIVOTS) map.set(pivot.id, { ...pivot, kind: 'pivot' });
    for (const search of STANDARD) map.set(search.id, { ...search, kind: 'standard' });
    for (const file of files.hunts.values()) {
      const base = map.get(file.id) || {};
      map.set(file.id, {
        ...base, id: file.id, label: file.title, kind: file.indicator ? 'pivot' : 'standard', types: file.indicator ? [file.indicator] : undefined,
        scope: file.scope ?? base.scope, tactics: file.tactics.length ? file.tactics : base.tactics || [], techniques: file.techniques,
        description: file.description, files: file.platforms, custom: file.custom, hours: file.hours ?? base.hours,
      });
    }
    return map;
  }
  const runnableFiles = (entry) => Object.values(entry.files || {}).filter((hunt) => platformReady(config, hunt.platform) && (hunt.platform !== 'splunk' || splunkReady(hunt, config.hunt.splunk)));
  const recordBackends = (entry) => {
    if (entry.id === 'process.tree') return backends.filter((backend) => backend.datasets.includes('processes'));
    if (!HUNTS[entry.id] || !entry.needs) return [];
    return labBackends.filter((backend) => entry.needs.some((dataset) => backend.datasets.includes(dataset)));
  };
  /**
   * Integrations appear only when configured: a lookup without its key, or a hunt whose files
   * are all for platforms this gateway has no credentials for, is left out of the catalogue.
   */
  // A reputation lookup whose key is stored but which the profile leaves off is still listed,
  // disabled, with how to turn it on: otherwise the analyst cannot tell why it is missing.
  const reputationOff = (entry) => Boolean(entry.external && !externals[entry.external] && config.hunt.reputationOff?.includes(entry.external));
  const PROVIDER = { abuseipdb: 'AbuseIPDB', virustotal: 'VirusTotal' };
  function unconfigured(entry) {
    if (entry.external) return !externals[entry.external] && !reputationOff(entry);
    const files = Object.values(entry.files || {});
    return files.length > 0 && entry.id !== 'alerts' && !recordBackends(entry).length && files.every((hunt) => !platformReady(config, hunt.platform));
  }
  /** Why a hunt cannot run on this gateway, or null. */
  function why(entry) {
    if (entry.external) {
      if (externals[entry.external]) return null;
      return reputationOff(entry) ? `off: turn on ${PROVIDER[entry.external]} under Reputation in the control page, then restart the gateway` : 'needs an API key: control page → Settings → Reputation lookups, then restart the gateway';
    }
    if (entry.id === 'alerts' || runnableFiles(entry).length || recordBackends(entry).length) return null;
    if (entry.id === 'process.tree') return 'no configured source has process records';
    const reasons = Object.values(entry.files || {}).map((hunt) => (!platformReady(config, hunt.platform) ? `${hunt.platform} is not configured`
      : `${hunt.platform} needs ${[...hunt.spl.matchAll(/\$base:([a-z]+)\$/g)].map((match) => `SIEMXR_HUNT_SPLUNK_${match[1].toUpperCase()}`).filter((name, i, all) => all.indexOf(name) === i && !config.hunt.splunk[name.split('_').pop().toLowerCase()]).join(', ')}`));
    return reasons.length ? reasons.join('; ') : 'no hunt file for a configured source';
  }
  const tacticOf = (entry) => TACTICS.find((tactic) => tactic.id === entry.tactics?.[0]);
  const knownUsers = new Set();
  const mask = (value) => {
    if (!config.maskUsers) return value;
    knownUsers.add(value);
    return maskValue(value, maskSalt);
  };
  // With masking on, a user is hunted only through its masked token (0.9.7): a typed real name
  // would let a headset confirm who is behind a masked value.
  const unmask = (value) => {
    if (!config.maskUsers) return value;
    if (!value.includes('***#')) throw bad('User names are masked on this gateway. Pivot from a user shown in an alert or a search result.', 400);
    for (const user of [...knownUsers, ...alertsFor().flatMap((alert) => alert.entities.filter((e) => e.type === 'user').map((e) => e.value))]) {
      if (maskValue(user, maskSalt) === value) return user;
    }
    throw bad('That user is not known to the gateway yet. Pivot from an alert or a search result.', 404);
  };

  /** Masks the users of this result (and those the alerts name) inside free-text cells. */
  const scrubFor = (columns, rows, subject) => {
    if (!config.maskUsers) return undefined;
    const users = [subject, ...rows.flatMap((row) => columns.filter((column) => column.type === 'user').map((column) => row[column.key])),
      ...alertsFor().flatMap((alert) => alert.entities.filter((e) => e.type === 'user').map((e) => e.value))];
    return userScrubber(users.filter((user) => typeof user === 'string' && user), (user) => maskValue(user, maskSalt));
  };

  async function run(id, type, value, { training = false, at = null } = {}) {
    const entry = entries().get(id);
    if (!entry) throw bad('Unknown hunt.');
    const pivot = entry.kind === 'pivot' ? entry : null;
    if (pivot) {
      value = huntValue(type, value);
      if (!pivot.types.includes(type) || !validIndicator(type, value)) throw bad('That indicator is not valid for this hunt.');
      if (type === 'user') value = unmask(value);
      const scope = scopeOf(type, value);
      if (pivot.scope && scope && pivot.scope !== scope) throw bad('This hunt is not available for internal indicators.');
    } else { type = ''; value = ''; }
    const reason = why(entry);
    if (reason && !entry.external) throw bad(`This search cannot run here: ${reason}.`, 409);
    const subject = pivot ? { type, value: type === 'user' ? mask(value) : value } : null;
    const tactic = tacticOf(entry);
    const result = { hunt: id, title: entry.label, subject, sources: [], ...(tactic ? { tactic: tactic.name } : {}) };

    if (pivot?.external) {
      if (!externals[pivot.external]) throw bad(`${pivot.label} needs its API key in the gateway's .env (off by default).`, 409);
      if ((type === 'ip' && isPrivateIp(value)) || (type === 'domain' && !isPublicDomain(value))) throw bad('Internal indicators are never sent to external services.');
      try {
        const pairs = await externalLookup(pivot.external, externals, type, value);
        result.columns = [{ label: 'Field' }, { label: 'Value' }];
        result.rows = pairs.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => ({ cells: [k, String(v)], entities: [] }));
        result.sources.push({ name: pivot.external, ok: true, count: result.rows.length, external: true });
      } catch (error) {
        result.columns = [{ label: 'Field' }, { label: 'Value' }];
        result.rows = [];
        result.sources.push({ name: pivot.external, ok: false, error: String(error.message).slice(0, 160), external: true });
      }
      return result;
    }

    if (id === 'alerts') {
      // The labelled example alerts belong to training mode: a live investigation never lists them.
      const rows = alertsFor().filter((alert) => (training || String(alert.source).toLowerCase() !== 'examples') && alert.entities.some((entity) => entity.type === type && lower(entity.value) === lower(value)))
        .sort(byTime).map((alert) => ({ time: alert.time, severity: alert.severity, title: alert.title, status: alert.status, alertId: alert.id,
          host: alert.entities.find((e) => e.type === 'host')?.value }));
      const columns = [C.time, col('severity', 'Severity'), col('title', 'Alert'), C.host, col('status', 'Status')];
      result.rows = present(columns, rows, undefined, scrubFor(columns, rows, type === 'user' ? value : '')).map((row, i) => ({ ...row, alertId: rows[i].alertId }));
      result.columns = columns.map(({ label, type: kind }) => ({ label, ...(kind ? { type: kind } : {}) }));
      result.sources.push({ name: 'alerts', ok: true, count: rows.length });
      result.provenance = [{ source: 'gateway', search: training ? 'alerts held by the gateway (examples included)' : 'alerts held by the gateway' }];
      return result;
    }

    // From an alert, an indicator hunt searches around the alert's time, not the last hours.
    const window = huntWindow(huntHours(entry.hours, limits.hours), limits.limit, pivot ? at : null, config.hunt.aroundMinutes ?? 30, Date.now(), entry.span);
    const queries = [];
    const parts = [];
    const used = runnableFiles(entry);
    await Promise.all(used.map(async (hunt) => {
      const status = { name: hunt.platform, ok: true, count: 0, ...(hunt.origin === 'custom' ? { custom: true } : {}) };
      result.sources.push(status);
      try {
        const found = await runHuntFile(hunt, value, config, window);
        queries.push(found.query);
        status.count = found.rows.length;
        parts.push({ columns: hunt.columns, rows: found.rows.map((row) => ({ ...row, platform: hunt.platform })) });
      } catch (error) {
        Object.assign(status, { ok: false, error: String(error.message).slice(0, 160) });
      }
    }));
    const records = recordBackends(entry);
    const searched = new Set(); // record backends: "<source>\0<dataset>" asked
    let tree = false;
    if (records.length) {
      const ctx = {
        fetch: async (dataset, filter) => {
          const rows = [];
          await Promise.all(records.filter((backend) => backend.datasets.includes(dataset)).map(async (backend) => {
            let status = result.sources.find((source) => source.name === backend.name);
            if (!status) { status = { name: backend.name, ok: true, count: 0 }; result.sources.push(status); }
            searched.add(`${backend.name}\u0000${dataset}`);
            try {
              const found = await backend.fetch(dataset, filter, window);
              if (found.query) queries.push(found.query);
              for (const row of found.rows) rows.push({ ...row, source: backend.name });
              status.count += found.rows.length;
            } catch (error) {
              Object.assign(status, { ok: false, error: String(error.message).slice(0, 160) });
            }
          }));
          return rows;
        },
      };
      const out = await HUNTS[id](ctx, value);
      tree = Boolean(out.tree);
      parts.push({ ...out, rows: out.rows.map((row) => ({ ...row, platform: row.source })) });
    }
    let columns = unionColumns(parts.map((part) => part.columns));
    // Rows from several platforms say which one they came from.
    if (!tree && result.sources.length > 1 && !columns.some((column) => column.key === 'platform')) columns = [...columns, col('platform', 'Platform')];
    let rows = parts.flatMap((part) => part.rows);
    if (!tree) {
      const kept = dropAgentRows(rows, columns, config.hunt.ignoreProcesses);
      rows = kept.rows;
      result.hidden = { agents: kept.hidden, patterns: config.hunt.ignoreProcesses?.length ?? 0 };
    }
    if (!tree && columns.some((column) => column.key === 'time')) rows.sort(byTime);
    result.columns = columns.map(({ label, type: kind }) => ({ label, ...(kind ? { type: kind } : {}) }));
    result.rows = present(columns, rows, mask, scrubFor(columns, rows, type === 'user' ? value : ''));
    if (tree) result.tree = true;
    if (used.length) result.files = used.map((hunt) => ({ platform: hunt.platform, file: hunt.file, sha256: hunt.sha256 }));
    // The searches carry the real user name for a user pivot: with masking on, they stay on the gateway.
    result.queries = pivot && type === 'user' && config.maskUsers ? [] : [...new Set(queries)].slice(0, 6);
    if (pivot && type === 'user' && config.maskUsers) result.queriesHidden = true;
    // Provenance: every source and the search it ran (a hunt file, or a dataset of a record backend).
    result.provenance = [
      ...used.map((hunt) => ({ source: hunt.platform, search: path.basename(hunt.file) })),
      ...[...searched].map((key) => { const [source, dataset] = key.split('\u0000'); return { source, search: `${dataset} records` }; }),
    ];
    result.window = windowView(window);
    if (!result.rows.length && result.sources.some((source) => source.ok)) result.empty = emptyReason(entry, result.sources.filter((source) => source.ok).map((source) => source.name), result.window);
    if (!backends.length && !used.length) result.note = 'No hunting source is configured: set SPLUNK_URL, ELASTIC_URL, WAZUH_URL, SENTINEL_WORKSPACE_ID, or SIEMXR_HUNT_FIXTURES=true.';
    return result;
  }

  return {
    run,
    reload,
    /** Every hunt id with its kind and indicator types (playbook checks). */
    known: () => new Map([...entries().values()].map((entry) => [entry.id, { kind: entry.kind, types: entry.types || [], label: entry.label }])),
    // The repository copy changes only when the owner activates a commit, which reloads it.
    watch: (onChange) => watchHuntDirs(dirs.filter((entry) => entry.origin !== 'repository').map((entry) => entry.dir), onChange),
    catalog: (type, value) => {
      value = huntValue(type, value);
      if (!validIndicator(type, value)) throw bad('That indicator is not valid.');
      const scope = type === 'user' ? null : scopeOf(type, value);
      const pivots = [...entries().values()].filter((entry) => entry.kind === 'pivot' && entry.types.includes(type) && (!entry.scope || !scope || entry.scope === scope) && !unconfigured(entry))
        .map((entry) => {
          const reason = why(entry);
          return { id: entry.id, label: entry.label, external: entry.external || null, available: !reason, ...(reason ? { reason } : {}), ...(entry.custom ? { custom: true } : {}) };
        });
      // Triage (triage.mjs) comes first: the context hunts of this indicator in one tap.
      const triage = { id: 'triage', label: `Triage: context of this ${type === 'ip' ? 'address' : type}`, external: null, available: true, triage: true };
      return { type, value, pivots: [triage, ...pivots] };
    },
    standard: () => [...entries().values()].filter((entry) => entry.kind === 'standard' && !unconfigured(entry)).map((entry) => {
      const reason = why(entry);
      const tactic = tacticOf(entry);
      return {
        id: entry.id, label: entry.label, group: tactic?.name || entry.group || 'Other', tactic: tactic?.id || null, tacticCode: tactic?.code || null,
        techniques: entry.techniques || [], available: !reason, ...(reason ? { reason } : {}), ...(entry.custom ? { custom: true } : {}),
      };
    }).sort((a, b) => tacticOrder(a.tactic) - tacticOrder(b.tactic) || a.label.localeCompare(b.label)),
    describe: () => ({
      sources: [...new Set([...backends.map((backend) => backend.name), ...['splunk', 'wazuh', 'elastic', 'sentinel'].filter((platform) => platformReady(config, platform))])],
      externals: Object.keys(externals).filter((key) => externals[key]),
      huntFiles: { hunts: files.hunts.size, custom: [...files.hunts.values()].filter((hunt) => hunt.custom).length, problems: files.problems },
      tactics: TACTICS,
    }),
  };
}
