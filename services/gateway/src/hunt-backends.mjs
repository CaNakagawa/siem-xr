// Hunt record backends: fetch normalized records (processes, logons, connections, devices) from
// one platform with simple filters. hunt.mjs writes every record-model hunt once over these
// records; hunt files (hunt-files.mjs) are the other engine. Moved out of hunt.mjs in phase 1
// so each file holds one engine.
//
// Backends: synthetic telemetry (fixtures/telemetry.json), the EDR lab manager, Splunk (SPL over
// configurable base searches, CIM-style field names), Elasticsearch (ECS fields) and Wazuh
// (indexer, Windows and Linux decoder fields). All read-only.

import { readFileSync } from 'node:fs';
import { checkBaseUrl, loadCa, request } from '../../../packages/connectors/lib/http.mjs';
import { parseExport, splunkAuthorization } from '../../../packages/connectors/splunk.mjs';
import { wazuhAuthorization } from '../../../packages/connectors/wazuh.mjs';

export const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

// ---- Backends --------------------------------------------------------------------------------

// A fetch filter maps a record field to a value (equality, case-insensitive) or to one of:
//   { in: [values] }        equal to any of them
//   { like: [globs] }       matches any glob (* = any text), case-insensitive
//   { notLike: [globs] }    present and matches none of them
// Every backend turns the filter into its own query language, so the platform does the
// filtering; the hunts may then refine the rows (a regular expression, a count).
export const lower = (value) => String(value ?? '').toLowerCase();
const globRegExp = (glob) => new RegExp(`^${String(glob).split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`, 'is');
export function valueMatches(actual, wanted) {
  if (wanted && typeof wanted === 'object') {
    if (wanted.in) return wanted.in.some((one) => lower(actual) === lower(one));
    if (wanted.like) return wanted.like.some((glob) => globRegExp(glob).test(String(actual ?? '')));
    if (wanted.notLike) return actual !== undefined && actual !== null && actual !== '' && !wanted.notLike.some((glob) => globRegExp(glob).test(String(actual)));
    return false;
  }
  return lower(actual) === lower(wanted);
}
const matches = (record, filter) => Object.entries(filter).every(([key, wanted]) => {
  if (key === 'ip' && !('ip' in record)) return valueMatches(record.srcIp, wanted) || valueMatches(record.destIp, wanted);
  return valueMatches(record[key], wanted);
});
// ---- Hunt windows ---------------------------------------------------------------------------
// A window is { hours, limit } (the last `hours`), or also { from, to } in milliseconds when a
// hunt is anchored on an alert's time: then every source searches that span, not "now".
/** The span of a window in milliseconds. */
export function spanOf(window) {
  if (Number.isFinite(window?.from) && Number.isFinite(window?.to)) return { from: window.from, to: window.to };
  const now = Date.now();
  return { from: now - (window?.hours ?? 24) * 3600_000, to: now };
}
const anchored = (window) => Number.isFinite(window?.from) && Number.isFinite(window?.to);
/** The @timestamp range for OpenSearch and Elasticsearch. */
export function timeRange(window) {
  if (!anchored(window)) return { range: { '@timestamp': { gte: `now-${window.hours}h` } } };
  return { range: { '@timestamp': { gte: new Date(window.from).toISOString(), lte: new Date(window.to).toISOString() } } };
}
/** earliest_time and latest_time for a Splunk search. */
export function splunkTimes(window) {
  if (!anchored(window)) return { earliest_time: `-${window.hours}h`, latest_time: 'now' };
  return { earliest_time: String(Math.floor(window.from / 1000)), latest_time: String(Math.ceil(window.to / 1000)) };
}
/** True when `time` (ISO or empty) falls inside the window; records without a time are kept. */
export function inWindow(time, window) {
  if (!time) return true;
  const t = Date.parse(time);
  const { from, to } = spanOf(window);
  return t >= from && t <= to;
}

// ---- Monitoring agents' own processes ---------------------------------------------------------
// A busy host's process activity is mostly the SIEM's own helpers (the Splunk forwarder starts
// splunk-powershell.exe every few seconds). A row is hidden only when BOTH the process and its
// parent match, so malware named like an agent but started by anything else still shows.
export const DEFAULT_IGNORE_PROCESSES = ['splunkd*', 'splunk-*', 'wazuh-*', 'ossec-*', 'elastic-agent*', 'elastic-endpoint*', 'filebeat*', 'winlogbeat*', 'metricbeat*', 'auditbeat*', 'packetbeat*', 'osqueryd*', 'MonAgent*'];
const globSource = (glob) => String(glob).replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^\\\\/]*');
/** A matcher for process base names (or paths) against the ignore globs. */
export function processMatcher(globs) {
  if (!globs?.length) return () => false;
  const re = new RegExp(`(^|[\\\\/])(${globs.map(globSource).join('|')})$`, 'i');
  return (value) => typeof value === 'string' && value !== '' && re.test(value);
}
/** The two process columns of a hunt (the process, then its parent), or null. */
export function processColumns(columns) {
  const list = (columns || []).filter((column) => column.type === 'process');
  return list.length >= 2 ? { process: list[0], parent: list[1] } : null;
}
/** Drops rows whose process and parent are both monitoring agents. Returns { rows, hidden }. */
export function dropAgentRows(rows, columns, globs) {
  const pair = processColumns(columns);
  if (!pair || !globs?.length) return { rows, hidden: 0 };
  const agent = processMatcher(globs);
  const kept = rows.filter((row) => !(agent(row[pair.process.key]) && agent(row[pair.parent.key])));
  return { rows: kept, hidden: rows.length - kept.length };
}
/** The same rule inside each platform's query, so agent rows do not use up the row limit. */
export function ignoreClauses(hunt, globs) {
  const pair = processColumns(hunt.columns);
  if (!pair || !globs?.length) return { spl: '', dsl: null, kql: '' };
  const fieldsOf = (column) => [].concat(column.field);
  const quoted = globs.map((glob) => `"*${String(glob).replace(/"/g, '')}"`).join(', ');
  const spl = ` | search NOT (${fieldsOf(pair.process)[0]} IN (${quoted}) AND ${fieldsOf(pair.parent)[0]} IN (${quoted}))`;
  const any = (column) => ({ bool: { should: fieldsOf(column).flatMap((field) => globs.map((glob) => ({ wildcard: { [field]: { value: `*${glob}`, case_insensitive: true } } }))), minimum_should_match: 1 } });
  const dsl = { bool: { filter: [any(pair.process), any(pair.parent)] } };
  const regex = `(?i)(^|[\\\\/])(${globs.map(globSource).join('|')})$`;
  const kql = `\n| where not(tostring(${fieldsOf(pair.process)[0]}) matches regex @"${regex.replace(/"/g, '""')}" and tostring(${fieldsOf(pair.parent)[0]}) matches regex @"${regex.replace(/"/g, '""')}")`;
  return { spl, dsl, kql };
}

/** The values a filter entry names, for equality and `in`. */
const valuesOf = (wanted) => (wanted && typeof wanted === 'object' ? wanted.in || [] : [wanted]);
/** Private and loopback address globs, for "outbound to external addresses". */
export const PRIVATE_GLOBS = ['10.*', '127.*', '192.168.*', '169.254.*', ...Array.from({ length: 16 }, (_, i) => `172.${16 + i}.*`), '::1', 'fe80:*', 'fc*', 'fd*'];

/** Synthetic telemetry, timed relative to `anchor`, so hunts work with no SIEM. */
export function fixtureBackend(file, anchor = Date.now()) {
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  const timed = (list = []) => list.map((record) => {
    const { offsetMinutes, ...rest } = record;
    return offsetMinutes === undefined ? rest : { ...rest, time: new Date(anchor + offsetMinutes * 60_000).toISOString() };
  });
  const data = { processes: timed(raw.processes), logons: timed(raw.logons), connections: timed(raw.connections), devices: timed(raw.devices) };
  return {
    name: 'fixtures',
    datasets: Object.keys(data),
    async fetch(dataset, filter, window) {
      const rows = (data[dataset] || []).filter((record) => inWindow(record.time, window) && matches(record, filter));
      return { rows: rows.slice(0, window.limit), query: `fixtures:${dataset} ${JSON.stringify(filter)}` };
    },
  };
}

/**
 * The EDR lab manager (../edr-open-source) as a hunting source: its admin overview carries the
 * agents and the latest endpoint events (process_observed, network_connection, dns_observed).
 * GET only, cached for 15 s so a burst of hunts makes one request. Mapped onto the same records
 * as the other backends; the overview holds the newest 100 events, so this is recent activity.
 */
export function edrLabBackend(config, { requestJson } = {}) {
  let cache = { at: 0, data: null };
  const load = async () => {
    if (Date.now() - cache.at < 15_000 && cache.data) return cache.data;
    const body = requestJson ? await requestJson() : JSON.parse((await request(`${checkBaseUrl(config.url, 'EDR_LAB_URL')}/api/v1/admin/overview`, {
      headers: { authorization: `Bearer ${config.token}` }, ca: loadCa(config.caFile), timeoutMs: 15000,
    })).body);
    cache = { at: Date.now(), data: edrLabRecords(body) };
    return cache.data;
  };
  return {
    name: 'edr-lab',
    datasets: ['processes', 'connections', 'devices'],
    async fetch(dataset, filter, window) {
      const data = await load();
      const rows = (data[dataset] || []).filter((record) => inWindow(record.time, window) && matches(record, filter));
      return { rows: rows.slice(0, window.limit), query: `edr-lab:${dataset} ${JSON.stringify(filter)}` };
    },
  };
}

/** EDR lab overview -> hunt records. Pure, for tests. */
export function edrLabRecords(overview) {
  const events = Array.isArray(overview?.recentEvents) ? overview.recentEvents : [];
  const processes = [], connections = [];
  for (const event of events) {
    const time = event.observedAt || event.receivedAt;
    const host = event.endpointName || '';
    if (event.type === 'process_observed') processes.push({ time, host, process: event.imageName || '', pid: event.pid, hash: event.sha256 || '', ...(event.imagePath ? { commandLine: event.imagePath } : {}) });
    else if (event.type === 'network_connection') connections.push({ time, host, destIp: event.remoteAddress || '', destPort: event.remotePort, process: event.imageName || '' });
    else if (event.type === 'dns_observed') connections.push({ time, host, domain: event.queryName || '' });
  }
  const devices = (Array.isArray(overview?.agents) ? overview.agents : []).map((agent) => ({
    host: agent.name, os: agent.platform, role: `EDR lab agent ${agent.version || ''}`.trim(), lastSeen: agent.lastSeen, status: agent.status,
  }));
  return { processes, connections, devices };
}

const SPLUNK_FIELDS = {
  processes: { host: ['dvc', 'host', 'dest', 'Computer'], user: ['user', 'User'], process: ['process_name', 'Image'], parent: ['parent_process_name', 'parent_process', 'ParentImage'], commandLine: ['command_line', 'CommandLine', 'process'], hash: ['process_hash', 'sha256', 'hash', 'Hashes'], pid: ['process_id', 'ProcessId'], ppid: ['parent_process_id', 'ParentProcessId'] },
  logons: { host: ['dest_host', 'dvc', 'host', 'dest', 'Computer', 'ComputerName'], user: ['user', 'User', 'TargetUserName', 'Account_Name'], srcIp: ['src_ip', 'src', 'IpAddress', 'Source_Network_Address'], result: ['action', 'result', 'outcome'], logonType: ['logon_type', 'authentication_method', 'LogonType', 'Logon_Type'], event: ['EventCode'] },
  connections: { host: ['src_host', 'dvc', 'host', 'Computer'], srcIp: ['src_ip', 'src', 'SourceIp'], destIp: ['dest_ip', 'dest', 'DestinationIp'], destPort: ['dest_port', 'DestinationPort'], domain: ['dest_domain', 'query', 'domain', 'dest', 'QueryName'], process: ['process_name', 'app', 'Image'], bytesOut: ['bytes_out'] },
};
const PATH_FIELDS = new Set(['Image', 'ParentImage']);
// Windows Security events without the Splunk Add-on for Windows carry no action field: the
// event code is the outcome (4624 success, 4625 failure).
const LOGON_EVENT = { success: '4624', failure: '4625' };
// A Windows user is written DOMAIN\name by Sysmon and name by the Security log: match both.
const userForms = (value) => [...new Set([String(value), String(value).split('\\').pop()])];
const baseName = (value) => String(value || '').split(/[\\/]/).pop();
const splunkQuote = (value) => `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
// Sysmon's Hashes holds "SHA1=...,MD5=...,SHA256=...": a hash is found inside it.
const CONTAINS_FIELDS = new Set(['Hashes']);

/** One SPL clause for one filter entry over the candidate field names of a dataset. */
export function splunkClause(dataset, key, wanted, fields) {
  const names = key === 'ip' ? [...fields.srcIp, ...fields.destIp] : fields[key];
  if (dataset === 'logons' && key === 'result') return `(${[...names.map((name) => `${name}=${splunkQuote(wanted)}`), `EventCode=${LOGON_EVENT[wanted] || '0'}`].join(' OR ')})`;
  const term = (name, one, glob = false) => {
    // Sysmon's Image and ParentImage hold the full path: match those by the name at its end.
    if (PATH_FIELDS.has(name) && !glob) return `${name}=${splunkQuote(`*\\${one}`)}`;
    if (CONTAINS_FIELDS.has(name) && !glob) return `${name}=${splunkQuote(`*${one}*`)}`;
    return `${name}=${splunkQuote(one)}`;
  };
  if (wanted && typeof wanted === 'object' && (wanted.like || wanted.notLike)) {
    const globs = wanted.like || wanted.notLike;
    const any = names.flatMap((name) => globs.map((glob) => term(name, glob, true))).join(' OR ');
    // notLike: the field is present (some candidate has a value) and matches none of the globs.
    return wanted.like ? `(${any})` : `((${names.map((name) => `${name}=*`).join(' OR ')}) NOT (${any}))`;
  }
  const values = valuesOf(wanted).flatMap((one) => (key === 'user' ? userForms(one) : [one]));
  return `(${names.flatMap((name) => values.map((one) => term(name, one))).join(' OR ')})`;
}

/** Splunk's _time ("2026-12-05 00:39:13.150 UTC" or ISO) as ISO, so sources sort together. */
const isoTime = (value) => { const time = Date.parse(String(value ?? '').replace(/ UTC$/, 'Z').replace(' ', 'T')); return Number.isFinite(time) ? new Date(time).toISOString() : value; };

function mapSplunk(dataset, row) {
  const fields = SPLUNK_FIELDS[dataset];
  const out = { time: isoTime(row._time) };
  for (const [key, candidates] of Object.entries(fields)) {
    const found = candidates.map((name) => row[name]).find((value) => value !== undefined && value !== '' && value !== '-');
    // Classic Windows logon events list Account_Name twice (subject, then the account signed in).
    if (found !== undefined) out[key] = Array.isArray(found) ? found[key === 'user' && dataset === 'logons' ? found.length - 1 : 0] : found;
  }
  if (dataset === 'logons' && !out.result && out.event) out.result = out.event === LOGON_EVENT.success ? 'success' : out.event === LOGON_EVENT.failure ? 'failure' : undefined;
  delete out.event;
  if (out.hash && /SHA256=/i.test(out.hash)) out.hash = out.hash.match(/SHA256=([0-9a-f]{64})/i)?.[1];
  if (out.process) out.process = baseName(out.process);
  if (out.parent) out.parent = baseName(out.parent);
  if (dataset === 'logons') out.result = /^(success|succeeded|allowed?|ok)$/i.test(out.result || '') ? 'success' : out.result ? 'failure' : undefined;
  if (dataset === 'connections') { // `dest` may hold a name rather than an address
    if (out.destIp && !IPV4.test(out.destIp)) { out.domain ||= out.destIp; delete out.destIp; }
    if (out.domain && IPV4.test(out.domain)) delete out.domain;
  }
  return out;
}

/** Splunk: one export search per fetch, over a base search per dataset (see .env.example). */
export function splunkBackend(config, bases) {
  const baseUrl = checkBaseUrl(config.url, 'SPLUNK_URL');
  const authorization = splunkAuthorization(config);
  const ca = loadCa(config.caFile);
  return {
    name: 'splunk',
    datasets: Object.keys(bases).filter((dataset) => bases[dataset]),
    async fetch(dataset, filter, window) {
      const { limit } = window;
      const fields = SPLUNK_FIELDS[dataset];
      if (!fields || !bases[dataset]) return { rows: [], query: '' };
      if (Object.keys(filter).some((key) => key !== 'ip' && !fields[key])) return { rows: [], query: '' };
      const clauses = Object.entries(filter).map(([key, wanted]) => splunkClause(dataset, key, wanted, fields));
      // Name the fields: in an export search Splunk returns search-time fields (Sysmon's User,
      // Image, ProcessId...) only when the search asks for them.
      const wanted = [...new Set(['_time', ...Object.values(fields).flat()])].join(' ');
      const spl = `search ${bases[dataset]} ${clauses.join(' ')} | head ${limit} | fields ${wanted}`;
      const body = new URLSearchParams({ search: spl, output_mode: 'json', ...splunkTimes(window) }).toString();
      const response = await request(`${baseUrl}/services/search/v2/jobs/export`, {
        method: 'POST',
        headers: { authorization, 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(body) },
        body, ca, servername: config.tlsServername || undefined, timeoutMs: 30000,
      });
      const { rows, messages } = parseExport(response.body);
      const fatal = messages.find((message) => ['FATAL', 'ERROR'].includes(message.type));
      if (fatal && rows.length === 0) throw new Error(`Splunk: ${String(fatal.text).slice(0, 160)}`);
      return { rows: rows.map((row) => mapSplunk(dataset, row)), query: spl };
    },
  };
}

export const ECS = {
  processes: { category: 'process', fields: { host: 'host.name', user: 'user.name', process: 'process.name', parent: 'process.parent.name', commandLine: 'process.command_line', hash: 'process.hash.sha256', pid: 'process.pid', ppid: 'process.parent.pid' } },
  logons: { category: 'authentication', fields: { host: 'host.name', user: 'user.name', srcIp: 'source.ip', result: 'event.outcome', logonType: 'winlog.logon.type' } },
  connections: { category: 'network', fields: { host: 'host.name', srcIp: 'source.ip', destIp: 'destination.ip', destPort: 'destination.port', domain: 'destination.domain', process: 'process.name', bytesOut: 'source.bytes' } },
};
const dig = (object, dotted) => dotted.split('.').reduce((value, key) => (value == null ? value : value[key]), object);

/** One filter entry on OpenSearch/Elasticsearch fields: term, terms or case-insensitive wildcard. */
export function searchClause(paths, wanted, { exact = (path, value) => ({ term: { [path]: value } }) } = {}) {
  if (wanted && typeof wanted === 'object' && (wanted.like || wanted.notLike)) {
    const globs = (wanted.like || wanted.notLike).map(String);
    const any = { bool: { should: paths.flatMap((path) => globs.map((glob) => ({ wildcard: { [path]: { value: glob, case_insensitive: true } } }))), minimum_should_match: 1 } };
    if (wanted.like) return any;
    return { bool: { filter: [{ bool: { should: paths.map((field) => ({ exists: { field } })), minimum_should_match: 1 } }], must_not: [any] } };
  }
  return { bool: { should: paths.flatMap((path) => valuesOf(wanted).map((one) => exact(path, one))), minimum_should_match: 1 } };
}

/** The ECS query for one hunt fetch on Elasticsearch. */
export function elasticQuery(spec, filter, window) {
  const must = [{ term: { 'event.category': spec.category } }, timeRange(typeof window === 'number' ? { hours: window } : window)];
  for (const [key, wanted] of Object.entries(filter)) {
    const paths = key === 'ip' ? ['source.ip', 'destination.ip'] : [spec.fields[key]];
    // IP fields reject wildcard queries: private ranges are CIDR terms there.
    if (wanted?.notLike && paths.every((path) => /\.ip$/.test(path))) {
      must.push({ bool: { filter: paths.map((field) => ({ exists: { field } })), must_not: paths.flatMap((path) => PRIVATE_CIDRS.map((cidr) => ({ term: { [path]: cidr } }))) } });
    } else must.push(searchClause(paths, wanted, { exact: (path, value) => (/\.(ip|port|pid|bytes)$/.test(path) ? { term: { [path]: value } } : { term: { [path]: { value: String(value), case_insensitive: true } } }) }));
  }
  return { bool: { filter: must } };
}
const PRIVATE_CIDRS = ['10.0.0.0/8', '127.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '::1/128', 'fe80::/10', 'fc00::/7'];

/** Elasticsearch: one _search per fetch on an index pattern, ECS fields, term filters. */
export function elasticBackend(config, index) {
  const baseUrl = checkBaseUrl(config.url, 'ELASTIC_URL');
  const ca = loadCa(config.caFile);
  return {
    name: 'elastic',
    datasets: Object.keys(ECS),
    async fetch(dataset, filter, window) {
      const spec = ECS[dataset];
      if (!spec) return { rows: [], query: '' };
      if (Object.keys(filter).some((key) => key !== 'ip' && !spec.fields[key])) return { rows: [], query: '' };
      const query = { size: window.limit, sort: [{ '@timestamp': 'desc' }], query: elasticQuery(spec, filter, window), _source: ['@timestamp', ...Object.values(spec.fields)] };
      const body = JSON.stringify(query);
      const response = await request(`${baseUrl}/${encodeURI(index)}/_search?ignore_unavailable=true`, {
        method: 'POST',
        headers: { authorization: `ApiKey ${config.apiKey}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        body, ca, timeoutMs: 30000,
      });
      const hits = JSON.parse(response.body).hits?.hits || [];
      const rows = hits.map((hit) => {
        const out = { time: dig(hit._source, '@timestamp') };
        for (const [key, path] of Object.entries(spec.fields)) {
          const value = dig(hit._source, path);
          if (value !== undefined && value !== null) out[key] = value;
        }
        if (dataset === 'logons' && out.result) out.result = out.result === 'success' ? 'success' : 'failure';
        return out;
      });
      return { rows, query: `${index} ${JSON.stringify(query.query)}` };
    },
  };
}

// ---- Wazuh ------------------------------------------------------------------------------------
// The Wazuh indexer keeps what matched a rule (wazuh-alerts-*) and, when the manager archives
// every event (logall_json), everything (wazuh-archives-*). Windows events keep their event-log
// field names under data.win (Sysmon: image, parentImage...; Security: targetUserName...);
// Linux decoders use data.srcip, data.dstuser, data.audit.*. Read-only _search, keyword terms.

const W = 'data.win.eventdata.';
const SYSMON = 'Microsoft-Windows-Sysmon/Operational';
const WAZUH = {
  processes: {
    select: [
      { bool: { filter: [{ term: { 'data.win.system.channel': SYSMON } }, { term: { 'data.win.system.eventID': '1' } }] } },
      { term: { 'data.win.system.eventID': '4688' } },
      { exists: { field: 'data.audit.exe' } },
    ],
    filters: {
      host: ['agent.name', 'data.win.system.computer'],
      user: [`${W}user`, `${W}subjectUserName`, 'data.audit.auid', 'data.dstuser'],
      process: { paths: [`${W}image`, `${W}newProcessName`, 'data.audit.exe'] },
      parent: { paths: [`${W}parentImage`, `${W}parentProcessName`] },
      commandLine: [`${W}commandLine`, 'data.audit.execve.a0'],
      hash: { contains: [`${W}hashes`] },
    },
  },
  logons: {
    select: [
      { terms: { 'data.win.system.eventID': ['4624', '4625'] } },
      { terms: { 'rule.groups': ['authentication_success', 'authentication_failed', 'authentication_failures'] } },
    ],
    filters: {
      host: ['agent.name', 'data.win.system.computer'],
      user: [`${W}targetUserName`, 'data.dstuser', 'data.srcuser'],
      srcIp: [`${W}ipAddress`, 'data.srcip'],
      result: {
        failure: [{ term: { 'data.win.system.eventID': '4625' } }, { terms: { 'rule.groups': ['authentication_failed', 'authentication_failures'] } }],
        success: [{ term: { 'data.win.system.eventID': '4624' } }, { term: { 'rule.groups': 'authentication_success' } }],
      },
    },
  },
  connections: {
    select: [
      { bool: { filter: [{ term: { 'data.win.system.channel': SYSMON } }, { terms: { 'data.win.system.eventID': ['3', '22'] } }] } },
      { exists: { field: 'data.dstip' } },
    ],
    filters: {
      host: ['agent.name', 'data.win.system.computer'],
      ip: [`${W}sourceIp`, `${W}destinationIp`, 'data.srcip', 'data.dstip'],
      srcIp: [`${W}sourceIp`, 'data.srcip'],
      destIp: [`${W}destinationIp`, 'data.dstip'],
      destPort: [`${W}destinationPort`, 'data.dstport'],
      domain: [`${W}queryName`],
      process: { paths: [`${W}image`] },
    },
  },
};
const WAZUH_SOURCE = ['@timestamp', 'agent.name', 'rule.groups', 'data.win.system.computer', 'data.win.system.eventID', 'data.win.system.channel',
  ...['user', 'subjectUserName', 'targetUserName', 'image', 'newProcessName', 'parentImage', 'parentProcessName', 'commandLine', 'hashes',
    'processId', 'parentProcessId', 'newProcessId', 'ipAddress', 'logonType', 'sourceIp', 'destinationIp', 'destinationPort', 'queryName'].map((name) => W + name),
  'data.srcip', 'data.dstip', 'data.dstport', 'data.dstuser', 'data.srcuser', 'data.audit.exe', 'data.audit.auid', 'data.audit.pid', 'data.audit.ppid', 'data.audit.execve'];

const firstOf = (doc, paths) => paths.map((path) => dig(doc, path)).find((value) => value !== undefined && value !== null && value !== '' && value !== '-');
const winPid = (value) => (value === undefined ? undefined : /^0x[0-9a-f]+$/i.test(String(value)) ? String(parseInt(value, 16)) : String(value));

/** One Wazuh document as a hunt record of `dataset`. */
export function mapWazuhRecord(dataset, doc) {
  const event = String(dig(doc, 'data.win.system.eventID') ?? '');
  const host = firstOf(doc, ['agent.name', 'data.win.system.computer']);
  const out = { time: dig(doc, '@timestamp'), host };
  if (dataset === 'processes') {
    const security = event === '4688';
    Object.assign(out, {
      user: firstOf(doc, [`${W}user`, `${W}subjectUserName`, 'data.audit.auid']),
      process: baseName(firstOf(doc, [`${W}image`, `${W}newProcessName`, 'data.audit.exe'])) || undefined,
      parent: baseName(firstOf(doc, [`${W}parentImage`, `${W}parentProcessName`])) || undefined,
      commandLine: firstOf(doc, [`${W}commandLine`, 'data.audit.execve.a0']),
      hash: String(firstOf(doc, [`${W}hashes`]) || '').match(/SHA256=([0-9a-f]{64})/i)?.[1],
      pid: winPid(firstOf(doc, security ? [`${W}newProcessId`] : [`${W}processId`, 'data.audit.pid'])),
      ppid: winPid(firstOf(doc, security ? [`${W}processId`] : [`${W}parentProcessId`, 'data.audit.ppid'])),
    });
  } else if (dataset === 'logons') {
    const groups = [].concat(dig(doc, 'rule.groups') || []);
    const failed = event === '4625' || groups.some((group) => /^authentication_fail/.test(group));
    Object.assign(out, {
      user: firstOf(doc, [`${W}targetUserName`, 'data.dstuser', 'data.srcuser']),
      srcIp: firstOf(doc, [`${W}ipAddress`, 'data.srcip']),
      result: failed ? 'failure' : 'success',
      logonType: firstOf(doc, [`${W}logonType`]),
    });
  } else if (dataset === 'connections') {
    Object.assign(out, {
      srcIp: firstOf(doc, [`${W}sourceIp`, 'data.srcip']),
      destIp: firstOf(doc, [`${W}destinationIp`, 'data.dstip']),
      destPort: firstOf(doc, [`${W}destinationPort`, 'data.dstport']),
      domain: firstOf(doc, [`${W}queryName`]),
      process: baseName(firstOf(doc, [`${W}image`])) || undefined,
    });
  }
  for (const key of Object.keys(out)) if (out[key] === undefined || out[key] === '') delete out[key];
  return out;
}

/** The OpenSearch query for one hunt fetch on Wazuh. */
export function wazuhQuery(dataset, filter, window) {
  const { limit } = window;
  const spec = WAZUH[dataset];
  const must = [timeRange(window), { bool: { should: spec.select, minimum_should_match: 1 } }];
  for (const [key, wanted] of Object.entries(filter)) {
    const rule = spec.filters[key];
    if (!rule) return null; // this dataset cannot answer that filter
    if (key === 'result') { must.push({ bool: { should: rule[wanted] || [], minimum_should_match: 1 } }); continue; }
    const paths = Array.isArray(rule) ? rule : rule.paths || rule.contains;
    const term = (field, one) => ({ term: { [field]: { value: String(one), case_insensitive: true } } });
    if (wanted && typeof wanted === 'object' && (wanted.like || wanted.notLike)) { must.push(searchClause(paths, wanted)); continue; }
    const values = valuesOf(wanted).flatMap((one) => (key === 'user' ? userForms(one) : [one]));
    let should;
    if (Array.isArray(rule)) should = paths.flatMap((field) => values.map((one) => term(field, one)));
    else if (rule.paths) {
      should = paths.flatMap((field) => values.flatMap((one) => [
        term(field, one),
        // A backslash escapes in a wildcard pattern: a doubled one matches the path separator.
        { wildcard: { [field]: { value: `*\\\\${one}`, case_insensitive: true } } },
        { wildcard: { [field]: { value: `*/${one}`, case_insensitive: true } } },
      ]));
    } else should = paths.flatMap((field) => values.map((one) => ({ wildcard: { [field]: { value: `*${one}*`, case_insensitive: true } } })));
    must.push({ bool: { should, minimum_should_match: 1 } });
  }
  return { size: limit, sort: [{ '@timestamp': { order: 'desc', unmapped_type: 'date' } }], _source: WAZUH_SOURCE, query: { bool: { filter: must } } };
}

/** Devices on Wazuh: the agents seen in the alerts, with their addresses and last event. */
export function wazuhDevicesQuery(filter, window) {
  const { limit } = window;
  const must = [timeRange(window), { exists: { field: 'agent.name' } }];
  for (const [key, wanted] of Object.entries(filter)) {
    const paths = { host: ['agent.name'], ip: ['agent.ip'] }[key];
    if (!paths) return null;
    must.push(searchClause(paths, wanted, { exact: (path, value) => ({ term: { [path]: { value: String(value), case_insensitive: true } } }) }));
  }
  return {
    size: 0, query: { bool: { filter: must } },
    aggs: { agents: { terms: { field: 'agent.name', size: Math.min(limit, 500) }, aggs: { ip: { terms: { field: 'agent.ip', size: 3 } }, id: { terms: { field: 'agent.id', size: 1 } }, last: { max: { field: '@timestamp' } } } } },
  };
}
export function mapWazuhDevices(body) {
  return (body.aggregations?.agents?.buckets || []).map((bucket) => ({
    host: bucket.key, ip: bucket.ip?.buckets?.[0]?.key, role: `Wazuh agent${bucket.id?.buckets?.[0] ? ` ${bucket.id.buckets[0].key}` : ''}`,
    lastSeen: bucket.last?.value_as_string, events: bucket.doc_count,
  })).map((row) => Object.fromEntries(Object.entries(row).filter(([, value]) => value !== undefined)));
}

export function wazuhBackend(config, index) {
  const baseUrl = checkBaseUrl(config.url, 'WAZUH_URL');
  const authorization = wazuhAuthorization(config);
  const ca = loadCa(config.caFile);
  return {
    name: 'wazuh',
    datasets: [...Object.keys(WAZUH), 'devices'],
    async fetch(dataset, filter, options) {
      const devices = dataset === 'devices';
      if (!devices && !WAZUH[dataset]) return { rows: [], query: '' };
      const query = devices ? wazuhDevicesQuery(filter, options) : wazuhQuery(dataset, filter, options);
      if (!query) return { rows: [], query: '' };
      const body = JSON.stringify(query);
      const response = await request(`${baseUrl}/${encodeURI(index)}/_search?ignore_unavailable=true`, {
        method: 'POST',
        headers: { authorization, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        body, ca, servername: config.tlsServername || undefined, timeoutMs: 30000,
      });
      const parsed = JSON.parse(response.body);
      const rows = devices ? mapWazuhDevices(parsed) : (parsed.hits?.hits || []).map((hit) => mapWazuhRecord(dataset, hit._source || {}));
      return { rows, query: `${index} ${JSON.stringify(devices ? { query: query.query, aggs: 'agent.name > agent.ip' } : query.query)}` };
    },
  };
}
