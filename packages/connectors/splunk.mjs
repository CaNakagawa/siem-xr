// Splunk Enterprise connector. Reads either an SPL search through the REST export endpoint
// or Splunk's retained fired-alert records, then maps each result to an Alert.
//
// Splunk Enterprise without Enterprise Security has no ES notable events. The connector can
// read retained fired alerts or run a configurable SPL search (synthetic alerts by default).
//
// A fired-alert record holds only the alert's name, severity, time and search job id (sid). The
// indicators (host, user, process, IP...) are in that job's results, so in triggered mode the
// connector also reads each job's results (GET, a few rows) and adds their fields as entities.
// Results are cached per job: a fired job's results do not change.

import { X509Certificate } from 'node:crypto';
import { makeAlert, pick, pickEvidence, digestRef } from '../schema/index.mjs';
import { checkBaseUrl, loadCa, request } from './lib/http.mjs';

export const DEFAULT_SEARCH = 'search index=siemxr sourcetype="siemxr:alert" | spath | fields - _raw | head 500';

// Candidate field names, first match wins. The lists cover the fixture fields,
// common CIM names, and what `spath` produces for JSON arrays (name{}).
const FIELDS = {
  id: ['fired_alert_id', 'alert_id', 'id', 'event_id', '_cd'],
  title: ['title', 'savedsearch_name', 'alert_name', 'signature', 'search_name', 'rule_name', 'description'],
  severity: ['severity', 'urgency', 'priority'],
  riskScore: ['risk_score', 'risk_score_norm'],
  status: ['status'],
  time: ['_time', 'time', 'trigger_time', 'trigger_time_rendered'],
  rule: ['rule_name', 'savedsearch_name', 'search_name', 'signature'],
  techniques: ['mitre_technique', 'mitre_technique{}', 'annotations.mitre_attack', 'mitre_attack_id'],
  description: ['description', 'message'],
  // The playbook a correlation search names: | eval playbook="soc.failed-logons" (playbooks.mjs).
  playbook: ['playbook', 'siemxr_playbook'],
  user: ['user', 'user_name', 'src_user', 'User', 'TargetUserName', 'SubjectUserName', 'Account_Name'],
  host: ['host_name', 'dest_host', 'dest', 'Computer', 'ComputerName', 'host'],
  process: ['process', 'process_name', 'process_path', 'Image', 'NewProcessName', 'New_Process_Name'],
  file: ['file_path', 'file_name', 'TargetFilename'],
  hash: ['file_hash', 'process_hash', 'sha256', 'SHA256'],
  ip: ['src_ip', 'dest_ip', 'src', 'remote_ip', 'SourceIp', 'DestinationIp', 'IpAddress', 'Source_Network_Address'],
  domain: ['dest_domain', 'query', 'url_domain', 'QueryName'],
};
// Every field of these kinds is taken, not only the first: a process alert names the process and
// its parent, a network alert both ends.
const MULTI = {
  process: ['Image', 'ParentImage', 'process', 'process_name', 'process_path', 'parent_process', 'parent_process_name', 'NewProcessName', 'New_Process_Name', 'Creator_Process_Name'],
  ip: ['src_ip', 'dest_ip', 'remote_ip', 'SourceIp', 'DestinationIp', 'IpAddress', 'Source_Network_Address'],
};
const SKIP_IP = new Set(['-', '::1', '127.0.0.1', '0.0.0.0']);

/** Indicators of one Splunk row, as Alert entities. */
export function splunkEntities(row) {
  const get = (name) => pick(row, FIELDS[name]);
  const all = (fields) => [...new Set(fields.flatMap((field) => (row[field] ? [].concat(row[field]) : [])).map(String))];
  const ips = all(MULTI.ip).filter((ip) => !SKIP_IP.has(ip));
  const processes = all(MULTI.process);
  const hashes = all(['Hashes', 'hashes']).flatMap((value) => value.match(/SHA256=([0-9a-f]{64})/i)?.[1] || []);
  return [
    { type: 'user', value: get('user') },
    { type: 'host', value: get('host') },
    { type: 'process', value: processes.length ? processes : get('process') },
    { type: 'file', value: get('file') },
    { type: 'hash', value: hashes.length ? [get('hash'), ...hashes].filter(Boolean) : get('hash') },
    { type: 'ip', value: ips.length ? ips : get('ip') },
    { type: 'domain', value: get('domain') },
  ];
}

/** evidence: also map the evidence fields (SIEMXR_ALERT_EVIDENCE); off, CommandLine and _raw are never copied. */
export function mapSplunkRow(row, { evidence = false } = {}) {
  const get = (name) => pick(row, FIELDS[name]);
  const rawSeverity = get('severity');
  const numericSeverity = typeof rawSeverity === 'string' && /^\d+$/.test(rawSeverity.trim())
    ? Number(rawSeverity) : rawSeverity;
  const severity = typeof numericSeverity === 'number' && Number.isInteger(numericSeverity) && numericSeverity >= 1 && numericSeverity <= 5
    ? ['low', 'low', 'medium', 'high', 'critical'][numericSeverity - 1]
    : rawSeverity;
  return makeAlert({
    source: 'splunk',
    sourceRef: get('id') || digestRef(row._time, row.trigger_time, row.title, row.host, row._serial),
    title: get('title'),
    severity,
    riskScore: get('riskScore'),
    status: get('status'),
    time: splunkTime(get('time')),
    rule: get('rule'),
    techniques: get('techniques'),
    description: get('description'),
    playbook: get('playbook') ?? row.result_playbook,
    // Evidence: the row's own fields, or (fired alerts) its first search result's.
    ...(evidence ? { evidence: { ...(row.result_evidence || {}), ...pickEvidence(row) } } : {}),
    entities: [...splunkEntities(row), ...(row.result_entities || [])],
  });
}

/** Parse /services/search/jobs/<sid>/results?output_mode=json into rows. */
export function parseJobResults(text) {
  let payload;
  try { payload = JSON.parse(text); } catch { return []; }
  return Array.isArray(payload.results) ? payload.results.filter((row) => row && typeof row === 'object') : [];
}

/** A fired alert with its job's result rows merged in as entities (at most MAX_ENTITIES). */
export const MAX_ENTITIES = 40;
export function withResultEntities(fired, rows) {
  const seen = new Set();
  const entities = [];
  for (const row of rows) {
    for (const entity of splunkEntities(row)) {
      for (const value of [].concat(entity.value ?? [])) {
        const key = `${entity.type}:${value}`;
        if (value === '' || seen.has(key) || entities.length >= MAX_ENTITIES) continue;
        seen.add(key);
        entities.push({ type: entity.type, value });
      }
    }
  }
  // A fired alert's record has no fields of its own; the search's `playbook` field is in its results.
  const playbook = rows.map((row) => pick(row, FIELDS.playbook)).find(Boolean);
  const evidence = rows.map(pickEvidence).find((found) => Object.keys(found).length);
  return { ...fired, result_entities: entities, ...(playbook ? { result_playbook: playbook } : {}), ...(evidence ? { result_evidence: evidence } : {}) };
}

function splunkTime(value) {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value))) {
    const numeric = Number(value);
    return new Date(numeric < 1e12 ? numeric * 1000 : numeric).toISOString();
  }
  return value;
}

/** Parse the export endpoint's stream: one JSON object per line. */
export function parseExport(text) {
  const rows = [];
  const messages = [];
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let item;
    try { item = JSON.parse(trimmed); } catch { continue; }
    if (item.result && item.preview !== true) rows.push(item.result);
    if (Array.isArray(item.messages)) messages.push(...item.messages);
  }
  return { rows, messages };
}

/** Parse Splunk's JSON Atom feed for /servicesNS/-/-/alerts/fired_alerts/-. */
export function parseFiredAlerts(text) {
  let payload;
  try { payload = JSON.parse(text); } catch { throw new Error('Splunk fired-alert response was not valid JSON'); }
  if (!Array.isArray(payload.entry)) return [];
  return payload.entry.flatMap((entry) => {
    if (!entry || typeof entry !== 'object' || !entry.content || typeof entry.content !== 'object') return [];
    // fired_alert_id is set here, not read from search rows: in search mode a generic field such
    // as `name` would merge different alerts under one reference.
    return [{
      ...entry.content,
      fired_alert_id: entry.name || entry.content.sid || undefined,
      name: entry.name || entry.title || entry.content.name,
      title: entry.content.savedsearch_name || entry.title || entry.content.title,
    }];
  });
}

/**
 * The Authorization header for Splunk's REST API: a bearer token (SPLUNK_TOKEN), or a read-only
 * user's name and password (SPLUNK_USERNAME, SPLUNK_PASSWORD) where token authentication is not
 * available, for example while Splunk's KV Store is down. A token wins when both are set.
 */
export function splunkAuthorization(config) {
  if (config.token) return `Bearer ${config.token}`;
  if (config.username && config.password) {
    if (config.username.includes(':')) throw new Error('SPLUNK_USERNAME must not contain ":"');
    return `Basic ${Buffer.from(`${config.username}:${config.password}`, 'utf8').toString('base64')}`;
  }
  throw new Error('SPLUNK_TOKEN, or SPLUNK_USERNAME and SPLUNK_PASSWORD, is required');
}

export const DEFAULT_CA_WARNING = "TLS trusts Splunk's default SplunkCommonCA, which every Splunk install shares; give Splunk a certificate from your own CA.";

/**
 * True when the trust anchor is Splunk's built-in SplunkCommonCA (or the expected name is its
 * default server certificate). That CA and its key ship with every Splunk install, so verifying
 * against it does not prove which server answered.
 */
export function isSplunkDefaultCa(ca, servername = '') {
  if (/^SplunkServerDefaultCert$/i.test(servername || '')) return true;
  if (!ca) return false;
  const pems = String(ca).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
  return pems.some((pem) => { try { return /CN=SplunkCommonCA/.test(new X509Certificate(pem).subject); } catch { return false; } });
}

export function createSplunkConnector(config) {
  const baseUrl = checkBaseUrl(config.url, 'SPLUNK_URL');
  const authorization = splunkAuthorization(config);
  const ca = loadCa(config.caFile);
  const defaultCa = isSplunkDefaultCa(ca, config.tlsServername);
  const alertSource = config.alertSource || 'search';
  if (!['search', 'triggered'].includes(alertSource)) throw new Error('SPLUNK_ALERT_SOURCE must be "search" or "triggered"');
  let search = (config.search || DEFAULT_SEARCH).trim();
  if (!search.startsWith('search ') && !search.startsWith('|')) search = `search ${search}`;
  const resultRows = Math.min(Math.max(Number(config.resultRows ?? 25) || 0, 0), 200);
  const maxJobs = Math.min(Math.max(Number(config.maxJobs ?? 100) || 0, 0), 1000);
  const jobCache = new Map(); // sid -> result rows ([] once a job has expired)

  async function jobRows(sid) {
    if (jobCache.has(sid)) return jobCache.get(sid);
    let rows;
    try {
      const params = new URLSearchParams({ output_mode: 'json', count: String(resultRows) });
      const response = await request(`${baseUrl}/services/search/jobs/${encodeURIComponent(sid)}/results?${params}`, {
        headers: { authorization }, ca, servername: config.tlsServername || undefined, timeoutMs: config.timeoutMs || 30000,
      });
      rows = parseJobResults(response.body);
    } catch (error) {
      // An expired or deleted job (404) has no results to read again; other errors retry next poll.
      if (error.status !== 404) return [];
      rows = [];
    }
    if (jobCache.size >= 2000) jobCache.delete(jobCache.keys().next().value);
    jobCache.set(sid, rows);
    return rows;
  }

  async function addResultEntities(fired) {
    if (!resultRows || !maxJobs) return fired;
    const out = [...fired];
    let next = 0;
    const work = async () => {
      while (next < Math.min(out.length, maxJobs)) {
        const index = next++;
        if (out[index].sid) out[index] = withResultEntities(out[index], await jobRows(String(out[index].sid)));
      }
    };
    await Promise.all(Array.from({ length: 4 }, work));
    return out;
  }

  return {
    name: 'splunk',
    defaultCa,
    describe: () => ({ name: 'splunk', url: baseUrl, alertSource, ...(alertSource === 'search' ? { search } : {}), ...(defaultCa ? { warning: DEFAULT_CA_WARNING } : {}) }),
    async fetchAlerts({ lookbackMinutes, limit = 500 }) {
      if (alertSource === 'triggered') {
        // Newest first, so a retained list longer than the limit does not hide recent firings.
        const params = new URLSearchParams({ output_mode: 'json', count: String(Math.min(Math.max(Number(limit) || 500, 1), 5000)), sort_key: 'trigger_time', sort_dir: 'desc', sort_mode: 'num' });
        const response = await request(`${baseUrl}/servicesNS/-/-/alerts/fired_alerts/-?${params}`, {
          headers: { authorization },
          ca,
          servername: config.tlsServername || undefined,
          timeoutMs: config.timeoutMs || 30000,
        });
        const cutoff = Date.now() - Math.max(0, Number(lookbackMinutes) || 0) * 60_000;
        const fired = parseFiredAlerts(response.body)
          .filter((row) => Date.parse(mapSplunkRow(row).time) >= cutoff)
          .sort((a, b) => Number(b.trigger_time) - Number(a.trigger_time))
          .slice(0, Math.min(Math.max(Number(limit) || 500, 1), 5000));
        return (await addResultEntities(fired))
          .map((row) => mapSplunkRow(row, { evidence: Boolean(config.evidence) }))
          .sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
      }
      const body = new URLSearchParams({
        search,
        output_mode: 'json',
        earliest_time: `-${lookbackMinutes}m`,
        latest_time: 'now',
      }).toString();
      const response = await request(`${baseUrl}/services/search/v2/jobs/export`, {
        method: 'POST',
        headers: {
          authorization,
          'content-type': 'application/x-www-form-urlencoded',
          'content-length': Buffer.byteLength(body),
        },
        body,
        ca,
        servername: config.tlsServername || undefined,
        timeoutMs: config.timeoutMs || 30000,
      });
      const { rows, messages } = parseExport(response.body);
      const fatal = messages.find((message) => ['FATAL', 'ERROR'].includes(message.type));
      if (fatal && rows.length === 0) throw new Error(`Splunk search failed: ${String(fatal.text).slice(0, 200)}`);
      return rows.map((row) => mapSplunkRow(row, { evidence: Boolean(config.evidence) }));
    },
  };
}
