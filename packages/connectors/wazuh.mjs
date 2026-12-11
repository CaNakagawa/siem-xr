// Wazuh connector. Wazuh 4.x writes its alerts to the Wazuh indexer (OpenSearch), in the
// wazuh-alerts-4.x-* indices; the Wazuh server API on port 55000 does not list alerts. So the
// connector reads the indexer's _search API on port 9200 with a read-only indexer user (basic
// authentication, HTTPS) and maps each alert document to an Alert.
//
// Only the mapped fields are requested (_source filter): full_log and the rest of the raw event
// never leave the indexer.

import { EVIDENCE_PATHS, makeAlert, pick, pickEvidence } from '../schema/index.mjs';
import { checkBaseUrl, loadCa, request } from './lib/http.mjs';

export const DEFAULT_INDEX = 'wazuh-alerts-*';
export const DEFAULT_MIN_LEVEL = 5;

const FIELDS = {
  id: ['id'],
  title: ['rule.description'],
  level: ['rule.level'],
  time: ['@timestamp', 'timestamp'],
  ruleId: ['rule.id'],
  groups: ['rule.groups'],
  techniques: ['rule.mitre.id'],
  user: ['data.dstuser', 'data.srcuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName', 'data.audit.auid'],
  host: ['agent.name', 'data.win.system.computer', 'manager.name'],
  process: ['data.win.eventdata.image', 'data.audit.exe', 'data.program_name'],
  file: ['syscheck.path'],
  hash: ['syscheck.sha256_after'],
  domain: ['data.win.eventdata.queryName'],
};
const IP_FIELDS = ['data.srcip', 'data.dstip', 'data.win.eventdata.ipAddress'];
const SOURCE_FIELDS = [...new Set([...Object.values(FIELDS).flat(), ...IP_FIELDS])];
const EVIDENCE_SOURCE_FIELDS = [...new Set([...SOURCE_FIELDS, ...EVIDENCE_PATHS])];

/**
 * Wazuh rule levels 0-15 onto four severities. 12+ is Wazuh's "high importance event" band,
 * 8-11 covers first-time-seen, errors from invalid sources and integrity warnings.
 */
export function wazuhSeverity(level) {
  const value = Number(level);
  if (!Number.isFinite(value)) return 'medium';
  if (value >= 12) return 'critical';
  if (value >= 8) return 'high';
  if (value >= 5) return 'medium';
  return 'low';
}

/** evidence: also map the evidence fields (SIEMXR_ALERT_EVIDENCE); off, no command line or path leaves the SIEM. */
export function mapWazuhHit(hit, { evidence = false } = {}) {
  const doc = hit._source || {};
  const get = (name) => pick(doc, FIELDS[name]);
  const level = get('level');
  const ruleId = get('ruleId');
  const groups = [].concat(get('groups') ?? []).map(String).slice(0, 6);
  const ips = IP_FIELDS.flatMap((field) => [].concat(pick(doc, [field]) ?? []));
  return makeAlert({
    source: 'wazuh',
    sourceRef: `${hit._index}/${get('id') || hit._id}`,
    title: get('title'),
    severity: wazuhSeverity(level),
    // Wazuh's own 0-15 level, scaled to the 0-100 score the wall shows.
    riskScore: Number.isFinite(Number(level)) ? Math.round(Number(level) * (100 / 15)) : null,
    status: 'open', // Wazuh alerts carry no workflow status
    time: get('time'),
    rule: ruleId ? `Wazuh rule ${ruleId}` : null,
    techniques: get('techniques'),
    // A rule names its playbook with a group: <group>playbook_soc.failed-logons,</group>.
    playbook: [].concat(get('groups') ?? []).map(String).find((group) => /^playbook_/.test(group))?.slice(9) ?? null,
    description: [ruleId ? `Rule ${ruleId}, level ${level}` : null, groups.length ? `groups: ${groups.join(', ')}` : null].filter(Boolean).join('; ') || null,
    ...(evidence ? { evidence: pickEvidence(doc) } : {}),
    entities: [
      { type: 'user', value: get('user') },
      { type: 'host', value: get('host') },
      { type: 'process', value: get('process') },
      { type: 'file', value: get('file') },
      { type: 'hash', value: get('hash') },
      { type: 'ip', value: ips },
      { type: 'domain', value: get('domain') },
    ],
  });
}

export function wazuhAuthorization({ username, password }) {
  if (!username || !password) throw new Error('WAZUH_USERNAME and WAZUH_PASSWORD (a read-only Wazuh indexer user) are required');
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
}

export function createWazuhConnector(config) {
  const baseUrl = checkBaseUrl(config.url, 'WAZUH_URL');
  const authorization = wazuhAuthorization(config);
  const index = config.index || DEFAULT_INDEX;
  if (!/^[a-z0-9.*_,-][a-z0-9.*_,+-]*$/i.test(index) || index.includes('..')) throw new Error('WAZUH_INDEX has unexpected characters');
  const minLevel = config.minLevel === undefined || config.minLevel === '' ? DEFAULT_MIN_LEVEL : Number(config.minLevel);
  if (!Number.isInteger(minLevel) || minLevel < 0 || minLevel > 15) throw new Error('WAZUH_MIN_LEVEL must be an integer from 0 to 15');
  const ca = loadCa(config.caFile);

  return {
    name: 'wazuh',
    describe: () => ({ name: 'wazuh', url: baseUrl, index, minLevel }),
    async fetchAlerts({ lookbackMinutes, limit = 500 }) {
      const filter = [{ range: { '@timestamp': { gte: `now-${lookbackMinutes}m` } } }];
      if (minLevel > 0) filter.push({ range: { 'rule.level': { gte: minLevel } } });
      const body = JSON.stringify({
        size: Math.min(Math.max(Number(limit) || 500, 1), 1000),
        sort: [{ '@timestamp': { order: 'desc', unmapped_type: 'date' } }],
        _source: config.evidence ? EVIDENCE_SOURCE_FIELDS : SOURCE_FIELDS,
        query: { bool: { filter } },
      });
      const response = await request(`${baseUrl}/${encodeURI(index)}/_search?ignore_unavailable=true`, {
        method: 'POST',
        headers: { authorization, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        body,
        ca,
        servername: config.tlsServername || undefined,
        timeoutMs: config.timeoutMs || 15000,
      });
      const parsed = JSON.parse(response.body);
      return (parsed.hits?.hits || []).map((hit) => mapWazuhHit(hit, { evidence: Boolean(config.evidence) }));
    },
  };
}
