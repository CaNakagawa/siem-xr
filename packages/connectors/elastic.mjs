// Elasticsearch connector. Reads alert documents with the _search API and maps ECS fields
// (and the kibana.alert.* fields of Elastic Security detection alerts) to Alerts.
//
// ELASTIC_INDEX defaults to the fixture index; for Elastic Security detection alerts use
// .alerts-security.alerts-<space> (for example .alerts-security.alerts-default).

import { EVIDENCE_PATHS, makeAlert, pick, pickEvidence, playbookLine, playbookRef } from '../schema/index.mjs';
import { checkBaseUrl, loadCa, request } from './lib/http.mjs';

export const DEFAULT_INDEX = 'siemxr-alerts';

const FIELDS = {
  id: ['kibana.alert.uuid', 'event.id'],
  title: ['siemxr.title', 'kibana.alert.rule.name', 'rule.name', 'event.reason', 'message'],
  severity: ['siemxr.severity', 'kibana.alert.severity', 'event.severity'],
  riskScore: ['kibana.alert.risk_score', 'event.risk_score'],
  status: ['kibana.alert.workflow_status', 'siemxr.status'],
  time: ['@timestamp', 'kibana.alert.original_time', 'event.created'],
  rule: ['kibana.alert.rule.name', 'rule.name'],
  techniques: ['threat.technique.id', 'threat.technique.subtechnique.id', 'kibana.alert.rule.threat'],
  description: ['kibana.alert.reason', 'event.reason', 'message', 'rule.description'],
  // The playbook the rule names: a "playbook: <id>" line in its description or investigation guide.
  playbook: ['siemxr.playbook', 'kibana.alert.rule.description', 'kibana.alert.rule.note', 'kibana.alert.rule.parameters.note'],
  user: ['user.name', 'user.email'],
  host: ['host.name', 'host.hostname'],
  process: ['process.name', 'process.executable'],
  file: ['file.path', 'file.name'],
  hash: ['file.hash.sha256', 'process.hash.sha256'],
  domain: ['destination.domain', 'dns.question.name', 'url.domain'],
};

// Only these fields are requested, so unrelated event data never leaves the cluster.
const SOURCE_FIELDS = [...new Set([...Object.values(FIELDS).flat(), 'source.ip', 'destination.ip'])];
const EVIDENCE_SOURCE_FIELDS = [...new Set([...SOURCE_FIELDS, ...EVIDENCE_PATHS])];

// Elastic Security's workflow statuses, mapped onto ours.
const STATUS_MAP = { open: 'open', acknowledged: 'acknowledged', closed: 'closed', 'in-progress': 'acknowledged' };

/** evidence: also map the evidence fields (SIEMXR_ALERT_EVIDENCE); off, no command line or path leaves the SIEM. */
export function mapElasticHit(hit, { evidence = false } = {}) {
  const doc = hit._source || {};
  const get = (name) => pick(doc, FIELDS[name]);
  const ips = ['source.ip', 'destination.ip'].flatMap((field) => [].concat(pick(doc, [field]) ?? []));
  const status = get('status');
  return makeAlert({
    source: 'elastic',
    sourceRef: `${hit._index}/${get('id') || hit._id}`,
    title: get('title'),
    severity: get('severity'),
    riskScore: get('riskScore'),
    status: STATUS_MAP[String(status || '').toLowerCase()] || status,
    time: get('time'),
    rule: get('rule'),
    techniques: get('techniques'),
    description: get('description'),
    playbook: playbookRef(pick(doc, ['siemxr.playbook'])) || playbookLine(...FIELDS.playbook.slice(1).map((field) => pick(doc, [field]))),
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

export function createElasticConnector(config) {
  const baseUrl = checkBaseUrl(config.url, 'ELASTIC_URL');
  if (!config.apiKey) throw new Error('ELASTIC_API_KEY is required');
  const index = config.index || DEFAULT_INDEX;
  if (!/^[a-z0-9.*_,-][a-z0-9.*_,+-]*$/i.test(index) || index.includes('..')) throw new Error('ELASTIC_INDEX has unexpected characters');
  const ca = loadCa(config.caFile);

  return {
    name: 'elastic',
    describe: () => ({ name: 'elastic', url: baseUrl, index }),
    async fetchAlerts({ lookbackMinutes, limit = 500 }) {
      const body = JSON.stringify({
        size: Math.min(limit, 1000),
        sort: [{ '@timestamp': { order: 'desc', unmapped_type: 'date' } }],
        _source: config.evidence ? EVIDENCE_SOURCE_FIELDS : SOURCE_FIELDS,
        query: { bool: { filter: [{ range: { '@timestamp': { gte: `now-${lookbackMinutes}m` } } }] } },
      });
      const response = await request(`${baseUrl}/${encodeURI(index)}/_search?ignore_unavailable=true`, {
        method: 'POST',
        headers: {
          authorization: `ApiKey ${config.apiKey}`,
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
        },
        body,
        ca,
        timeoutMs: config.timeoutMs || 15000,
      });
      const parsed = JSON.parse(response.body);
      return (parsed.hits?.hits || []).map((hit) => mapElasticHit(hit, { evidence: Boolean(config.evidence) }));
    },
  };
}
