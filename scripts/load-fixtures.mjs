// Write the synthetic alerts of fixtures/alerts.json into Splunk and/or Elasticsearch, so
// the connectors can be tested against your real installations. Dry run by default.
//
//   npm run fixtures                       show what would be sent
//   npm run fixtures -- --apply            send to every configured target
//   npm run fixtures -- --apply --target splunk --allow-synthetic-write
//
// Splunk: uses HEC when SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN are set, otherwise the REST
// receiver on the management port (SPLUNK_URL + SPLUNK_LOADER_TOKEN, which needs the
// edit_tcp capability). Events go to index=siemxr (create it first), sourcetype siemxr:alert.
// Elasticsearch: bulk-indexes into ELASTIC_INDEX (default siemxr-alerts) with
// ELASTIC_LOADER_API_KEY (needs write on that index). Re-running overwrites the same documents.

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { checkBaseUrl, loadCa, request } from '../packages/connectors/lib/http.mjs';
import { loadFixtureFile } from '../packages/connectors/fixtures.mjs';
import { ROOT } from '../services/gateway/src/config.mjs';

export const SPLUNK_INDEX = 'siemxr';
export const SPLUNK_SOURCETYPE = 'siemxr:alert';

/** Flat JSON event for Splunk. `time` comes first so timestamp recognition finds it. */
export function toSplunkEvent(fixture, anchor) {
  const event = {
    time: new Date(anchor + fixture.offsetMinutes * 60_000).toISOString(),
    alert_id: fixture.ref,
    title: fixture.title,
    severity: fixture.severity,
    risk_score: fixture.riskScore,
    status: 'open',
    rule_name: fixture.rule,
    mitre_technique: fixture.techniques,
    description: fixture.description,
    user: fixture.user,
    host_name: fixture.host,
    process: fixture.process,
    file_path: fixture.file,
    file_hash: fixture.hash,
    src_ip: fixture.srcIp,
    dest_ip: fixture.destIp,
    dest_domain: fixture.domain,
  };
  return Object.fromEntries(Object.entries(event).filter(([, value]) => value !== undefined));
}

/** ECS document for Elasticsearch. */
export function toElasticDoc(fixture, anchor) {
  const drop = (object) => {
    for (const [key, value] of Object.entries(object)) {
      if (value && typeof value === 'object' && !Array.isArray(value)) { drop(value); if (Object.keys(value).length === 0) delete object[key]; }
      else if (value === undefined) delete object[key];
    }
    return object;
  };
  return drop({
    '@timestamp': new Date(anchor + fixture.offsetMinutes * 60_000).toISOString(),
    message: fixture.description,
    event: { id: fixture.ref, kind: 'alert', risk_score: fixture.riskScore },
    rule: { name: fixture.rule },
    threat: { technique: { id: fixture.techniques } },
    user: { name: fixture.user },
    host: { name: fixture.host },
    process: { name: fixture.process },
    file: { path: fixture.file, hash: { sha256: fixture.hash } },
    source: { ip: fixture.srcIp },
    destination: { ip: fixture.destIp, domain: fixture.domain },
    siemxr: { title: fixture.title, severity: fixture.severity, status: 'open', fixture: true },
  });
}

async function sendSplunk(fixtures, anchor, env) {
  if (env.SPLUNK_HEC_URL && env.SPLUNK_HEC_TOKEN) {
    const base = checkBaseUrl(env.SPLUNK_HEC_URL, 'SPLUNK_HEC_URL');
    const body = fixtures.map((fixture) => {
      const event = toSplunkEvent(fixture, anchor);
      return JSON.stringify({ time: Date.parse(event.time) / 1000, host: fixture.host, index: SPLUNK_INDEX, sourcetype: SPLUNK_SOURCETYPE, event });
    }).join('\n');
    await request(`${base}/services/collector/event`, {
      method: 'POST',
      headers: { authorization: `Splunk ${env.SPLUNK_HEC_TOKEN}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      body,
      ca: loadCa(env.SPLUNK_CA_FILE),
      servername: env.SPLUNK_TLS_SERVERNAME || undefined,
    });
    return `HEC ${base}`;
  }
  const token = env.SPLUNK_LOADER_TOKEN || env.SPLUNK_TOKEN;
  if (!env.SPLUNK_URL || !token) throw new Error('set SPLUNK_HEC_URL + SPLUNK_HEC_TOKEN, or SPLUNK_URL + SPLUNK_LOADER_TOKEN');
  const base = checkBaseUrl(env.SPLUNK_URL, 'SPLUNK_URL');
  for (const fixture of fixtures) {
    const body = JSON.stringify(toSplunkEvent(fixture, anchor));
    const query = new URLSearchParams({ index: SPLUNK_INDEX, sourcetype: SPLUNK_SOURCETYPE, host: fixture.host });
    await request(`${base}/services/receivers/simple?${query}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      body,
      ca: loadCa(env.SPLUNK_CA_FILE),
      servername: env.SPLUNK_TLS_SERVERNAME || undefined,
    });
  }
  return `REST receiver ${base}`;
}

async function sendElastic(fixtures, anchor, env) {
  const key = env.ELASTIC_LOADER_API_KEY;
  if (!env.ELASTIC_URL || !key) throw new Error('set ELASTIC_URL and ELASTIC_LOADER_API_KEY');
  const base = checkBaseUrl(env.ELASTIC_URL, 'ELASTIC_URL');
  const index = env.ELASTIC_INDEX || 'siemxr-alerts';
  if (index.startsWith('.alerts-')) throw new Error('refusing to write fixtures into an Elastic Security alerts index; set ELASTIC_INDEX to siemxr-alerts for loading');
  const body = `${fixtures.flatMap((fixture) => [
    JSON.stringify({ index: { _index: index, _id: fixture.ref } }),
    JSON.stringify(toElasticDoc(fixture, anchor)),
  ]).join('\n')}\n`;
  const response = await request(`${base}/_bulk?refresh=wait_for`, {
    method: 'POST',
    headers: { authorization: `ApiKey ${key}`, 'content-type': 'application/x-ndjson', 'content-length': Buffer.byteLength(body) },
    body,
    ca: loadCa(env.ELASTIC_CA_FILE),
  });
  const result = JSON.parse(response.body);
  if (result.errors) {
    const first = result.items.find((item) => item.index?.error)?.index.error;
    throw new Error(`bulk errors: ${first?.type}: ${first?.reason}`);
  }
  return `${base}/${index}`;
}

async function main(argv, env) {
  const apply = argv.includes('--apply');
  const allowSyntheticWrite = argv.includes('--allow-synthetic-write');
  const targetIndex = argv.indexOf('--target');
  const target = targetIndex >= 0 ? argv[targetIndex + 1] : 'all';
  if (!['all', 'splunk', 'elastic'].includes(target)) throw new Error('--target must be splunk, elastic, or all');
  const fixtures = loadFixtureFile(path.resolve(ROOT, env.SIEMXR_FIXTURE_FILE || 'fixtures/alerts.json'));
  const anchor = Date.now();
  const wantSplunk = target !== 'elastic' && (env.SPLUNK_URL || env.SPLUNK_HEC_URL);
  const wantElastic = target !== 'splunk' && env.ELASTIC_URL;
  if (!wantSplunk && !wantElastic) throw new Error('no target configured: set SPLUNK_URL / SPLUNK_HEC_URL and/or ELASTIC_URL in .env');

  const hasConfiguredSource = Boolean(env.SPLUNK_URL || env.SPLUNK_HEC_URL || env.ELASTIC_URL || env.WAZUH_URL || env.EDR_LAB_URL);
  const explicitRealOnly = /^(1|true|yes|on)$/i.test(env.SIEMXR_REAL_DATA_ONLY || '');
  const explicitLabMode = /^(0|false|no|off)$/i.test(env.SIEMXR_REAL_DATA_ONLY || '');
  const realDataOnly = explicitRealOnly || (!explicitLabMode && hasConfiguredSource);
  if (apply && realDataOnly && !allowSyntheticWrite) {
    throw new Error('refusing to write synthetic alerts while real sources are configured; use --allow-synthetic-write only for an isolated test index');
  }

  if (!apply) {
    console.log(`Dry run: ${fixtures.length} synthetic alerts, newest ${Math.abs(Math.max(...fixtures.map((f) => f.offsetMinutes)))} min ago.`);
    if (wantSplunk) console.log(`Splunk: index=${SPLUNK_INDEX} sourcetype=${SPLUNK_SOURCETYPE}. First event:\n${JSON.stringify(toSplunkEvent(fixtures[0], anchor), null, 2)}`);
    if (wantElastic) console.log(`Elasticsearch: index ${env.ELASTIC_INDEX || 'siemxr-alerts'}. First document:\n${JSON.stringify(toElasticDoc(fixtures[0], anchor), null, 2)}`);
    console.log('Nothing sent. Add --apply to write them. Real-data mode also requires --allow-synthetic-write.');
    return;
  }
  if (wantSplunk) console.log(`Splunk: ${fixtures.length} events sent via ${await sendSplunk(fixtures, anchor, env)}`);
  if (wantElastic) console.log(`Elasticsearch: ${fixtures.length} documents indexed into ${await sendElastic(fixtures, anchor, env)}`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  main(process.argv.slice(2), process.env).catch((error) => {
    console.error(`load-fixtures: ${error.message}`);
    process.exit(1);
  });
}
