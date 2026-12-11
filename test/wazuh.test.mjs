// Wazuh connector (reads the Wazuh indexer) and the real-data-only configuration.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createWazuhConnector, mapWazuhHit, wazuhSeverity } from '../packages/connectors/wazuh.mjs';
import { loadConfig, REAL_ELASTIC_INDEX } from '../services/gateway/src/config.mjs';

const ADMIN = 'a'.repeat(40);

function fakeServer(handler) {
  return new Promise((resolve) => {
    const requests = [];
    const server = http.createServer(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      handler(req, res, body);
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, requests, url: `http://127.0.0.1:${server.address().port}` }));
  });
}

// The shape Wazuh 4.x stores in wazuh-alerts-4.x-*.
const HIT = {
  _index: 'wazuh-alerts-4.x-2026.12.04',
  _id: 'abc123',
  _source: {
    '@timestamp': '2026-12-04T10:15:00.000Z',
    timestamp: '2026-12-04T10:15:00.000+0000',
    id: '1733307300.4242',
    rule: { id: '5712', level: 10, description: 'sshd: brute force trying to get access to the system.', groups: ['syslog', 'sshd', 'authentication_failures'], mitre: { id: ['T1110'] } },
    agent: { id: '003', name: 'web-01' },
    data: { srcip: '203.0.113.9', dstuser: 'root' },
  },
};

test('Wazuh alert maps rule, level, MITRE and entities; no raw log', () => {
  const alert = mapWazuhHit(HIT);
  assert.equal(alert.source, 'wazuh');
  assert.equal(alert.id, 'wazuh:wazuh-alerts-4.x-2026.12.04/1733307300.4242');
  assert.equal(alert.title, 'sshd: brute force trying to get access to the system.');
  assert.equal(alert.severity, 'high');
  assert.equal(alert.riskScore, 67);
  assert.equal(alert.rule, 'Wazuh rule 5712');
  assert.deepEqual(alert.techniques, ['T1110']);
  assert.equal(alert.time, '2026-12-04T10:15:00.000Z');
  assert.deepEqual(alert.entities, [{ type: 'user', value: 'root' }, { type: 'host', value: 'web-01' }, { type: 'ip', value: '203.0.113.9' }]);
  assert.match(alert.description, /Rule 5712, level 10; groups: syslog, sshd/);
});

test('Wazuh levels map onto four severities', () => {
  assert.deepEqual([3, 5, 7, 8, 11, 12, 15].map(wazuhSeverity), ['low', 'medium', 'medium', 'high', 'high', 'critical', 'critical']);
});

test('Wazuh connector: indexer _search with basic auth, lookback and minimum level', async () => {
  const fake = await fakeServer((req, res) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ hits: { hits: [HIT] } })); });
  try {
    const connector = createWazuhConnector({ url: fake.url, username: 'siemxr-ro', password: 'pw', minLevel: '7' });
    const alerts = await connector.fetchAlerts({ lookbackMinutes: 60, limit: 50 });
    const request = fake.requests[0];
    assert.equal(request.method, 'POST');
    assert.equal(request.url, '/wazuh-alerts-*/_search?ignore_unavailable=true');
    assert.equal(request.headers.authorization, `Basic ${Buffer.from('siemxr-ro:pw').toString('base64')}`);
    const body = JSON.parse(request.body);
    assert.equal(body.size, 50);
    assert.deepEqual(body.query.bool.filter, [{ range: { '@timestamp': { gte: 'now-60m' } } }, { range: { 'rule.level': { gte: 7 } } }]);
    assert.ok(!body._source.includes('full_log'), 'the raw log is never requested');
    assert.equal(alerts.length, 1);
    assert.deepEqual(connector.describe(), { name: 'wazuh', url: fake.url, index: 'wazuh-alerts-*', minLevel: 7 });
    assert.doesNotMatch(JSON.stringify(connector.describe()), /pw/);
  } finally {
    fake.server.close();
  }
});

test('Wazuh connector refuses missing credentials, bad levels and plain HTTP to a remote host', () => {
  assert.throws(() => createWazuhConnector({ url: 'https://w.test:9200' }), /WAZUH_USERNAME and WAZUH_PASSWORD/);
  assert.throws(() => createWazuhConnector({ url: 'https://w.test:9200', username: 'u', password: 'p', minLevel: '16' }), /WAZUH_MIN_LEVEL/);
  assert.throws(() => createWazuhConnector({ url: 'http://w.test:9200', username: 'u', password: 'p' }));
});

test('real data only: on with a real source, no fixtures, real defaults', () => {
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089', ELASTIC_URL: 'https://e.test:9200', WAZUH_URL: 'https://w.test:9200' });
  assert.equal(config.realDataOnly, true);
  assert.equal(config.fixtures, false);
  assert.equal(config.hunt.fixtures, false);
  assert.equal(config.splunk.alertSource, 'triggered', 'without a search of its own, Splunk reads fired alerts');
  assert.equal(config.elastic.index, REAL_ELASTIC_INDEX);
  assert.deepEqual(config.hunt.splunk, { processes: '', logons: '', connections: '' }, 'lab hunt searches stay off');
  assert.equal(config.wazuh.url, 'https://w.test:9200');
  const legacySearch = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089', SPLUNK_SEARCH: 'search index=siemxr sourcetype="siemxr:alert"' });
  assert.equal(legacySearch.splunk.alertSource, 'triggered', 'a leftover lab SPL does not replace Triggered Alerts');
  const own = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089', SPLUNK_ALERT_SOURCE: 'search', SPLUNK_SEARCH: 'search index=notable | head 500' });
  assert.equal(own.splunk.alertSource, 'search');
});

test('real data only: refuses every synthetic source', () => {
  const base = { SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089' };
  assert.throws(() => loadConfig({ ...base, SIEMXR_FIXTURES: 'true' }), /synthetic fixtures must be off/);
  assert.throws(() => loadConfig({ ...base, SIEMXR_HUNT_FIXTURES: 'true' }), /synthetic hunt telemetry/);
  assert.throws(() => loadConfig({ ...base, SPLUNK_ALERT_SOURCE: 'search' }), /needs SPLUNK_SEARCH/);
  assert.throws(() => loadConfig({ ...base, SPLUNK_ALERT_SOURCE: 'search', SPLUNK_SEARCH: 'search index=siemxr sourcetype="siemxr:alert"' }), /synthetic lab index/);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, ELASTIC_URL: 'https://e.test:9200', ELASTIC_INDEX: 'siemxr-alerts' }), /synthetic fixture index/);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_REAL_DATA_ONLY: 'true' }), /configure a real source/);
  // A lab can still opt out explicitly.
  assert.equal(loadConfig({ ...base, SIEMXR_REAL_DATA_ONLY: 'false', SIEMXR_FIXTURES: 'true' }).fixtures, true);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN }).realDataOnly, false, 'no source configured: the demo stays available');
});
