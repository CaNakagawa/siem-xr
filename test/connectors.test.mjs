// Connectors against local fake servers that answer like Splunk's export endpoint and
// Elasticsearch's _search, fed with the same synthetic alerts load-fixtures.mjs writes.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSplunkConnector, mapSplunkRow, parseExport, parseFiredAlerts, parseJobResults, splunkAuthorization, withResultEntities } from '../packages/connectors/splunk.mjs';
import { createElasticConnector, mapElasticHit } from '../packages/connectors/elastic.mjs';
import { mapEdrFinding } from '../packages/connectors/edr-lab.mjs';
import { fixtureToAlert, loadFixtureFile } from '../packages/connectors/fixtures.mjs';
import { checkBaseUrl } from '../packages/connectors/lib/http.mjs';
import { toElasticDoc, toSplunkEvent } from '../scripts/load-fixtures.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixtures = loadFixtureFile(path.join(ROOT, 'fixtures/alerts.json'));
const anchor = Date.parse('2026-11-22T12:00:00Z');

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

// What `| spath` makes of a flat JSON event: arrays become name{} fields.
function splunkRow(fixture) {
  const event = toSplunkEvent(fixture, anchor);
  const row = { _time: event.time, host: fixture.host };
  for (const [key, value] of Object.entries(event)) {
    if (key === 'time') continue;
    if (Array.isArray(value)) row[`${key}{}`] = value.length === 1 ? value[0] : value;
    else row[key] = String(value);
  }
  return row;
}

// Evidence is off by default in the SIEM connectors (opt-in), while the fixtures carry it.
const comparable = (alert) => ({ ...alert, id: undefined, source: undefined, sourceRef: undefined, evidence: undefined });

test('Splunk connector: export request, token, and mapping', async () => {
  const fake = await fakeServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    for (const fixture of fixtures) res.write(`${JSON.stringify({ preview: false, result: splunkRow(fixture) })}\n`);
    res.end(`${JSON.stringify({ preview: false, lastrow: true })}\n`);
  });
  try {
    const connector = createSplunkConnector({ url: fake.url, token: 'splunk-test-token' });
    const alerts = await connector.fetchAlerts({ lookbackMinutes: 60 });
    const [request] = fake.requests;
    assert.equal(request.url, '/services/search/v2/jobs/export');
    assert.equal(request.headers.authorization, 'Bearer splunk-test-token');
    const form = new URLSearchParams(request.body);
    assert.match(form.get('search'), /^search index=siemxr/);
    assert.equal(form.get('earliest_time'), '-60m');
    assert.equal(form.get('output_mode'), 'json');
    assert.equal(alerts.length, fixtures.length);
    const expected = fixtures.map((fixture) => fixtureToAlert(fixture, anchor));
    alerts.forEach((alert, i) => assert.deepEqual(comparable(alert), comparable(expected[i]), fixtures[i].ref));
    assert.equal(alerts[0].id, 'splunk:fx-001');
  } finally {
    fake.server.close();
  }
});

test('Splunk connector: fired-alert mode reads retained Triggered Alerts and maps metadata', async () => {
  const triggerTime = Math.floor(Date.now() / 1000);
  const oldTriggerTime = triggerTime - (2 * 60 * 60);
  const fake = await fakeServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ entry: [{
      name: 'scheduler__admin__search__Windows_Process_Start_at_1733400000',
      content: {
        savedsearch_name: 'Windows Process Start',
        severity: '4',
        alert_type: 'historical',
        trigger_time: String(triggerTime),
        triggered_alerts: '2',
        sid: 'scheduler_admin_search_windows_process_start_1733400000',
      },
    }, {
      name: 'scheduler__admin__search__Expired_Test_at_1733390000',
      content: { savedsearch_name: 'Expired Test', severity: '2', trigger_time: String(oldTriggerTime) },
    }] }));
  });
  try {
    const connector = createSplunkConnector({ url: fake.url, token: 'splunk-test-token', alertSource: 'triggered' });
    const alerts = await connector.fetchAlerts({ lookbackMinutes: 60, limit: 100 });
    const request = fake.requests[0];
    assert.equal(request.method, 'GET');
    assert.equal(request.url, '/servicesNS/-/-/alerts/fired_alerts/-?output_mode=json&count=100&sort_key=trigger_time&sort_dir=desc&sort_mode=num');
    assert.equal(request.headers.authorization, 'Bearer splunk-test-token');
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].title, 'Windows Process Start');
    assert.equal(alerts[0].severity, 'high');
    assert.equal(alerts[0].rule, 'Windows Process Start');
    assert.equal(alerts[0].time, new Date(triggerTime * 1000).toISOString());
    assert.equal(alerts[0].status, 'open');
    assert.match(alerts[0].id, /^splunk:/);
    assert.equal(alerts[0].sourceRef, 'scheduler__admin__search__Windows_Process_Start_at_1733400000');
    assert.equal(connector.describe().alertSource, 'triggered');
  } finally {
    fake.server.close();
  }
});

test('Splunk fired-alert mode: indicators come from the alert job results, cached per job', async () => {
  const triggerTime = Math.floor(Date.now() / 1000);
  const sid = 'rt_scheduler__admin__search__RMD5abc_at_1796399484_918.0';
  const fake = await fakeServer((req, res) => {
    res.writeHead(req.url.includes('/results') ? (req.url.includes('expired') ? 404 : 200) : 200, { 'content-type': 'application/json' });
    if (req.url.includes('/results')) {
      res.end(req.url.includes('expired') ? '{"messages":[{"type":"FATAL","text":"Unknown sid."}]}' : JSON.stringify({ results: [
        { _time: '2026-12-04T16:51:38.648+01:00', host: 'DESKTOP-01', User: 'DESKTOP-01\\lab', Image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', ParentImage: 'C:\\Windows\\explorer.exe', CommandLine: 'powershell -enc ...', SourceIp: '10.0.0.5', DestinationIp: '127.0.0.1', Hashes: 'MD5=00,SHA256=' + 'a'.repeat(64) },
        { host: 'DESKTOP-01', User: 'DESKTOP-01\\lab', Image: 'C:\\Windows\\System32\\cmd.exe' },
      ] }));
      return;
    }
    res.end(JSON.stringify({ entry: [
      { name: `${sid}_1796399502`, content: { savedsearch_name: 'Suspicious PowerShell', severity: '5', trigger_time: String(triggerTime), sid } },
      { name: 'expired_1', content: { savedsearch_name: 'Old job', severity: '3', trigger_time: String(triggerTime - 5), sid: 'expired_job' } },
    ] }));
  });
  try {
    const connector = createSplunkConnector({ url: fake.url, token: 'splunk-test-token', alertSource: 'triggered' });
    const alerts = await connector.fetchAlerts({ lookbackMinutes: 60 });
    const results = fake.requests.filter((r) => r.url.includes('/results'));
    assert.ok(results.every((r) => r.method === 'GET' && r.headers.authorization === 'Bearer splunk-test-token'));
    assert.ok(results.some((r) => r.url === `/services/search/jobs/${encodeURIComponent(sid)}/results?output_mode=json&count=25`));
    const [ps, old] = alerts;
    assert.equal(ps.severity, 'critical');
    const by = (type) => ps.entities.filter((e) => e.type === type).map((e) => e.value);
    assert.deepEqual(by('host'), ['DESKTOP-01']);
    assert.deepEqual(by('user'), ['DESKTOP-01\\lab']);
    assert.deepEqual(by('process'), ['C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'C:\\Windows\\explorer.exe', 'C:\\Windows\\System32\\cmd.exe'], 'process and parent from every row');
    assert.deepEqual(by('ip'), ['10.0.0.5'], 'loopback is not an indicator');
    assert.deepEqual(by('hash'), ['a'.repeat(64)]);
    assert.ok(!JSON.stringify(ps).includes('-enc'), 'the command line is not copied into the alert');
    assert.equal(old.title, 'Old job');
    assert.deepEqual(old.entities, [], 'an expired job leaves the alert without indicators');
    await connector.fetchAlerts({ lookbackMinutes: 60 });
    assert.equal(fake.requests.filter((r) => r.url.includes('/results')).length, results.length, 'results are read once per job, including an expired one');
  } finally {
    fake.server.close();
  }
});

test('Splunk job results: parsing and the entity cap', () => {
  assert.deepEqual(parseJobResults('not json'), []);
  assert.deepEqual(parseJobResults('{"results":[{"host":"a"},null]}'), [{ host: 'a' }]);
  const rows = Array.from({ length: 60 }, (_, i) => ({ host: `h${i}` }));
  assert.equal(withResultEntities({ sid: 's' }, rows).result_entities.length, 40);
});

test('Splunk search mode: a generic name or sid field is not used as the alert reference', () => {
  const row = { title: 'Process seen', host: 'ws-01', _time: '2026-12-04T10:00:00Z', name: 'svchost.exe', sid: 'search_1' };
  const other = { ...row, title: 'Other process', host: 'ws-02' };
  assert.notEqual(mapSplunkRow(row).sourceRef, 'svchost.exe');
  assert.notEqual(mapSplunkRow(row).sourceRef, mapSplunkRow(other).sourceRef);
});

test('Splunk numeric alert severity preserves the Splunk 1-to-5 scale', () => {
  const expected = ['low', 'low', 'medium', 'high', 'critical'];
  for (let severity = 1; severity <= 5; severity += 1) {
    assert.equal(mapSplunkRow({ title: 'severity mapping', severity: String(severity) }).severity, expected[severity - 1]);
  }
});

test('XR example feed is capped and separated from SIEM sources', async () => {
  const { createFixtureConnector } = await import('../packages/connectors/fixtures.mjs');
  const connector = createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json'), limit: 3, source: 'examples' });
  const alerts = await connector.fetchAlerts();
  assert.equal(connector.describe().count, 3);
  assert.ok(alerts.every((alert) => alert.source === 'examples'));
  assert.ok(alerts.every((alert) => alert.id.startsWith('examples:')));
});

test('Splunk fired-alert parser rejects malformed payloads and ignores non-entry content', () => {
  assert.deepEqual(parseFiredAlerts('{"entry":[{"name":"one","content":{"savedsearch_name":"Rule"}},{"name":"two"}]}'), [
    { fired_alert_id: 'one', name: 'one', savedsearch_name: 'Rule', title: 'Rule' },
  ]);
  assert.throws(() => parseFiredAlerts('not json'), /not valid JSON/);
});

test('Splunk connector: a read-only user and password instead of a token', async () => {
  const fake = await fakeServer((req, res) => res.end(`${JSON.stringify({ preview: false, lastrow: true })}\n`));
  try {
    const connector = createSplunkConnector({ url: fake.url, username: 'siemxr', password: 'pä:ss word' });
    assert.deepEqual(await connector.fetchAlerts({ lookbackMinutes: 5 }), []);
    const header = fake.requests[0].headers.authorization;
    assert.match(header, /^Basic /);
    assert.equal(Buffer.from(header.slice(6), 'base64').toString('utf8'), 'siemxr:pä:ss word');
    assert.doesNotMatch(JSON.stringify(connector.describe()), /ss word/, 'the password is never described');
  } finally {
    fake.server.close();
  }
  assert.equal(splunkAuthorization({ token: 't', username: 'u', password: 'p' }), 'Bearer t', 'a token wins');
  assert.throws(() => splunkAuthorization({ username: 'u' }), /SPLUNK_PASSWORD/);
  assert.throws(() => splunkAuthorization({ username: 'a:b', password: 'p' }), /must not contain/);
  assert.throws(() => createSplunkConnector({ url: 'http://127.0.0.1:1' }), /SPLUNK_TOKEN, or SPLUNK_USERNAME/);
});

test('Splunk connector: search errors without results are reported', async () => {
  const fake = await fakeServer((req, res) => {
    res.end(`${JSON.stringify({ messages: [{ type: 'FATAL', text: 'Unknown search command' }] })}\n`);
  });
  try {
    const connector = createSplunkConnector({ url: fake.url, token: 't', search: '| bogus' });
    await assert.rejects(connector.fetchAlerts({ lookbackMinutes: 5 }), /Unknown search command/);
    assert.equal(new URLSearchParams(fake.requests[0].body).get('search'), '| bogus');
  } finally {
    fake.server.close();
  }
});

test('Splunk export parser skips previews and bad lines', () => {
  const { rows } = parseExport('{"preview":true,"result":{"a":1}}\nnot json\n{"preview":false,"result":{"a":2}}\n');
  assert.deepEqual(rows, [{ a: 2 }]);
});

test('Elasticsearch connector: search request, API key, and mapping', async () => {
  const fake = await fakeServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ hits: { hits: fixtures.map((fixture) => ({ _index: 'siemxr-alerts', _id: fixture.ref, _source: toElasticDoc(fixture, anchor) })) } }));
  });
  try {
    const connector = createElasticConnector({ url: fake.url, apiKey: 'elastic-test-key' });
    const alerts = await connector.fetchAlerts({ lookbackMinutes: 30 });
    const [request] = fake.requests;
    assert.equal(request.url, '/siemxr-alerts/_search?ignore_unavailable=true');
    assert.equal(request.headers.authorization, 'ApiKey elastic-test-key');
    const body = JSON.parse(request.body);
    assert.equal(body.query.bool.filter[0].range['@timestamp'].gte, 'now-30m');
    assert.ok(Array.isArray(body._source) && body._source.includes('host.name'));
    const expected = fixtures.map((fixture) => fixtureToAlert(fixture, anchor));
    alerts.forEach((alert, i) => assert.deepEqual(comparable(alert), comparable(expected[i]), fixtures[i].ref));
    assert.equal(alerts[0].id, 'elastic:siemxr-alerts/fx-001');
  } finally {
    fake.server.close();
  }
});

test('Elastic Security detection alert with dotted keys maps', () => {
  const alert = mapElasticHit({
    _index: '.internal.alerts-security.alerts-default-000001',
    _id: 'abc',
    _source: {
      '@timestamp': '2026-11-22T10:00:00.000Z',
      'kibana.alert.uuid': 'u-1',
      'kibana.alert.rule.name': 'Suspicious PowerShell',
      'kibana.alert.severity': 'high',
      'kibana.alert.risk_score': 73,
      'kibana.alert.workflow_status': 'in-progress',
      'kibana.alert.reason': 'process event on WS-1',
      'kibana.alert.rule.threat': [{ technique: [{ id: 'T1059', subtechnique: [{ id: 'T1059.001' }] }] }],
      host: { name: 'WS-1' },
      'user.name': 'bob',
      'source.ip': '192.0.2.10',
    },
  });
  assert.equal(alert.title, 'Suspicious PowerShell');
  assert.equal(alert.severity, 'high');
  assert.equal(alert.status, 'acknowledged');
  assert.deepEqual(alert.techniques, ['T1059', 'T1059.001']);
  assert.deepEqual(alert.entities.map((e) => `${e.type}=${e.value}`), ['user=bob', 'host=WS-1', 'ip=192.0.2.10']);
});

test('EDR lab finding maps', () => {
  const alert = mapEdrFinding({
    id: 'f-1', endpointName: 'lab-01', kind: 'indicator', indicatorType: 'domain', indicatorValue: 'bad.test',
    queryName: 'bad.test', severity: 'high', status: 'investigating', lastSeen: '2026-11-22T10:00:00Z', explanation: 'match',
  });
  assert.equal(alert.id, 'edr-lab:f-1');
  assert.equal(alert.status, 'acknowledged');
  assert.deepEqual(alert.entities, [{ type: 'host', value: 'lab-01' }, { type: 'domain', value: 'bad.test' }]);
});

test('connector URLs: plain HTTP only to loopback, no credentials in URL', () => {
  assert.equal(checkBaseUrl('http://127.0.0.1:8089/', 'X'), 'http://127.0.0.1:8089');
  assert.throws(() => checkBaseUrl('http://splunk.example.test:8089', 'X'), /loopback/);
  assert.throws(() => checkBaseUrl('https://admin:pw@splunk.example.test', 'X'), /credentials/);
  assert.throws(() => createElasticConnector({ url: 'https://e.test', apiKey: 'k', index: '../_cluster' }), /unexpected/);
});
