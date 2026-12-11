// Microsoft Sentinel: connector (Entra ID client credentials + Log Analytics query API), the KQL
// hunt files, and "integrations appear only when configured" (tabs, hunts, training examples).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSentinelConnector, mapSentinelRow, sentinelAlertQuery, sentinelEntities, sentinelSeverity, sentinelStatus, tableRows } from '../packages/connectors/sentinel.mjs';
import { parseKqlFile, renderKql, validateHunt } from '../services/gateway/src/hunt-files.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { buildConnectors, createGateway } from '../services/gateway/src/server.mjs';
import { availableTabs, forMode, sourceTab } from '../apps/xr/src/source-filter.js';
import { DEFAULTS, PALETTES, applyPalette, readPrefs, writePrefs } from '../apps/xr/src/prefs.js';
import { createGuide, GUIDE_KEY } from '../apps/xr/src/firstrun.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'a'.repeat(40);
const TENANT = '11111111-2222-3333-4444-555555555555';
const CLIENT = '66666666-7777-8888-9999-000000000000';
const WORKSPACE = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const SECRET = 'SENTINEL_SECRET_MARKER_0123456789';

const ROW = {
  SystemAlertId: 'f0e1d2c3-0000-4000-8000-123456789abc',
  TimeGenerated: '2026-12-06T09:30:00Z',
  AlertName: 'Suspicious PowerShell command line',
  DisplayName: 'Suspicious PowerShell command line on WS-07',
  Description: 'A process ran an encoded PowerShell command.',
  AlertSeverity: 'High',
  Status: 'InProgress',
  ProviderName: 'MDATP',
  ProductName: 'Microsoft Defender for Endpoint',
  Tactics: 'Execution, DefenseEvasion',
  Techniques: '["T1059.001","T1027"]',
  CompromisedEntity: 'ws-07.corp.local',
  Entities: JSON.stringify([
    { $id: '2', Type: 'account', Name: 'jdoe', NTDomain: 'CORP' },
    { $id: '3', Type: 'host', HostName: 'ws-07', DnsDomain: 'corp.local' },
    { $id: '4', Type: 'ip', Address: '203.0.113.50' },
    { $id: '5', Type: 'process', CommandLine: 'powershell -enc AAAA', ImageFile: { $ref: '6' } },
    { $id: '6', Type: 'file', Name: 'powershell.exe', Directory: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0' },
    { $id: '7', Type: 'filehash', Algorithm: 'SHA256', Value: 'a'.repeat(64) },
    { $id: '8', Type: 'url', Url: 'https://evil.example/payload' },
    { $ref: '2' },
  ]),
};

const table = (rows) => {
  const names = Object.keys(rows[0] || ROW);
  return { tables: [{ name: 'PrimaryResult', columns: names.map((name) => ({ name, type: /^\[/.test(String(rows[0]?.[name])) && name !== 'Techniques' ? 'dynamic' : 'string' })), rows: rows.map((row) => names.map((name) => row[name])) }] };
};

/** A stand-in for Entra ID (token) and the Log Analytics query API on one loopback server. */
function fakeAzure(answer = () => [ROW]) {
  return new Promise((resolve) => {
    const requests = [];
    const server = http.createServer(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      res.setHeader('content-type', 'application/json');
      if (req.url === `/${TENANT}/oauth2/v2.0/token`) {
        const form = new URLSearchParams(body);
        if (form.get('client_secret') !== SECRET) { res.writeHead(401); res.end(JSON.stringify({ error: 'invalid_client', error_description: `AADSTS7000215: Invalid client secret ${form.get('client_secret')}` })); return; }
        res.end(JSON.stringify({ token_type: 'Bearer', expires_in: 3599, access_token: 'TOKEN-1' }));
        return;
      }
      if (req.url === `/v1/workspaces/${WORKSPACE}/query` && req.headers.authorization === 'Bearer TOKEN-1') { res.end(JSON.stringify(table(answer(JSON.parse(body))))); return; }
      res.writeHead(403); res.end('{}');
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, requests, url: `http://127.0.0.1:${server.address().port}` }));
  });
}

const settings = (url, extra = {}) => ({ tenantId: TENANT, clientId: CLIENT, clientSecret: SECRET, workspaceId: WORKSPACE, loginUrl: url, apiUrl: url, ...extra });

// ---- Mapping ----------------------------------------------------------------------------------

test('Sentinel alert maps severity, status, ATT&CK and entities; references are skipped', () => {
  const alert = mapSentinelRow(ROW);
  assert.equal(alert.id, `sentinel:${ROW.SystemAlertId}`);
  assert.equal(alert.source, 'sentinel');
  assert.equal(alert.title, 'Suspicious PowerShell command line on WS-07');
  assert.equal(alert.severity, 'high');
  assert.equal(alert.status, 'acknowledged');
  assert.equal(alert.rule, 'Microsoft Defender for Endpoint: Suspicious PowerShell command line');
  assert.deepEqual(alert.techniques, ['T1027', 'T1059.001']);
  assert.match(alert.description, /tactics: Execution, DefenseEvasion/);
  assert.deepEqual(alert.entities, [
    { type: 'user', value: 'CORP\\jdoe' },
    { type: 'host', value: 'ws-07' },
    { type: 'ip', value: '203.0.113.50' },
    { type: 'process', value: 'powershell.exe' },
    { type: 'file', value: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' },
    { type: 'hash', value: 'a'.repeat(64) },
    { type: 'domain', value: 'evil.example' },
  ]);
  assert.deepEqual(['High', 'Medium', 'Low', 'Informational', ''].map(sentinelSeverity), ['high', 'medium', 'low', 'low', 'low']);
  assert.deepEqual(['New', 'InProgress', 'Resolved', 'Dismissed'].map(sentinelStatus), ['open', 'acknowledged', 'closed', 'closed']);
  assert.deepEqual(sentinelEntities('not json'), []);
  assert.deepEqual(tableRows({ tables: [{ columns: [{ name: 'a' }, { name: 'b' }], rows: [[1, 2]] }] }), [{ a: 1, b: 2 }]);
  assert.deepEqual(tableRows({ tables: [{ columns: [{ name: 'hosts', type: 'dynamic' }, { name: 'text', type: 'string' }], rows: [['["a","b"]', '["x"]']] }] }), [{ hosts: ['a', 'b'], text: '["x"]' }], 'dynamic columns are parsed, strings are not');
});

test('Sentinel alert query asks only for the mapped columns, latest state per alert', () => {
  const kql = sentinelAlertQuery({ minSeverity: 'Medium', limit: 50 });
  assert.match(kql, /^SecurityAlert\n/);
  assert.match(kql, /AlertSeverity in \("Medium", "High"\)/);
  assert.match(kql, /summarize arg_max\(TimeGenerated, \*\) by SystemAlertId/);
  assert.match(kql, /take 50$/);
  assert.doesNotMatch(kql, /ExtendedProperties/);
});

// ---- Connector --------------------------------------------------------------------------------

test('Sentinel connector: client-credentials token, cached, then the workspace query', async () => {
  const azure = await fakeAzure();
  try {
    const connector = createSentinelConnector(settings(azure.url));
    const first = await connector.fetchAlerts({ lookbackMinutes: 90, limit: 20 });
    await connector.fetchAlerts({ lookbackMinutes: 90, limit: 20 });
    assert.equal(first.length, 1);
    const tokenCalls = azure.requests.filter((request) => request.url.includes('/oauth2/'));
    assert.equal(tokenCalls.length, 1, 'the token is cached until it nearly expires');
    const form = new URLSearchParams(tokenCalls[0].body);
    assert.equal(form.get('grant_type'), 'client_credentials');
    assert.equal(form.get('client_id'), CLIENT);
    assert.equal(form.get('scope'), `${azure.url}/.default`);
    const query = azure.requests.find((request) => request.url.endsWith('/query'));
    assert.equal(query.headers.authorization, 'Bearer TOKEN-1');
    assert.equal(JSON.parse(query.body).timespan, 'PT90M');
    const described = JSON.stringify(connector.describe());
    assert.doesNotMatch(described, new RegExp(`${SECRET}|${WORKSPACE}`), 'neither the secret nor the full workspace id is shown');
  } finally {
    azure.server.close();
  }
});

test('Sentinel sign-in errors keep the AADSTS code and never the secret', async () => {
  const azure = await fakeAzure();
  try {
    const connector = createSentinelConnector(settings(azure.url, { clientSecret: `${SECRET}-wrong` }));
    await assert.rejects(connector.fetchAlerts({ lookbackMinutes: 60 }), (error) => {
      assert.match(error.message, /AADSTS7000215/);
      assert.doesNotMatch(error.message, new RegExp(SECRET));
      return true;
    });
  } finally {
    azure.server.close();
  }
});

test('Sentinel settings are checked: GUIDs, the secret, severity, HTTPS', () => {
  const ok = settings('https://login.microsoftonline.com');
  assert.throws(() => createSentinelConnector({ ...ok, tenantId: 'contoso' }), /SENTINEL_TENANT_ID/);
  assert.throws(() => createSentinelConnector({ ...ok, workspaceId: '' }), /SENTINEL_WORKSPACE_ID/);
  assert.throws(() => createSentinelConnector({ ...ok, clientSecret: '' }), /SENTINEL_CLIENT_SECRET/);
  assert.throws(() => createSentinelConnector({ ...ok, minSeverity: 'Critical' }), /SENTINEL_MIN_SEVERITY/);
  assert.throws(() => createSentinelConnector({ ...ok, apiUrl: 'http://api.example' }), /SENTINEL_API_URL: plain HTTP/);
  const defaults = createSentinelConnector({ tenantId: TENANT, clientId: CLIENT, clientSecret: SECRET, workspaceId: WORKSPACE }).describe();
  assert.equal(defaults.url, 'https://api.loganalytics.io');
});

test('SENTINEL_WORKSPACE_ID turns the source on, counts as real data, and keeps the secret out of describe()', () => {
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SENTINEL_TENANT_ID: TENANT, SENTINEL_CLIENT_ID: CLIENT, SENTINEL_CLIENT_SECRET: SECRET, SENTINEL_WORKSPACE_ID: WORKSPACE });
  assert.equal(config.realDataOnly, true);
  assert.equal(config.fixtures, false);
  const names = buildConnectors(config).map((connector) => connector.name);
  assert.deepEqual(names, ['examples', 'sentinel']);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN }).sentinel, null, 'off unless configured');
});

// ---- Hunt files -------------------------------------------------------------------------------

test('KQL hunt files: tokens become escaped string literals; outside reads and commands are refused', () => {
  const head = '// id: t\n// title: T\n// indicator: user\n// columns: time Time\n';
  const hunt = validateHunt(parseKqlFile(`${head}SigninLogs | where UserPrincipalName =~ $user$ or Account =~ $user:short$`), 'sentinel');
  assert.equal(renderKql(hunt, 'CORP\\a"b\nc'), 'SigninLogs | where UserPrincipalName =~ "CORP\\\\a\\"b\\nc" or Account =~ "a\\"b\\nc"');
  const standard = '// id: t\n// title: T\n// tactics: execution\n// columns: a A\n';
  assert.throws(() => validateHunt(parseKqlFile(`${standard}externaldata(a:string) ["https://x"]`), 'sentinel'), /outside the workspace/);
  assert.throws(() => validateHunt(parseKqlFile(`${standard}workspace("other").SecurityEvent`), 'sentinel'), /outside the workspace/);
  assert.throws(() => validateHunt(parseKqlFile(`${standard}.set-or-append T <| print 1`), 'sentinel'), /control commands/);
  assert.throws(() => validateHunt(parseKqlFile(`${standard}SecurityEvent | where x == $host$`), 'sentinel'), /needs "indicator: host"/);
  assert.doesNotThrow(() => validateHunt(parseKqlFile(`${standard}SecurityEvent | where Account == "externaldata(x)"`), 'sentinel'), 'words inside strings are not code');
});

// ---- Gateway: only configured integrations appear --------------------------------------------

async function sentinelGateway(t, azure, extra = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-sentinel-'));
  const config = loadConfig({
    SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, SIEMXR_HUNTS_DIR: path.join(dataDir, 'hunts'),
    SENTINEL_TENANT_ID: TENANT, SENTINEL_CLIENT_ID: CLIENT, SENTINEL_CLIENT_SECRET: SECRET, SENTINEL_WORKSPACE_ID: WORKSPACE,
    SENTINEL_LOGIN_URL: azure.url, SENTINEL_API_URL: azure.url, ...extra,
  });
  const lines = [];
  const put = (...args) => lines.push(args.join(' '));
  const gateway = await createGateway(config, { log: { info: put, warn: put, error: put } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'q' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  const call = (method, pathname, body) => fetch(`${base}${pathname}`, { method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body) });
  return { call, lines, config };
}

test('gateway with Sentinel: its alerts, its tab, its hunts; hunts of unconfigured platforms stay hidden', async (t) => {
  const azure = await fakeAzure((body) => (/SecurityAlert/.test(body.query) ? [ROW]
    : [{ src_ip: '198.51.100.7', user: 'jdoe', targets: '["ws-07"]', failures: 9, first: '2026-12-06T08:00:00Z', last: '2026-12-06T09:00:00Z' }]));
  t.after(() => azure.server.close());
  const { call, lines } = await sentinelGateway(t, azure);
  let alerts = [];
  for (let i = 0; i < 50 && !alerts.some((alert) => alert.source === 'sentinel'); i++) {
    alerts = (await (await call('GET', '/api/alerts')).json()).alerts;
    if (!alerts.some((alert) => alert.source === 'sentinel')) await new Promise((resolve) => setTimeout(resolve, 50));
  }
  const sentinel = alerts.find((alert) => alert.source === 'sentinel');
  assert.ok(sentinel, 'the Sentinel alert reaches the headset');
  assert.notEqual(sentinel.entities.find((entity) => entity.type === 'user').value, 'CORP\\jdoe', 'user names are masked');
  const { sources } = await (await call('GET', '/api/sources')).json();
  assert.deepEqual(sources.map((source) => source.name).sort(), ['examples', 'sentinel']);
  assert.deepEqual(availableTabs(sources).map((tab) => tab.id), ['all', 'sentinel'], 'no tab for SIEMs that are not configured, no EXAMPLES in normal mode');
  assert.deepEqual(availableTabs(sources, { training: true }).map((tab) => tab.id), ['all', 'sentinel', 'examples']);

  const info = await (await call('GET', '/api/hunt')).json();
  assert.ok(info.sources.includes('sentinel'));
  const ids = info.standard.map((hunt) => hunt.id);
  assert.ok(ids.includes('soc.failed-logons'));
  assert.ok(!ids.includes('soc.beaconing'), 'a Splunk-only hunt is not offered without Splunk');
  assert.ok(info.standard.every((hunt) => !/is not configured/.test(hunt.reason || '')), 'no hunt is listed only to say its platform is missing');
  const pivots = await (await call('GET', '/api/hunt/pivots?type=ip&value=203.0.113.50')).json();
  assert.ok(!pivots.pivots.some((pivot) => pivot.external), 'reputation lookups without keys are not shown');
  assert.ok(!pivots.pivots.some((pivot) => pivot.id === 'ip.devices'), 'the Wazuh/Splunk-only device pivot is hidden');

  const result = await (await call('POST', '/api/hunt', { id: 'soc.failed-logons' })).json();
  assert.deepEqual(result.sources.map((source) => [source.name, source.ok]), [['sentinel', true]]);
  assert.equal(result.rows.length, 1);
  assert.ok(!JSON.stringify(result.rows).includes('[\\"ws-07'), 'make_set arrays arrive as lists, not JSON text');
  assert.ok(JSON.stringify(result.rows).includes('ws-07'));
  const kql = JSON.parse(azure.requests.filter((request) => request.url.endsWith('/query')).at(-1).body);
  assert.match(kql.query, /let logons = union isfuzzy=true/);
  assert.match(kql.query, /\| take \d+$/);
  assert.equal(kql.timespan, `PT${24 * 60}M`);
  assert.ok(!lines.join('\n').includes(SECRET), 'the client secret never reaches the log');
});

test('/api/me says whether training examples exist; SIEMXR_EXAMPLE_ALERTS=0 leaves none', async (t) => {
  const azure = await fakeAzure();
  t.after(() => azure.server.close());
  const on = await sentinelGateway(t, azure);
  assert.equal((await (await on.call('GET', '/api/me')).json()).features.training, true);
  const off = await sentinelGateway(t, azure, { SIEMXR_EXAMPLE_ALERTS: '0' });
  assert.equal((await (await off.call('GET', '/api/me')).json()).features.training, false);
  const { sources } = await (await off.call('GET', '/api/sources')).json();
  assert.deepEqual(availableTabs(sources, { training: true }).map((tab) => tab.id), ['all', 'sentinel']);
});

// ---- Training mode and preferences (client modules) ------------------------------------------

test('normal mode never shows the example alerts; a stored EXAMPLES tab falls back to ALL', () => {
  const alerts = [{ id: 1, source: 'sentinel' }, { id: 2, source: 'examples' }];
  assert.deepEqual(forMode(alerts, false).map((alert) => alert.id), [1]);
  assert.deepEqual(forMode(alerts, true).map((alert) => alert.id), [1, 2]);
  const sources = [{ name: 'examples' }, { name: 'splunk' }, { name: 'edr-lab' }];
  assert.deepEqual(availableTabs(sources).map((tab) => tab.id), ['all', 'splunk', 'others']);
  assert.equal(sourceTab('examples', availableTabs(sources)), 'all');
  assert.equal(sourceTab('examples', availableTabs(sources, { training: true })), 'examples');
  assert.equal(sourceTab('wazuh', availableTabs(sources)), 'all', 'a tab for a source that is not configured is never chosen');
});

test('preferences: checked values, defaults, palettes', () => {
  const store = new Map();
  const storage = { getItem: (key) => store.get(key) ?? null, setItem: (key, value) => store.set(key, String(value)), removeItem: (key) => store.delete(key) };
  assert.deepEqual(readPrefs(storage), DEFAULTS);
  assert.equal(writePrefs(storage, { mode: 'training', palette: 'colorblind' }).mode, 'training');
  assert.throws(() => writePrefs(storage, { mode: 'god' }), /mode: god/);
  assert.throws(() => writePrefs(storage, { colour: 'red' }), /unknown preference/);
  store.set('siemxr.textScale', '999');
  assert.equal(readPrefs(storage).textScale, '100', 'a tampered value falls back to the default');
  assert.ok(Object.keys(store.keys ? Object.fromEntries(store) : {}).every((key) => key.startsWith('siemxr.')), 'every key is cleared by sign-out (siemxr.*)');
  const colours = { critical: '', high: '', medium: '', low: '' };
  assert.deepEqual(applyPalette(colours, 'colorblind'), PALETTES.colorblind);
  assert.deepEqual(applyPalette(colours, 'nope'), PALETTES.default);
  for (const palette of Object.values(PALETTES)) assert.equal(new Set(Object.values(palette)).size, 4);
});

test('training mode replays the guide even after it was finished', () => {
  const store = new Map([[GUIDE_KEY, 'done']]);
  const storage = { getItem: (key) => store.get(key) ?? null, setItem: (key, value) => store.set(key, value), removeItem: (key) => store.delete(key) };
  const shown = [];
  const guide = createGuide({ storage, show: (text) => shown.push(text) });
  assert.equal(guide.start(), false, 'finished: no guide on a normal start');
  guide.restart();
  assert.equal(guide.active, true);
  assert.equal(store.has(GUIDE_KEY), false);
  assert.equal(shown.length, 1);
});

test('sentinel entities resolve $id/$ref references', () => {
  // ImageFile points to a file written later in the array.
  const forward = sentinelEntities(JSON.stringify([
    { $id: '2', Type: 'process', CommandLine: 'powershell -enc AAAA', ImageFile: { $ref: '3' } },
    { $id: '3', Type: 'file', Name: 'powershell.exe' },
  ]));
  assert.deepEqual(forward.find((one) => one.type === 'process'), { type: 'process', value: 'powershell.exe' });
  // The file is written inside the process; the array holds only a bare reference to it.
  const nested = sentinelEntities(JSON.stringify([
    { $id: '2', Type: 'process', ImageFile: { $id: '3', Type: 'file', Name: 'x.exe', Directory: 'C:\\Temp' } },
    { $ref: '3' },
    { $ref: '99' },
  ]));
  assert.deepEqual(nested, [{ type: 'process', value: 'x.exe' }, { type: 'file', value: 'C:\\Temp\\x.exe' }]);
});
