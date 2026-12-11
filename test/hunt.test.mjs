// Hunting and the hunt shell on loopback: validation, scopes, fixture hunts through the API,
// masking, external lookups refused without keys, audit, and the shell's opt-in and grant.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { huntValue, validIndicator, isPrivateIp, isPublicDomain, pivotsFor, present } from '../services/gateway/src/hunt.mjs';
import { shellInput } from '../services/gateway/src/shell.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'b'.repeat(40);

async function start(t, env = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-hunt-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { warn() {}, error() {} } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const pair = async (desktop = false) => {
    const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'q', desktop, shell: desktop }) })).json();
    const response = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
    return response.headers.get('set-cookie').split(';')[0];
  };
  const call = (cookie, method, pathname, body) => fetch(`${base}${pathname}`, {
    method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body),
  });
  return { base, pair, call, dataDir };
}

test('indicators are validated strictly, and scopes keep internal values internal', () => {
  assert.ok(validIndicator('ip', '10.20.0.15') && validIndicator('ip', '2001:db8::1'));
  assert.equal(huntValue('process', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'), 'powershell.exe', 'a full process path hunts by name');
  assert.equal(huntValue('process', '/usr/bin/curl'), 'curl');
  assert.equal(huntValue('file', 'C:\\a\\b.txt'), 'C:\\a\\b.txt', 'files keep their path');
  assert.ok(validIndicator('process', huntValue('process', 'C:\\Windows\\System32\\cmd.exe')));
  assert.ok(!validIndicator('ip', '10.20.0.256') && !validIndicator('ip', '1.2.3.4" | delete'));
  assert.ok(validIndicator('process', 'powershell.exe') && !validIndicator('process', 'a|b'));
  assert.ok(validIndicator('user', 'CORP\\svc-backup') && validIndicator('user', 'an***#4617@example.test'));
  assert.ok(!validIndicator('host', 'WS-FIN-07"; drop') && !validIndicator('nope', 'x'));
  assert.ok(isPrivateIp('10.1.2.3') && isPrivateIp('172.20.0.1') && isPrivateIp('192.168.1.1') && isPrivateIp('fd00::1')); // package-scan: allow (generic private ranges)
  assert.ok(!isPrivateIp('203.0.113.45') && !isPrivateIp('172.32.0.1'));
  assert.ok(!isPublicDomain('cdn-update.example.test') && !isPublicDomain('dc01.corp') && isPublicDomain('github.com'));
  const internal = pivotsFor('ip', '10.20.0.15', {}).map((p) => p.id);
  assert.ok(internal.includes('ip.devices') && !internal.includes('ip.abuseipdb'));
  const external = pivotsFor('ip', '203.0.113.45', { abuseipdb: 'k' });
  assert.ok(!external.some((p) => p.id === 'ip.devices'));
  assert.equal(external.find((p) => p.id === 'ip.abuseipdb').available, true);
  assert.ok(!external.some((p) => p.id === 'ip.virustotal'), 'external lookups without a key are not offered');
});

test('result rows carry their indicators, mask users, and skip lists', () => {
  const rows = present([{ key: 'host', label: 'Host', type: 'host' }, { key: 'user', label: 'User', type: 'user' }, { key: 'hosts', label: 'Hosts', type: 'host' }],
    [{ host: 'WS-1', user: 'ana', hosts: 'A, B' }], (value) => `masked(${value})`);
  assert.deepEqual(rows[0].cells, ['WS-1', 'masked(ana)', 'A, B']);
  assert.deepEqual(rows[0].entities, [{ type: 'host', value: 'WS-1' }, { type: 'user', value: 'masked(ana)' }]);
});

test('hunts run through the gateway on fixture telemetry, audited, read-only', async (t) => {
  const { pair, call, dataDir } = await start(t);
  const cookie = await pair();
  const info = await (await call(cookie, 'GET', '/api/hunt')).json();
  assert.deepEqual(info.sources, ['fixtures']);
  assert.ok(info.standard.length >= 10);

  const tree = await (await call(cookie, 'POST', '/api/hunt', { id: 'process.tree', type: 'process', value: 'powershell.exe' })).json();
  assert.equal(tree.tree, true);
  const names = tree.rows.map((row) => row.cells[0]);
  assert.ok(names.indexOf('WINWORD.EXE') < names.indexOf('powershell.exe') && names.includes('rundll32.exe'), 'parent above, children below');
  assert.ok(tree.rows.every((row) => !row.cells.includes('ana.lima@example.test')), 'user names are masked');

  const devices = await (await call(cookie, 'POST', '/api/hunt', { id: 'ip.devices', type: 'ip', value: '10.20.0.15' })).json();
  assert.ok(devices.rows.some((row) => row.cells[0] === 'SRV-FILE-01' && row.cells[2].includes('File server')));

  const failed = await (await call(cookie, 'POST', '/api/hunt', { id: 'soc.failed-logons' })).json();
  assert.equal(failed.rows[0].cells[0], '10.20.4.37');
  const beacon = await (await call(cookie, 'POST', '/api/hunt', { id: 'soc.beaconing' })).json();
  assert.equal(beacon.rows[0].cells[1], '203.0.113.45');

  // A masked user from a result can be hunted (the gateway maps it back).
  const maskedUser = tree.rows.find((row) => row.entities.some((e) => e.type === 'user')).entities.find((e) => e.type === 'user').value;
  const logons = await call(cookie, 'POST', '/api/hunt', { id: 'user.processes', type: 'user', value: maskedUser });
  assert.equal(logons.status, 200);
  const logonBody = await logons.json();
  assert.ok(logonBody.rows.length > 3);
  // SEC-PRIV-002 (0.9.7): the searches that carry the real name stay on the gateway, and a typed
  // real name is refused, so a headset cannot confirm who is behind a masked user.
  assert.deepEqual(logonBody.queries, []);
  assert.equal(logonBody.queriesHidden, true);
  assert.doesNotMatch(JSON.stringify(logonBody), /ana\.lima/);
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'user.processes', type: 'user', value: 'ana.lima@example.test' })).status, 400);

  // Refusals: unknown hunt, bad indicator, internal-only hunt on a public address, missing key.
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'rm -rf', type: 'ip', value: '10.0.0.1' })).status, 400);
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'ip.connections', type: 'ip', value: '10.0.0.1 OR 1=1' })).status, 400);
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'ip.devices', type: 'ip', value: '203.0.113.45' })).status, 400);
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'ip.abuseipdb', type: 'ip', value: '203.0.113.45' })).status, 409);
  assert.equal((await call(cookie, 'POST', '/api/hunt', { id: 'alerts', type: 'host', value: 'WS-FIN-07' })).status, 200);
  // Without the same-origin header a hunt is refused.
  assert.notEqual((await fetch(`${(await call(cookie, 'GET', '/api/hunt')).url.replace('/api/hunt', '')}/api/hunt`, { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: '{"id":"soc.beaconing"}' })).status, 200);

  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"hunt":"process\.tree"/);
  assert.doesNotMatch(audit, /ana\.lima/);
});

test('the shell is off by default and needs host access', async (t) => {
  assert.equal(shellInput({ data: 'ls\r' }), 'ls\r');
  assert.throws(() => shellInput({ data: 'a\0b' }), /Unsupported/);
  assert.throws(() => shellInput({ data: 'x'.repeat(600) }), /Unsupported/);
  const { pair, call, base } = await start(t);
  const plain = await pair(false);
  assert.equal((await call(plain, 'POST', '/api/shell', {})).status, 403);
  // Remote desktop alone is not shell access (0.9.7): the two grants are separate.
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'rdp-only', desktop: true }) })).json();
  const rdpOnly = (await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) })).headers.get('set-cookie').split(';')[0];
  assert.deepEqual(await (await call(rdpOnly, 'GET', '/api/shell')).json(), { allowed: false, ready: false });
  assert.equal((await call(rdpOnly, 'POST', '/api/shell', {})).status, 403);
  const host = await pair(true);
  const info = await (await call(host, 'GET', '/api/shell')).json();
  assert.deepEqual(info, { allowed: true, ready: false });
  assert.equal((await call(host, 'POST', '/api/shell', {})).status, 503);
});

test('an enabled shell runs the preconfigured startup file, without the gateway environment', { skip: process.platform !== 'linux' }, async (t) => {
  const { pair, call } = await start(t, { SIEMXR_SHELL: '1' });
  const cookie = await pair(true);
  const opened = await call(cookie, 'POST', '/api/shell', {});
  assert.equal(opened.status, 201);
  const { id } = await opened.json();
  await call(cookie, 'POST', `/api/shell/${id}/input`, { data: 'echo "token:${SIEMXR_ADMIN_TOKEN:-none}"; type -t ip-info\r' });
  let text = '';
  for (let i = 0; i < 40 && !/token:none[\s\S]*function/.test(text); i++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    text = (await (await call(cookie, 'GET', `/api/shell/${id}/output?after=0`)).json()).text;
  }
  assert.match(text, /SIEM XR hunt shell/);
  assert.match(text, /token:none/, 'the gateway admin token is not in the shell environment');
  assert.match(text, /function/, 'hunting helpers are defined');
  assert.equal((await call(cookie, 'POST', `/api/shell/${id}/close`, {})).status, 200);
});

test('EDR lab overview maps onto hunt records (process, network, DNS, agents)', async () => {
  const { edrLabRecords, edrLabBackend } = await import('../services/gateway/src/hunt.mjs');
  const now = new Date().toISOString();
  const overview = {
    agents: [{ name: 'LAB-WIN-01', platform: 'win32', version: '0.2.0', lastSeen: now, status: 'online' }],
    recentEvents: [
      { type: 'process_observed', observedAt: now, endpointName: 'LAB-WIN-01', imageName: 'powershell.exe', pid: 42, sha256: 'a'.repeat(64) },
      { type: 'network_connection', observedAt: now, endpointName: 'LAB-WIN-01', remoteAddress: '203.0.113.9', remotePort: 443, imageName: 'powershell.exe' },
      { type: 'dns_observed', observedAt: now, endpointName: 'LAB-WIN-01', queryName: 'qa.example.test' },
      { type: 'heartbeat', observedAt: now, endpointName: 'LAB-WIN-01' },
    ],
  };
  const records = edrLabRecords(overview);
  assert.equal(records.processes[0].process, 'powershell.exe');
  assert.equal(records.connections.length, 2);
  assert.equal(records.devices[0].host, 'LAB-WIN-01');
  let calls = 0;
  const backend = edrLabBackend({}, { requestJson: async () => { calls += 1; return overview; } });
  const byHost = await backend.fetch('processes', { host: 'LAB-WIN-01' }, { hours: 1, limit: 10 });
  assert.equal(byHost.rows.length, 1);
  await backend.fetch('connections', { destIp: '203.0.113.9' }, { hours: 1, limit: 10 });
  assert.equal(calls, 1, 'one overview request per 15 s');
  assert.deepEqual(edrLabRecords(null), { processes: [], connections: [], devices: [] });
});

test('Splunk hunts: helios-style rows (dvc, dest_host, proxy domain) and password login', async () => {
  const { splunkBackend } = await import('../services/gateway/src/hunt.mjs');
  const http = await import('node:http');
  const seen = [];
  const rows = {
    processes: { _time: '2026-10-28T00:28:57Z', host: 'vm-splunk01', dvc: 'WS-0494', user: 'svc_hlprdesk', process_name: 'svc_update.exe', parent_process: 'svchost.exe', command_line: 'svc_update.exe --superfast' },
    logons: { _time: '2026-10-27T20:09:00Z', host: 'vm-splunk01', dvc: 'DC-01', dest_host: 'JUMP-01', user: 'adm.sbrandt', src_ip: '10.99.0.77', action: 'success', logon_type: 'remote_interactive' },
    connections: { _time: '2026-10-27T23:57:25Z', host: 'vm-splunk01', dvc: 'PROXY-01', src_ip: '10.20.1.11', domain: 'vault-sync.example', bytes_out: '2490' },
  };
  const server = http.createServer(async (req, res) => {
    let body = ''; for await (const chunk of req) body += chunk;
    const search = new URLSearchParams(body).get('search');
    seen.push({ search, authorization: req.headers.authorization });
    const dataset = Object.keys(rows).find((name) => search.includes(`log_type=${name}`));
    res.end(`${JSON.stringify({ preview: false, result: rows[dataset] })}\n`);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const backend = splunkBackend({ url: `http://127.0.0.1:${server.address().port}`, username: 'siemxr', password: 'pw' }, { processes: 'index=helios log_type=processes', logons: 'index=helios log_type=logons', connections: 'index=helios log_type=connections' });
    const options = { hours: 1500, limit: 10 };
    const proc = (await backend.fetch('processes', { host: 'WS-0494' }, options)).rows[0];
    assert.equal(proc.host, 'WS-0494', 'dvc wins over the indexer host');
    assert.equal(proc.parent, 'svchost.exe');
    assert.match(seen[0].search, /dvc="WS-0494"/);
    assert.match(seen[0].authorization, /^Basic /);
    const logon = (await backend.fetch('logons', {}, options)).rows[0];
    assert.equal(logon.host, 'JUMP-01', 'the logon target, not the domain controller');
    assert.equal(logon.result, 'success');
    const connection = (await backend.fetch('connections', {}, options)).rows[0];
    assert.equal(connection.domain, 'vault-sync.example');
    assert.equal(connection.host, 'PROXY-01');
    await backend.fetch('processes', { process: 'powershell.exe' }, options);
    assert.ok(seen.at(-1).search.includes('process_name="powershell.exe" OR Image="*\\\\powershell.exe"'), 'Sysmon Image (a full path) is matched by its ending');
  } finally {
    server.close();
  }
});

test('Wazuh hunts: Windows Security, Sysmon and sshd records, read-only queries', async () => {
  const { wazuhBackend, wazuhQuery, mapWazuhRecord } = await import('../services/gateway/src/hunt.mjs');
  const logon = { '@timestamp': '2026-12-04T12:39:59Z', agent: { name: 'DESKTOP-01' }, rule: { groups: ['windows', 'authentication_failed'] }, data: { win: { system: { eventID: '4625', computer: 'DESKTOP-01' }, eventdata: { targetUserName: 'lab', ipAddress: '-', logonType: '2' } } } };
  assert.deepEqual(mapWazuhRecord('logons', logon), { time: '2026-12-04T12:39:59Z', host: 'DESKTOP-01', user: 'lab', result: 'failure', logonType: '2' });
  const ssh = { '@timestamp': 't', agent: { name: 'CT01' }, rule: { groups: ['sshd', 'authentication_success'] }, data: { srcip: '10.0.5.162', dstuser: 'svc' } };
  assert.deepEqual(mapWazuhRecord('logons', ssh), { time: 't', host: 'CT01', user: 'svc', srcIp: '10.0.5.162', result: 'success' });
  const sysmon = { '@timestamp': 't', agent: { name: 'DESKTOP-01' }, data: { win: { system: { eventID: '1' }, eventdata: { image: 'C:\\Windows\\System32\\cmd.exe', parentImage: 'C:\\Windows\\explorer.exe', user: 'DESKTOP-01\\lab', processId: '4321', parentProcessId: '1200', hashes: 'MD5=00,SHA256=' + 'b'.repeat(64) } } } };
  assert.deepEqual(mapWazuhRecord('processes', sysmon), { time: 't', host: 'DESKTOP-01', user: 'DESKTOP-01\\lab', process: 'cmd.exe', parent: 'explorer.exe', hash: 'b'.repeat(64), pid: '4321', ppid: '1200' });
  const sec4688 = { data: { win: { system: { eventID: '4688' }, eventdata: { newProcessName: 'C:\\x\\a.exe', parentProcessName: 'C:\\x\\b.exe', newProcessId: '0x10', processId: '0x8' } } } };
  assert.equal(mapWazuhRecord('processes', sec4688).pid, '16', '4688 hex ids become decimal; the new process is the pid');
  assert.equal(mapWazuhRecord('processes', sec4688).ppid, '8');

  const q = wazuhQuery('processes', { process: 'cmd.exe' }, { hours: 24, limit: 10 });
  const text = JSON.stringify(q);
  assert.ok(text.includes('"*\\\\\\\\cmd.exe"') && text.includes('case_insensitive'), 'a process name matches full Windows and Linux paths');
  assert.ok(JSON.stringify(wazuhQuery('logons', { user: 'DESKTOP-01\\lab' }, { hours: 1, limit: 1 })).includes('"value":"lab"'), 'DOMAIN\\user also matches the bare name');
  assert.equal(wazuhQuery('logons', { process: 'x' }, { hours: 1, limit: 1 }), null, 'a filter the dataset cannot answer returns nothing');

  const http = await import('node:http');
  const seen = [];
  const server = http.createServer(async (req, res) => {
    let body = ''; for await (const chunk of req) body += chunk;
    seen.push({ method: req.method, url: req.url, authorization: req.headers.authorization, body: JSON.parse(body) });
    res.end(JSON.stringify({ hits: { hits: [{ _source: logon }] } }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const backend = wazuhBackend({ url: `http://127.0.0.1:${server.address().port}`, username: 'siemxr', password: 'pw' }, 'wazuh-alerts-*');
    const found = await backend.fetch('logons', { host: 'DESKTOP-01' }, { hours: 24, limit: 50 });
    assert.equal(found.rows[0].user, 'lab');
    assert.equal(seen[0].method, 'POST');
    assert.equal(seen[0].url, '/wazuh-alerts-*/_search?ignore_unavailable=true');
    assert.match(seen[0].authorization, /^Basic /);
    assert.equal(seen[0].body.size, 50);
    assert.deepEqual((await backend.fetch('devices', { host: 'x' }, { hours: 1, limit: 1 })).rows, []);
  } finally {
    server.close();
  }
});

test('Splunk hunts: classic Windows Security logons and DOMAIN\\user', async () => {
  const { splunkBackend } = await import('../services/gateway/src/hunt.mjs');
  const http = await import('node:http');
  const seen = [];
  const server = http.createServer(async (req, res) => {
    let body = ''; for await (const chunk of req) body += chunk;
    seen.push(new URLSearchParams(body).get('search'));
    res.end(`${JSON.stringify({ preview: false, result: { _time: 't', EventCode: '4625', ComputerName: 'DESKTOP-01', Account_Name: ['lab', 'admin'], Source_Network_Address: '-', Logon_Type: '3' } })}\n`);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const backend = splunkBackend({ url: `http://127.0.0.1:${server.address().port}`, token: 't' }, { logons: 'index=main sourcetype="WinEventLog:Security"' });
    const row = (await backend.fetch('logons', { user: 'DESKTOP-01\\admin' }, { hours: 1, limit: 5 })).rows[0];
    assert.equal(row.user, 'admin', 'the account signed in, not the subject');
    assert.equal(row.result, 'failure', '4625 is a failure');
    assert.equal(row.srcIp, undefined, '"-" is not an address');
    assert.equal(row.logonType, '3');
    assert.ok(seen[0].includes('Account_Name="admin"') && seen[0].includes('Account_Name="DESKTOP-01\\\\admin"'));
    assert.match(seen[0], /\| fields _time .*Account_Name/);
    await backend.fetch('logons', { result: 'failure' }, { hours: 1, limit: 5 });
    assert.match(seen[1], /OR EventCode=4625\)/);
  } finally {
    server.close();
  }
});

test('hunt filters reach each platform as native query clauses (SPL, ES, OpenSearch)', async () => {
  const { splunkClause, elasticQuery, wazuhQuery, valueMatches } = await import('../services/gateway/src/hunt.mjs');
  // The SOC searches send their conditions to the platform instead of filtering the newest rows.
  assert.equal(splunkClause('processes', 'commandLine', { like: ['* -enc *'] }, { commandLine: ['CommandLine'] }), '(CommandLine="* -enc *")');
  assert.equal(splunkClause('processes', 'parent', { in: ['winword.exe'] }, { parent: ['parent_process_name', 'ParentImage'] }),
    '(parent_process_name="winword.exe" OR ParentImage="*\\\\winword.exe")');
  assert.equal(splunkClause('connections', 'destIp', { notLike: ['10.*'] }, { destIp: ['DestinationIp'] }), '((DestinationIp=*) NOT (DestinationIp="10.*"))');
  assert.equal(splunkClause('processes', 'hash', 'ab'.repeat(32), { hash: ['Hashes'] }), `(Hashes="*${'ab'.repeat(32)}*")`, 'a hash is found inside Sysmon Hashes');
  const spec = { category: 'network', fields: { destIp: 'destination.ip', destPort: 'destination.port' } };
  const es = JSON.stringify(elasticQuery(spec, { destIp: { notLike: ['10.*'] }, destPort: { in: ['445'] } }, 24));
  assert.match(es, /"must_not":\[\{"term":\{"destination\.ip":"10\.0\.0\.0\/8"\}\}/, 'private ranges are CIDR terms on ip fields');
  assert.match(es, /\{"term":\{"destination\.port":"445"\}\}/);
  const wz = JSON.stringify(wazuhQuery('processes', { process: { in: ['powershell.exe'] }, commandLine: { like: ['*-enc*'] } }, { hours: 24, limit: 10 }));
  assert.match(wz, /"wildcard":\{"data\.win\.eventdata\.commandLine":\{"value":"\*-enc\*","case_insensitive":true\}\}/);
  assert.match(wz, /"wildcard":\{"data\.win\.eventdata\.image":\{"value":"\*\\\\\\\\powershell\.exe"/);
  assert.equal(wazuhQuery('logons', { commandLine: { like: ['*x*'] } }, { hours: 1, limit: 1 }), null, 'a filter a dataset cannot answer is not sent');
  // Fixture and EDR lab records are matched the same way.
  assert.ok(valueMatches('powershell.exe -enc AAA', { like: ['* -enc *'] }));
  assert.ok(valueMatches('8.8.8.8', { notLike: ['10.*'] }) && !valueMatches('10.1.1.1', { notLike: ['10.*'] }) && !valueMatches(undefined, { notLike: ['10.*'] }));
  assert.ok(valueMatches('CMD.exe', { in: ['cmd.exe'] }));
});

test('Wazuh devices come from the agents in the alerts; pivots without a source are marked', async () => {
  const { wazuhDevicesQuery, mapWazuhDevices, pivotsFor, present } = await import('../services/gateway/src/hunt.mjs');
  const query = wazuhDevicesQuery({ ip: '10.0.5.110' }, { hours: 24, limit: 50 });
  assert.equal(query.size, 0);
  assert.deepEqual(query.aggs.agents.terms, { field: 'agent.name', size: 50 });
  assert.match(JSON.stringify(query.query), /"agent\.ip":\{"value":"10\.0\.5\.110"/);
  assert.equal(wazuhDevicesQuery({ user: 'x' }, { hours: 1, limit: 1 }), null);
  assert.deepEqual(mapWazuhDevices({ aggregations: { agents: { buckets: [{ key: 'WS-1', doc_count: 9, ip: { buckets: [{ key: '10.0.0.5' }] }, id: { buckets: [{ key: '004' }] }, last: { value_as_string: '2026-12-05T04:07:21.872Z' } }] } } }),
    [{ host: 'WS-1', ip: '10.0.0.5', role: 'Wazuh agent 004', lastSeen: '2026-12-05T04:07:21.872Z', events: 9 }]);
  const pivots = pivotsFor('host', 'WS-1', {}, new Set(['logons']));
  assert.equal(pivots.find((p) => p.id === 'host.logons').available, true);
  const device = pivots.find((p) => p.id === 'host.device');
  assert.equal(device.available, false);
  assert.match(device.reason, /no configured source has devices records/);
  // A host that shares its name with a user stays a pivotable host; free text is still scrubbed.
  const [row] = present([{ key: 'host', type: 'host' }, { key: 'commandLine' }], [{ host: 'ana', commandLine: 'C:\\Users\\ana\\a.exe' }], (v) => v, (text) => text.replace('ana', 'an***'));
  assert.deepEqual(row.cells, ['ana', 'C:\\Users\\an***\\a.exe']);
});
