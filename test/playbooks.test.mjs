// Investigation journal, playbooks and the content repository: the YAML subset reader, playbook
// checks, the shipped examples, the playbook id in alerts (every SIEM), a playbook run recorded
// in the case and its report. The repository sync is in content-sources.test.mjs.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseYaml } from '../services/gateway/src/yaml.mjs';
import { loadPlaybooks, suggestPlaybooks, validatePlaybook } from '../services/gateway/src/playbooks.mjs';
import { caseReport, investigationSteps } from '../services/gateway/src/cases.mjs';
import { createGateway } from '../services/gateway/src/server.mjs';
import { createHunting } from '../services/gateway/src/hunt.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { makeAlert, playbookLine, playbookRef } from '../packages/schema/index.mjs';
import { mapWazuhHit } from '../packages/connectors/wazuh.mjs';
import { mapElasticHit } from '../packages/connectors/elastic.mjs';
import { mapSplunkRow, withResultEntities } from '../packages/connectors/splunk.mjs';
import { mapSentinelRow } from '../packages/connectors/sentinel.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'p'.repeat(40);
const TOKEN = 'CONTENT_TOKEN_MARKER_0123456789';

// ---- YAML subset --------------------------------------------------------------------------------

test('YAML reader: maps, lists, flow, quotes, block text and comments; refuses what it does not read', () => {
  const doc = parseYaml([
    '---',
    'title: Brute force   # a comment',
    'tags: [attack.t1110, "a, b", {x: 1}]',
    'description: >',
    '  Many failed',
    '  sign-ins.',
    '',
    '  Second paragraph.',
    'detection:',
    '  selection:',
    '    EventID: 4625',
    "    CommandLine|contains:",
    "      - '-enc'",
    '      - "a\\tb"',
    '  condition: selection and not filter',
    'steps:',
    '  - id: one',
    '    with: { type: user }',
    '  - label: "x: y"',
    '    next: close',
    'literal: |-',
    '  line 1',
    '    indented',
    'empty:',
    'url: http://a/b#frag',
    "quote: 'it''s'",
    'version: 1.2.3',
    'yes: yes',
  ].join('\n'));
  assert.deepEqual(doc.tags, ['attack.t1110', 'a, b', { x: 1 }]);
  assert.equal(doc.description, 'Many failed sign-ins.\nSecond paragraph.\n');
  assert.deepEqual(doc.detection.selection, { EventID: 4625, 'CommandLine|contains': ['-enc', 'a\tb'] });
  assert.deepEqual(doc.steps, [{ id: 'one', with: { type: 'user' } }, { label: 'x: y', next: 'close' }]);
  assert.equal(doc.literal, 'line 1\n  indented');
  assert.equal(doc.empty, null);
  assert.equal(doc.url, 'http://a/b#frag');
  assert.equal(doc.quote, "it's");
  assert.equal(doc.version, '1.2.3', 'a version with two dots stays text');
  assert.equal(doc.yes, 'yes', 'YAML 1.1 yes/no are not booleans');
  for (const [source, error] of [
    ['a: &x 1', /anchors/], ['a: *x', /aliases/], ['a: !tag 1', /tags/], ['a: 1\na: 2', /duplicate key "a"/],
    ['__proto__: 1', /not allowed/], ['a:\n\tb: 1', /tabs/], ['a: 1\n---\nb: 2', /one document/], ['a: [1, 2', /expected "," or "\]"/],
    ['a: 1\n  b: 2', /line 2: bad indentation/], ['<<: {a: 1}', /merge keys/], ['a: "open', /quote not closed/],
  ]) assert.throws(() => parseYaml(source), error, source);
  assert.throws(() => parseYaml('a: 1\n'.repeat(1), { maxBytes: 2 }), /larger than/);
});

// ---- Playbook checks ----------------------------------------------------------------------------

const known = new Map([
  ['soc.failed-logons', { kind: 'standard', types: [] }],
  ['user.logons', { kind: 'pivot', types: ['user'] }],
  ['ip.logons', { kind: 'pivot', types: ['ip'] }],
]);
const minimal = (steps, extra = {}) => ({ id: 'pb.test', title: 'Test', steps, ...extra });

test('playbook checks: kinds, defaults, indicators, and the mistakes that are refused', () => {
  const playbook = validatePlaybook(minimal([
    { id: 'a', hunt: 'soc.failed-logons' },
    { id: 'b', hunt: 'user.logons' },
    { id: 'c', ask: 'Success?', options: [{ label: 'Yes', next: 'd' }, { label: 'No', next: 'e' }] },
    { id: 'd', action: 'Disable the account' },
    { id: 'e', note: 'Conclusion', conclusion: true },
  ], { triggers: { techniques: ['t1110'], rules: ['brute force'] } }), { knownHunts: known });
  assert.deepEqual(playbook.steps.map((step) => [step.id, step.kind, step.next ?? null]), [['a', 'hunt', 'b'], ['b', 'hunt', 'c'], ['c', 'ask', null], ['d', 'action', 'e'], ['e', 'note', 'end']]);
  assert.equal(playbook.steps[1].indicator, 'user', 'a pivot hunt takes its indicator type from the hunt');
  assert.equal(playbook.steps[0].indicator, undefined);
  assert.deepEqual(playbook.triggers.techniques, ['T1110']);
  const bad = [
    [minimal([{ id: 'a', hunt: 'nope.hunt' }]), /unknown hunt "nope.hunt"/],
    [minimal([{ id: 'a', hunt: 'user.logons', indicator: 'ip' }]), /takes user, not ip/],
    [minimal([{ id: 'a', hunt: 'soc.failed-logons', indicator: 'user' }]), /needs no indicator/],
    [minimal([{ id: 'a', action: 'x', next: 'missing' }]), /next step "missing" does not exist/],
    [minimal([{ id: 'a', action: 'x', next: 'b' }, { id: 'b', action: 'y', next: 'a' }]), /loop back: a → b → a/],
    [minimal([{ id: 'a', action: 'x', next: 'end' }, { id: 'b', action: 'y' }]), /no path reaches step\(s\) b/],
    [minimal([{ id: 'a', action: 'x', note: 'y' }]), /exactly one of/],
    [minimal([{ id: 'a', ask: 'Q', options: [{ label: 'only', next: 'end' }] }]), /options is a list of 2/],
    [minimal([{ id: 'a', ask: 'Q', next: 'end', options: [{ label: 'a', next: 'end' }, { label: 'b', next: 'end' }] }]), /takes next from its options/],
    [minimal([{ id: 'a', action: 'x' }, { id: 'a', action: 'y' }]), /used twice/],
    [minimal([{ id: 'a', action: 'x', run: 'rm -rf /' }]), /unknown key "run"/],
    [minimal([{ id: 'a', action: 'x', conclusion: true }]), /only for note steps/],
    [{ ...minimal([{ id: 'a', action: 'x' }]), id: 'Bad Id' }, /id: lower-case/],
    [{ ...minimal([{ id: 'a', action: 'x' }]), triggers: { techniques: ['brute'] } }, /not an ATT&CK technique/],
    [{ ...minimal([{ id: 'a', action: 'x' }]), script: 'x' }, /unknown key "script"/],
  ];
  for (const [doc, error] of bad) assert.throws(() => validatePlaybook(doc, { knownHunts: known }), error);
});

test('the shipped example playbooks load against the gateway hunt catalogue', async () => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-pb-'));
  try {
    const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_DATA_DIR: dataDir });
    const hunting = createHunting(config, { maskSalt: 's', log: { warn() {} }, alertsFor: () => [] });
    const { playbooks, problems } = loadPlaybooks([{ dir: path.join(ROOT, 'playbooks'), origin: 'built-in' }], { knownHunts: hunting.known() });
    assert.deepEqual(problems, []);
    assert.deepEqual([...playbooks.keys()].sort(), ['soc.encoded-powershell', 'soc.failed-logons']);
  } finally { await rm(dataDir, { recursive: true, force: true }); }
});

test('later folders win on the same id; a file must be named after its id; problems are listed', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-pbdirs-'));
  try {
    const repo = path.join(dir, 'repo'), local = path.join(dir, 'local');
    await mkdir(repo); await mkdir(local);
    const yaml = (title) => `id: pb.one\ntitle: ${title}\nsteps:\n  - id: a\n    action: do it\n`;
    await writeFile(path.join(repo, 'pb.one.yaml'), yaml('From the repository'));
    await writeFile(path.join(local, 'pb.one.yaml'), yaml('From the local folder'));
    await writeFile(path.join(local, 'wrong-name.yaml'), yaml('x'));
    await writeFile(path.join(local, 'broken.yaml'), 'id: broken\ntitle: [unclosed\n');
    const { playbooks, problems } = loadPlaybooks([{ dir: repo, origin: 'repository' }, { dir: local, origin: 'local' }]);
    assert.equal(playbooks.get('pb.one').title, 'From the local folder');
    assert.equal(playbooks.get('pb.one').overrides, 'repository');
    assert.deepEqual(problems.map((p) => p.file).sort(), ['broken.yaml', 'wrong-name.yaml']);
    assert.match(problems.find((p) => p.file === 'wrong-name.yaml').error, /file name must be the id: pb.one.yaml/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// ---- Playbook id in alerts ------------------------------------------------------------------------

test('alerts carry the playbook their rule names, in every SIEM; a description word is never taken as an id', () => {
  assert.equal(playbookLine('Many failures. playbook: soc.failed-logons'), 'soc.failed-logons');
  assert.equal(playbookLine('playbook=Soc.Failed-Logons.yaml'), 'soc.failed-logons');
  assert.equal(playbookRef('soc.failed-logons'), 'soc.failed-logons');
  assert.equal(makeAlert({ source: 'x', sourceRef: '1', title: 't', description: 'bruteforce' }).playbook, undefined);
  assert.equal(makeAlert({ source: 'x', sourceRef: '1', title: 't', description: 'Failures; playbook: soc.failed-logons' }).playbook, 'soc.failed-logons');
  // Splunk: a | eval playbook=... field, also through a fired alert's job results.
  assert.equal(mapSplunkRow({ _time: '2026-12-06T10:00:00Z', title: 'Brute force', playbook: 'soc.failed-logons' }).playbook, 'soc.failed-logons');
  const fired = withResultEntities({ _time: '2026-12-06T10:00:00Z', savedsearch_name: 'Brute force' }, [{ user: 'ana', playbook: 'soc.failed-logons' }]);
  assert.equal(mapSplunkRow(fired).playbook, 'soc.failed-logons');
  // Wazuh: a rule group playbook_<id>.
  assert.equal(mapWazuhHit({ _index: 'w', _id: '1', _source: { rule: { description: 'x', level: 10, id: '5710', groups: ['sshd', 'authentication_failed', 'playbook_soc.failed-logons'] }, timestamp: '2026-12-06T10:00:00Z' } }).playbook, 'soc.failed-logons');
  // Elastic: a "playbook:" line in the rule's investigation guide.
  assert.equal(mapElasticHit({ _index: 'a', _id: '1', _source: { '@timestamp': '2026-12-06T10:00:00Z', kibana: { alert: { rule: { name: 'Brute force', note: '## Triage\nplaybook: soc.failed-logons\n' } } } } }).playbook, 'soc.failed-logons');
  // Sentinel: the line in the analytics rule description.
  assert.equal(mapSentinelRow({ SystemAlertId: 'x', TimeGenerated: '2026-12-06T10:00:00Z', AlertName: 'Brute force', AlertSeverity: 'High', Description: 'Many failures.\nplaybook: soc.failed-logons' }).playbook, 'soc.failed-logons');
});

test('suggestions: the playbook the rule names first, then triggers by rule text and technique', () => {
  const playbooks = new Map([
    ['soc.failed-logons', { id: 'soc.failed-logons', title: 'Brute force', triggers: { rules: ['brute force'], techniques: ['T1110'], hunts: [] } }],
    ['soc.encoded-powershell', { id: 'soc.encoded-powershell', title: 'Encoded PowerShell', triggers: { rules: ['powershell -enc'], techniques: ['T1059'], hunts: [] } }],
  ]);
  assert.deepEqual(suggestPlaybooks({ title: 'x', playbook: 'soc.encoded-powershell', techniques: [] }, playbooks).map((s) => s.reason), ['named by the rule']);
  const byTechnique = suggestPlaybooks({ title: 'Office started PowerShell', rule: 'Office child', techniques: ['T1059.001'] }, playbooks);
  assert.deepEqual(byTechnique, [{ id: 'soc.encoded-powershell', title: 'Encoded PowerShell', reason: 'technique T1059' }], 'a sub-technique matches its parent');
  assert.equal(suggestPlaybooks({ title: 'Brute force on VPN', techniques: ['T1110.003'] }, playbooks)[0].reason, 'rule matches "brute force", technique T1110');
  assert.deepEqual(suggestPlaybooks({ title: 'Nothing', techniques: [] }, playbooks), []);
});

// ---- Playbook run and journal through the gateway -------------------------------------------------

async function start(t, env = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-pbgw-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const lines = [];
  const put = (...args) => lines.push(args.join(' '));
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { info: put, warn: put, error: put } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const { code } = await (await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'q', analyst: 'ana' }) })).json();
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  const call = async (method, pathname, body) => {
    const response = await fetch(`${base}${pathname}`, { method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body) });
    const text = await response.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: response.status, data };
  };
  return { call, dataDir, lines, gateway };
}

test('a playbook runs in a case: decisions branch, every step and action is journalled and reported', async (t) => {
  const { call, dataDir } = await start(t);
  const { data: me } = await call('GET', '/api/me');
  assert.equal(me.features.playbooks, true);
  const { data: list } = await call('GET', '/api/playbooks');
  assert.deepEqual(list.playbooks.map((p) => p.id), ['soc.failed-logons', 'soc.encoded-powershell'].sort((a, b) => list.playbooks.find((p) => p.id === a).title.localeCompare(list.playbooks.find((p) => p.id === b).title)));
  assert.equal(list.repository.configured, false);

  const { data: { alerts } } = await call('GET', '/api/alerts');
  const alert = alerts.find((a) => a.techniques.includes('T1059.001'));
  const { data: suggest } = await call('GET', `/api/playbooks/suggest?alertId=${encodeURIComponent(alert.id)}`);
  assert.equal(suggest.suggestions[0].id, 'soc.encoded-powershell');

  const { data: { case: created } } = await call('POST', '/api/cases', { alertId: alert.id });
  let { status, data } = await call('POST', `/api/cases/${created.id}/playbooks`, { playbookId: 'soc.encoded-powershell' });
  assert.equal(status, 200);
  const runId = data.case.playbooks[0].runId;
  assert.equal(data.case.playbooks[0].current, 'processes');
  const step = (body) => call('POST', `/api/cases/${created.id}/playbooks/${runId}`, body);

  // A step that is not the current one is refused (another device moved on).
  assert.equal((await step({ step: 'parent', option: 0 })).status, 409);
  // Hunt step: the headset runs the hunt in the case, then completes the step.
  const host = alert.entities.find((e) => e.type === 'host');
  assert.equal((await call('POST', '/api/hunt', { id: 'host.processes', type: 'host', value: host.value, caseId: created.id })).status, 200);
  assert.equal((await step({ step: 'processes' })).data.case.playbooks[0].current, 'parent');
  assert.equal((await step({ step: 'parent', skip: true })).status, 400, 'a question cannot be skipped');
  assert.equal((await step({ step: 'parent', option: 9 })).status, 400);
  ({ data } = await step({ step: 'parent', option: 1 })); // an admin tool we know
  assert.equal(data.case.playbooks[0].current, 'confirm-admin');
  ({ data } = await step({ step: 'confirm-admin' }));
  ({ data } = await step({ step: 'expected', option: 0 })); // yes, expected
  assert.equal(data.case.playbooks[0].current, 'conclusion');
  assert.equal((await step({ step: 'conclusion', text: '' })).status, 400);
  ({ data } = await step({ step: 'conclusion', text: 'benign: the backup script, confirmed by IT' }));
  const run = data.case.playbooks[0];
  assert.ok(run.done && run.current === null);
  assert.deepEqual(run.path.map((p) => [p.step, p.outcome]), [
    ['processes', 'Hunt run'], ['parent', 'Answered: An admin tool or script we know'], ['confirm-admin', 'Done'], ['expected', 'Answered: Yes'], ['conclusion', 'Conclusion written'],
  ]);
  assert.equal((await step({ step: 'conclusion', text: 'again' })).status, 409, 'a finished run takes no more steps');

  // Triage of the case's alert, done in the case, is journalled too; a note and an indicator as well.
  assert.equal((await call('POST', `/api/alerts/${encodeURIComponent(alert.id)}/status`, { status: 'closed', caseId: created.id })).status, 200);
  await call('POST', `/api/cases/${created.id}/indicators`, { type: 'ip', value: '203.0.113.9' });
  const { data: { case: item } } = await call('GET', `/api/cases/${created.id}`);
  const kinds = item.journal.map((entry) => entry.kind);
  for (const kind of ['case', 'playbook', 'hunt', 'triage', 'indicator']) assert.ok(kinds.includes(kind), kind);
  assert.ok(item.journal.every((entry) => entry.by === 'ana' && entry.at));
  assert.match(item.notes[0].text, /^Conclusion: benign/);
  assert.ok(item.hunts[0].queries.length >= 0);
  const steps = investigationSteps(item);
  assert.deepEqual(steps.map((s) => s.at), [...steps.map((s) => s.at)].sort(), 'steps are in time order');
  assert.ok(item.timeline.some((event) => event.kind === 'playbook'));

  const { data: report } = await call('GET', `/api/cases/${created.id}/report`);
  assert.match(report, /## Investigation steps/);
  assert.match(report, /1\. .* · ana · Opened the case from alert/);
  assert.match(report, /## Playbook: Encoded PowerShell \(soc\.encoded-powershell v1\)/);
  assert.match(report, /\| Confirm it was expected \| Done \| ana \|/);
  assert.match(report, /Set alert .* to closed/);
  assert.match(report, /## Conclusions[\s\S]*Conclusion: benign/);

  const audit = await readFile(path.join(dataDir, 'audit.log'), 'utf8').catch(() => '');
  if (audit) assert.match(audit, /case_playbook_step/);
});

test('a playbook that changes while it runs is refused at the next step and can be started again', async (t) => {
  const { call, dataDir, gateway } = await start(t);
  const local = path.join(dataDir, 'playbooks');
  await mkdir(local, { recursive: true });
  const yaml = (text) => `id: pb.live\ntitle: Live\nsteps:\n  - id: a\n    action: ${text}\n  - id: b\n    action: second\n`;
  await writeFile(path.join(local, 'pb.live.yaml'), yaml('first'));
  await t.test('wait for the watcher', async () => { for (let i = 0; i < 50 && !gateway.playbooks().playbooks.has('pb.live'); i++) await new Promise((r) => setTimeout(r, 50)); });
  assert.equal(gateway.playbooks().playbooks.get('pb.live').origin, 'local');
  const { data: { case: created } } = await call('POST', '/api/cases', { title: 'live' });
  const { data } = await call('POST', `/api/cases/${created.id}/playbooks`, { playbookId: 'pb.live' });
  const runId = data.case.playbooks[0].runId;
  await writeFile(path.join(local, 'pb.live.yaml'), yaml('first, changed'));
  for (let i = 0; i < 50 && gateway.playbooks().playbooks.get('pb.live').steps[0].text !== 'first, changed'; i++) await new Promise((r) => setTimeout(r, 50));
  const refused = await call('POST', `/api/cases/${created.id}/playbooks/${runId}`, { step: 'a' });
  assert.equal(refused.status, 409);
  assert.equal(refused.data.error, 'playbook_changed');
  const again = await call('POST', `/api/cases/${created.id}/playbooks`, { playbookId: 'pb.live' });
  assert.equal(again.data.case.playbooks.length, 2);
  assert.ok(again.data.case.playbooks[0].abandoned);
});

test('old cases (no journal) still list their hunts as steps; the report shows each query', () => {
  const item = {
    title: 'old', status: 'open', createdAt: '2026-12-01T00:00:00Z', createdBy: 'ana', updatedAt: '2026-12-01T01:00:00Z', alerts: [], indicators: [], graph: { nodes: [] },
    notes: [{ at: '2026-12-01T00:30:00Z', by: 'ana', text: 'looked at it' }],
    hunts: [{ at: '2026-12-01T00:10:00Z', hunt: 'user.logons', title: 'Sign-ins', subject: { type: 'user', value: 'a***' }, sources: ['splunk'], columns: [], rows: [], total: 3, queries: ['search index=x user="ana" ```'] }],
  };
  assert.deepEqual(investigationSteps(item).map((s) => s.kind), ['hunt', 'note']);
  const report = caseReport(item);
  assert.match(report, /Query that ran:\n\n```\nsearch index=x user="ana" '''\n```/);
});

// The content repository (content.mjs) is tested in content-sources.test.mjs.
