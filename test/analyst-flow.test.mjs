// The analyst flow (2026-12-10): hunts anchored on the alert's time, monitoring agents hidden,
// verdicts with ready-made reasons, the triage log, repeats grouped, evidence, technique names,
// earlier verdicts in triage and the oldest untaken alert.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { anchorTime, huntWindow, windowText, windowView } from '../services/gateway/src/hunt.mjs';
import { DEFAULT_IGNORE_PROCESSES, dropAgentRows, ignoreClauses, processMatcher, splunkTimes, timeRange } from '../services/gateway/src/hunt-backends.mjs';
import { historyHighlight } from '../services/gateway/src/triage.mjs';
import { cleanTriage, reasonsFor, verdictLine, VERDICTS } from '../apps/xr/src/triage-reasons.js';
import { groupRepeats, membersOf, repeatKey } from '../apps/xr/src/alert-groups.js';
import { techniqueLabel, techniqueName } from '../apps/xr/src/attack-names.js';
import { oldestUntaken, waitText } from '../apps/xr/src/scene/kpi.js';
import { orderPivots, ipScope, alertsWith, neighbours, pivotSub } from '../apps/xr/src/indicator-guide.js';
import { mergeHuntGraph, rowOrder, PER_RUN } from '../apps/xr/src/scene/hunt-graph.js';
import { createTriageActions } from '../apps/xr/src/triage-actions.js';
import { filterEntries, needsCompletion } from '../apps/xr/src/triage-dialog.js';
import { makeAlert, maskAlert, normalizeEvidence, pickEvidence } from '../packages/schema/index.mjs';
import { mapElasticHit } from '../packages/connectors/elastic.mjs';
import { mapSplunkRow } from '../packages/connectors/splunk.mjs';

const NOW = Date.parse('2026-12-10T12:00:00Z');

test('hunt window: anchored on the alert, by span type, and refused when the time is odd', () => {
  const at = '2026-12-09T15:15:00Z';
  const moment = huntWindow(24, 2000, at, 30, NOW);
  assert.equal(moment.from, Date.parse('2026-12-09T14:45:00Z'));
  assert.equal(moment.to, Date.parse('2026-12-09T15:45:00Z'));
  const context = huntWindow(1500, 2000, at, 30, NOW, 'context');
  assert.equal(context.from, Date.parse(at) - 24 * 3600_000, 'sign-ins look back a day');
  const spread = huntWindow(48, 2000, at, 30, NOW, 'spread');
  assert.equal(spread.from, Date.parse(at) - 48 * 3600_000, 'other hosts: the whole window');
  // An alert a few minutes old: the window never ends in the future.
  assert.equal(huntWindow(24, 10, new Date(NOW - 60_000).toISOString(), 30, NOW).to, NOW);
  // No anchor (Hunt mode lookups) or a bad one: the last N hours, as before.
  assert.deepEqual(huntWindow(24, 10, null, 30, NOW), { hours: 24, limit: 10 });
  assert.equal(anchorTime('2027-06-01T00:00:00Z', NOW), null, 'future');
  assert.equal(anchorTime('2024-01-01T00:00:00Z', NOW), null, 'older than a year');
  assert.equal(anchorTime('not a date', NOW), null);
  assert.equal(anchorTime({ toString: () => at }, NOW), null, 'only strings');
  assert.match(windowText(windowView(moment)), /between 2026-12-09 14:45 and 2026-12-09 15:45 UTC \(30 min around the alert\)/);
  assert.match(windowText(windowView(context)), /24 h before to 30 min after/);
  assert.equal(windowText({ hours: 24 }), 'in the last 24 h');
  // Each platform gets the span.
  assert.deepEqual(splunkTimes(moment), { earliest_time: String(moment.from / 1000), latest_time: String(moment.to / 1000) });
  assert.deepEqual(splunkTimes({ hours: 6 }), { earliest_time: '-6h', latest_time: 'now' });
  assert.equal(timeRange(moment).range['@timestamp'].gte, '2026-12-09T14:45:00.000Z');
  assert.equal(timeRange({ hours: 6 }).range['@timestamp'].gte, 'now-6h');
});

test('agent processes: hidden only when the process and its parent are both agents', () => {
  const columns = [{ key: 'p', type: 'process', field: 'Image' }, { key: 'pp', type: 'process', field: 'ParentImage' }, { key: 't', label: 'Time' }];
  const rows = [
    { p: 'C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-powershell.exe', pp: 'C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunkd.exe' },
    { p: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', pp: 'C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunkd.exe' },
    { p: 'C:\\Users\\lab\\splunk-powershell.exe', pp: 'C:\\Windows\\explorer.exe' },
    { p: 'MonAgentCore.exe', pp: 'MonAgentLauncher.exe' },
  ];
  const { rows: kept, hidden } = dropAgentRows(rows, columns, DEFAULT_IGNORE_PROCESSES);
  assert.equal(hidden, 2);
  assert.deepEqual(kept.map((row) => row.p.split('\\').pop()), ['powershell.exe', 'splunk-powershell.exe'], 'a real shell from the agent, or an agent name started by explorer, still shows');
  assert.equal(dropAgentRows(rows, columns, []).hidden, 0, 'none turns it off');
  assert.equal(dropAgentRows(rows, columns.slice(0, 1), DEFAULT_IGNORE_PROCESSES).hidden, 0, 'needs a parent column');
  const match = processMatcher(['splunk-*']);
  assert.equal(match('C:\\x\\splunk-regmon.exe'), true);
  assert.equal(match('/opt/splunk-admon'), true);
  assert.equal(match('notsplunk-x.exe'), false, 'the glob matches the base name');
  const clauses = ignoreClauses({ columns }, ['splunkd*', 'a"b*']);
  assert.match(clauses.spl, /^ \| search NOT \(Image IN \("\*splunkd\*", "\*ab\*"\) AND ParentImage IN/);
  assert.equal(clauses.dsl.bool.filter.length, 2);
  assert.match(clauses.kql, /where not\(tostring\(Image\) matches regex @"\(\?i\)/);
  assert.deepEqual(ignoreClauses({ columns: [] }, ['x']), { spl: '', dsl: null, kql: '' });
});

test('graph: nearest the alert time first, at most PER_RUN new nodes per hunt, the subject always', () => {
  const at = '2026-12-09T15:15:00Z';
  const columns = [{ label: 'Time' }, { label: 'Process', type: 'process' }];
  const rows = Array.from({ length: 30 }, (_, i) => ({ cells: [new Date(Date.parse(at) + (i - 15) * 60_000).toISOString(), `p${i}.exe`], entities: [{ type: 'process', value: `p${i}.exe` }] }));
  const order = rowOrder({ rows, columns, window: { at } });
  assert.equal(order[0], 15, 'the row at the alert time first');
  assert.deepEqual(rowOrder({ rows, columns, tree: true, window: { at } }).slice(0, 3), [0, 1, 2], 'trees keep their order');
  assert.equal(PER_RUN, 12);
  const result = { subject: { type: 'host', value: 'DESKTOP-01' }, rows, columns, window: { at } };
  const graph = mergeHuntGraph({ nodes: [], edges: [] }, result);
  assert.ok(graph.nodes.some((node) => node.id === 'host:DESKTOP-01'));
  assert.ok(graph.nodes.length <= PER_RUN + 1, `${graph.nodes.length} nodes`);
  assert.ok(graph.lastRun.skipped > 0);
  assert.ok(graph.nodes.some((node) => node.id === 'process:p15.exe'), 'the process at the alert time is in');
  assert.ok(!graph.nodes.some((node) => node.id === 'process:p0.exe'), 'the farthest is left in the table');
});

test('indicator guide: questions in investigation order, internal and external addresses apart', () => {
  const pivots = ['alerts', 'ip.connections', 'ip.virustotal', 'triage', 'ip.devices'].map((id) => ({ id, available: true }));
  assert.equal(ipScope(pivots), 'internal');
  assert.deepEqual(orderPivots('ip', pivots, 'internal').map((p) => p.id), ['ip.devices', 'ip.connections', 'alerts', 'ip.virustotal']);
  assert.deepEqual(orderPivots('ip', pivots.filter((p) => p.id !== 'ip.devices'), 'external').map((p) => p.id), ['ip.virustotal', 'ip.connections', 'alerts']);
  assert.equal(pivotSub({ id: 'host.processes', available: true }), 'what ran on it around the alert');
  assert.equal(pivotSub({ id: 'ip.virustotal', available: false, reason: 'off: turn on VirusTotal' }), 'off: turn on VirusTotal');
  assert.match(pivotSub({ id: 'ip.virustotal', available: true, external: 'VirusTotal' }), /sends it to VirusTotal/);
  const alerts = [{ id: 'a', time: '2026-12-01', status: 'closed', entities: [{ type: 'host', value: 'WS1' }] }, { id: 'b', time: '2026-12-02', status: 'open', entities: [{ type: 'host', value: 'ws1' }] }];
  assert.deepEqual(alertsWith(alerts, { type: 'host', value: 'WS1' }).list.map((a) => a.id), ['b', 'a']);
  assert.equal(alertsWith(alerts, { type: 'host', value: 'WS1' }).open, 1);
  const graph = { nodes: [{ id: 'host:WS1', type: 'host', value: 'WS1' }, { id: 'user:ana', type: 'user', value: 'ana' }], edges: [{ from: 'user:ana', to: 'host:WS1' }] };
  assert.deepEqual(neighbours(graph, 'host:WS1'), [{ type: 'user', values: ['ana'] }]);
});

test('verdicts: ready-made reasons, checked on the gateway', () => {
  assert.deepEqual(VERDICTS.map((v) => v.id), ['false_positive', 'benign', 'true_positive']);
  assert.ok(reasonsFor('closed', 'false_positive').includes('Rule too broad'));
  assert.ok(reasonsFor('escalated').length >= 3);
  assert.deepEqual(reasonsFor('acknowledged'), []);
  assert.deepEqual(cleanTriage('closed', { verdict: 'benign', reason: '  Authorised   admin work ', note: 'ticket 42\r\n' }), { verdict: 'benign', reason: 'Authorised admin work', note: 'ticket 42' });
  assert.throws(() => cleanTriage('escalated', { verdict: 'benign' }), /Close only/);
  assert.throws(() => cleanTriage('closed', { verdict: 'malicious' }), /must be one of/);
  assert.throws(() => cleanTriage('closed', { reason: 'x'.repeat(201) }), /Reason/);
  assert.throws(() => cleanTriage('closed', { note: 'x'.repeat(2001) }), /Note/);
  assert.deepEqual(cleanTriage('closed', {}), {});
  assert.equal(verdictLine({ verdict: 'false_positive', reason: 'Rule too broad' }), 'False positive · Rule too broad');
  assert.equal(needsCompletion({ status: 'closed', reason: 'x' }), true, 'no verdict');
  assert.equal(needsCompletion({ status: 'escalated' }), true, 'no reason');
  assert.equal(needsCompletion({ status: 'acknowledged' }), false);
  assert.deepEqual(filterEntries([{ status: 'closed', via: 'headset' }, { status: 'closed', verdict: 'benign', reason: 'r', via: 'browser' }], 'todo').length, 1);
});

test('repeats: one card per source, rule, host and status; a status change and Undo cover the group', async () => {
  const alert = (id, time, extra = {}) => ({ id, time, source: 'splunk', rule: 'Registry value added', title: 'Registry value added', status: 'open', entities: [{ type: 'host', value: 'DESKTOP-01' }], ...extra });
  const alerts = [alert('a3', '2026-12-09T10:03:00Z'), alert('x', '2026-12-09T10:02:30Z', { rule: 'Other' }), alert('a2', '2026-12-09T10:02:00Z'), alert('a1', '2026-12-09T10:01:00Z'),
    alert('h2', '2026-12-09T10:00:00Z', { entities: [{ type: 'host', value: 'desktop-02' }] }), alert('c', '2026-12-09T09:00:00Z', { status: 'closed' })];
  const cards = groupRepeats(alerts);
  assert.deepEqual(cards.map((card) => card.id), ['a3', 'x', 'h2', 'c']);
  assert.equal(cards[0].groupCount, 3);
  assert.deepEqual(cards[0].groupIds, ['a3', 'a2', 'a1']);
  assert.equal(cards[0].groupOldest, '2026-12-09T10:01:00Z');
  assert.equal(cards[1].groupCount, undefined, 'a single alert stays itself');
  assert.notEqual(repeatKey(alerts[0]), repeatKey(alerts[5]), 'status is part of the key');
  assert.deepEqual(membersOf(cards[0], alerts).map((a) => a.id), ['a3', 'a2', 'a1']);

  const store = new Map(alerts.map((a) => [a.id, { ...a, statusRevision: 0 }]));
  const writes = [];
  const messages = [];
  const actions = createTriageActions({
    write: async (id, status, expected, details) => { writes.push({ id, status, details }); const next = { ...store.get(id), status, statusRevision: expected.revision + 1 }; store.set(id, next); return { alert: next }; },
    apply: (updated) => store.set(updated.id, updated),
    notify: (text) => messages.push(text),
  });
  await actions.setStatusMany(membersOf(cards[0], [...store.values()]), 'closed', { verdict: 'false_positive', reason: 'Rule too broad' });
  assert.deepEqual(writes.map((w) => w.id), ['a3', 'a2', 'a1']);
  assert.ok(writes.every((w) => w.details.verdict === 'false_positive'));
  assert.match(messages.at(-1), /Closed: 3 repeats/);
  await actions.undo();
  assert.deepEqual(['a3', 'a2', 'a1'].map((id) => store.get(id).status), ['open', 'open', 'open'], 'one Undo restores the group');
  assert.equal(actions.canUndo, false);
});

test('evidence: bounded, masked, and only when the gateway turns it on', () => {
  assert.deepEqual(normalizeEvidence({ 'Command line': 'powershell -enc AAA', Empty: '', Obj: { a: 1 }, 'command line': 'dup', List: ['a', null, 'b'] }),
    [{ label: 'Command line', value: 'powershell -enc AAA' }, { label: 'List', value: 'a, b' }]);
  assert.equal(normalizeEvidence(Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${i}`, 'v']))).length, 6);
  assert.equal(normalizeEvidence({ k: 'x'.repeat(900) })[0].value.length, 400);
  assert.deepEqual(pickEvidence({ process: { command_line: 'cmd /c whoami', parent: { executable: 'C:\\explorer.exe' } }, destination: { port: 443 } }),
    { 'Command line': 'cmd /c whoami', Parent: 'C:\\explorer.exe', 'Dest. port': 443 });
  const alert = makeAlert({ source: 'splunk', sourceRef: '1', title: 't', time: '2026-12-09T10:00:00Z', entities: [{ type: 'user', value: 'CORP\\ana.lima' }], evidence: { 'Command line': 'runas /user:CORP\\ana.lima cmd' } });
  const masked = maskAlert(alert, 'salt');
  assert.ok(!JSON.stringify(masked).includes('ana.lima'), 'user names in evidence are masked');
  const row = { _time: '2026-12-09T10:00:00Z', title: 'x', host: 'H', CommandLine: 'powershell -enc ...' };
  assert.equal(mapSplunkRow(row).evidence, undefined, 'off by default in the connector');
  assert.equal(mapSplunkRow(row, { evidence: true }).evidence[0].label, 'Command line');
  const hit = { _index: 'i', _id: '1', _source: { '@timestamp': '2026-12-09T10:00:00Z', kibana: { alert: { rule: { name: 'r' } } }, process: { command_line: 'whoami' } } };
  assert.equal(mapElasticHit(hit).evidence, undefined);
  assert.equal(mapElasticHit(hit, { evidence: true }).evidence[0].value, 'whoami');
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: 't'.repeat(40), SPLUNK_URL: 'https://splunk.example:8089', SPLUNK_TOKEN: 'x' }).splunk.evidence, true);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: 't'.repeat(40), SPLUNK_URL: 'https://splunk.example:8089', SPLUNK_TOKEN: 'x', SIEMXR_ALERT_EVIDENCE: 'false' }).splunk.evidence, false);
});

test('ATT&CK names, earlier verdicts and the oldest untaken alert', () => {
  assert.equal(techniqueName('T1059.001'), 'PowerShell');
  assert.equal(techniqueName('t1059.999'), 'Command and Scripting Interpreter', 'unknown sub-technique: its parent');
  assert.equal(techniqueLabel('T9999'), 'T9999');
  assert.equal(techniqueLabel('T1112'), 'T1112 Modify Registry');

  const entry = (alertId, at, status, extra = {}) => ({ alertId, at, status, alert: { host: 'DESKTOP-01', rule: 'R1' }, ...extra });
  const log = [
    entry('a1', '2026-12-08T10:00:00Z', 'closed', { verdict: 'false_positive', reason: 'Rule too broad' }),
    entry('a2', '2026-12-08T11:00:00Z', 'acknowledged'),
    entry('a2', '2026-12-08T11:05:00Z', 'closed', { verdict: 'false_positive' }),
    entry('a3', '2026-12-08T12:00:00Z', 'escalated', { alert: { host: 'desktop-01', rule: 'R2' } }),
    entry('old', '2026-10-01T12:00:00Z', 'closed', { verdict: 'true_positive' }),
    entry('other', '2026-12-08T12:00:00Z', 'closed', { verdict: 'benign', alert: { host: 'WS-2', rule: 'R1' } }),
  ];
  const highlight = historyHighlight(log, 'host', 'DESKTOP-01', { rule: 'R1', now: NOW });
  assert.equal(highlight.title, 'Earlier verdicts');
  assert.deepEqual(highlight.values, ['this rule: 2 false positive', 'all alerts: 2 false positive, 1 escalated (30 d)', 'reasons: Rule too broad']);
  assert.equal(historyHighlight(log, 'ip', '10.0.0.1', { now: NOW }), null);
  assert.equal(historyHighlight(log, 'host', 'nowhere', { now: NOW }), null);
  assert.equal(historyHighlight(log, 'host', 'DESKTOP-01', { rule: 'R1', now: NOW, skipAlert: 'a1' }).values[0], 'this rule: 1 false positive');

  const waiting = oldestUntaken([{ status: 'open', time: '2026-12-10T11:18:00Z' }, { status: 'acknowledged', time: '2026-12-01T00:00:00Z' }, { status: 'open', time: '2026-12-10T11:50:00Z' }], NOW);
  assert.equal(waiting.minutes, 42);
  assert.equal(waiting.count, 2);
  assert.equal(oldestUntaken([{ status: 'closed', time: '2026-12-10T11:00:00Z' }], NOW), null);
  assert.deepEqual([waitText(42), waitText(185), waitText(3000)], ['42 min', '3 h 05', '2 d 2 h']);
});

test('triage log: every status change kept, completed later by its analyst or a lead only', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-triage-log-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: 't'.repeat(40), SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir });
  const gateway = await createGateway(config);
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const session = async (name, role = 'analyst') => {
    const pairing = await gateway.store.createPairing(name, false, false, { analyst: name, role });
    const response = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code: pairing.code }) });
    return { cookie: response.headers.get('set-cookie').split(';')[0], 'content-type': 'application/json', 'x-siemxr-request': '1' };
  };
  const ana = await session('ana');
  const bruno = await session('bruno');
  const lead = await session('lia', 'lead');
  const { alerts } = await (await fetch(`${base}/api/alerts`, { headers: ana })).json();
  const alert = alerts.find((item) => item.status === 'open');
  const post = (headers, body) => fetch(`${base}/api/alerts/${encodeURIComponent(alert.id)}/status`, { method: 'POST', headers, body: JSON.stringify(body) });

  // A verdict outside Close is refused; a quick close in the headset without a verdict is fine.
  assert.equal((await post(ana, { status: 'escalated', verdict: 'benign', expected: { status: 'open', revision: 0 } })).status, 400);
  const closed = await (await post(ana, { status: 'closed', via: 'headset', expected: { status: 'open', revision: 0 } })).json();
  assert.equal(closed.alert.status, 'closed');
  assert.equal(closed.alert.statusVerdict, undefined);

  const { entries, you } = await (await fetch(`${base}/api/triage-log`, { headers: ana })).json();
  assert.equal(you, 'ana');
  assert.equal(entries.length, 1);
  const [entry] = entries;
  assert.equal(entry.via, 'headset');
  assert.equal(entry.previous, 'open');
  assert.equal(entry.alert.title, alert.title, 'a snapshot of the alert as the analyst saw it');

  const patch = (headers, body) => fetch(`${base}/api/triage-log/${entry.id}`, { method: 'PATCH', headers, body: JSON.stringify(body) });
  assert.equal((await patch(bruno, { verdict: 'benign' })).status, 403, 'another analyst cannot complete it');
  assert.equal((await patch(ana, { verdict: 'nope' })).status, 400);
  assert.equal((await patch({ ...ana, origin: 'https://evil.example' }, { verdict: 'benign' })).status, 403, 'same origin only');
  const done = await (await patch(ana, { verdict: 'false_positive', reason: 'Rule too broad', note: 'Splunk forwarder' })).json();
  assert.equal(done.entry.verdict, 'false_positive');
  assert.equal(done.entry.editedBy, 'ana');
  // The wall shows the verdict: the alert's current status follows the entry.
  const after = (await (await fetch(`${base}/api/alerts`, { headers: ana })).json()).alerts.find((item) => item.id === alert.id);
  assert.equal(after.statusVerdict, 'false_positive');
  assert.equal(after.statusReason, 'Rule too broad');
  // A lead may correct it; an empty string clears a field.
  const fixed = await (await patch(lead, { note: '' })).json();
  assert.equal(fixed.entry.note, undefined);
  assert.equal(fixed.entry.editedBy, 'lia');

  const audit = (await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8')).trim().split('\n').map(JSON.parse);
  assert.equal(audit.filter((line) => line.action === 'triage_completed').length, 2);
  assert.ok(!audit.some((line) => JSON.stringify(line).includes('Splunk forwarder')), 'notes stay out of the audit log');
});
