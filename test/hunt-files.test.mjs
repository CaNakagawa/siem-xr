// Hunt files: the built-in catalogue, validation (read-only SPL, no scripts, typed tokens),
// escaping, aggregation rows, custom files over built-in ones, and a run on a mock Splunk.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadHuntFiles, parseSplunkFile, parseSearchFile, validateHunt, renderSplunk, renderSearch, flattenAggs, rowFor, TACTICS } from '../services/gateway/src/hunt-files.mjs';
import { createHunting } from '../services/gateway/src/hunt.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const spl = (text) => validateHunt(parseSplunkFile(text), 'splunk');
const json = (doc, platform = 'wazuh') => validateHunt(parseSearchFile(JSON.stringify(doc)), platform);
const HEAD = '# id: t\n# title: T\n# tactics: execution\n# columns: host:host Host\n';

test('built-in hunt files load cleanly; every standard search has an ATT&CK tactic', () => {
  const { hunts, problems } = loadHuntFiles([{ dir: path.join(ROOT, 'hunts'), origin: 'built-in' }]);
  assert.deepEqual(problems, []);
  assert.ok(hunts.size >= 24);
  for (const hunt of hunts.values()) {
    if (!hunt.indicator) assert.ok(hunt.tactics.length && hunt.tactics.every((tactic) => TACTICS.some((t) => t.id === tactic)), hunt.id);
  }
  assert.deepEqual(Object.keys(hunts.get('soc.failed-logons').platforms).sort(), ['elastic', 'sentinel', 'splunk', 'wazuh']);
});

test('hunt files are read-only: write/exec SPL commands, scripts and unknown keys are refused', () => {
  assert.throws(() => spl(`${HEAD}index=main | outputlookup x.csv`), /"outputlookup" is not allowed/);
  assert.throws(() => spl(`${HEAD}index=main [| delete]`), /"delete" is not allowed/);
  assert.throws(() => spl(`${HEAD}| rest /services/server/info`), /"rest" is not allowed/);
  assert.doesNotThrow(() => spl(`${HEAD}index=main | rex field=x "a|delete" | eval y=replace(x, "[\\\\/]", "")`), 'pipes inside quotes are not commands');
  assert.throws(() => spl(`${HEAD}index=main host=$host$`), /needs "indicator: host"/);
  assert.throws(() => spl(`${HEAD}index=main x=$secret$`), /unknown token/);
  assert.throws(() => spl('# id: t\n# title: T\n# columns: host Host\nindex=main'), /needs at least one ATT&CK tactic/);
  assert.throws(() => spl('# id: t\n# title: T\n# tactics: hacking\n# columns: host Host\nindex=main'), /not an ATT&CK tactic/);
  const base = { id: 't', title: 'T', tactics: ['execution'], columns: [{ field: 'agent.name', type: 'host' }] };
  assert.throws(() => json({ ...base, query: { script: { script: 'x' } } }), /"script" is not allowed/);
  assert.throws(() => json({ ...base, aggs: { a: { scripted_metric: {} } } }), /"scripted_metric" is not allowed/);
  assert.throws(() => json({ ...base, size: 5 }), /unknown key "size"/);
  assert.throws(() => json({ ...base, index: '../x' }), /index/);
});

test('tokens are escaped for their platform and context', () => {
  const hunt = spl('# id: t\n# title: T\n# indicator: user\n# columns: user:user User\n$base:logons$ (User=$user$ OR Account_Name=$user:short$ OR User=$user:endswith$)');
  assert.equal(renderSplunk(hunt, 'DOM\\a"b', { logons: 'index=main' }), '(index=main) (User="DOM\\\\a\\"b" OR Account_Name="a\\"b" OR User="*\\\\DOM\\\\a\\"b")');
  assert.throws(() => renderSplunk(hunt, 'x', {}), /SIEMXR_HUNT_SPLUNK_LOGONS is not set/);
  const search = json({ id: 't', title: 'T', indicator: 'user', columns: [{ field: 'u', type: 'user' }],
    query: { bool: { should: [{ term: { u: { value: '$user$' } } }, { wildcard: { p: { value: '*\\\\$user:short$' } } }] } } });
  const body = renderSearch(search, 'D\\a*b');
  assert.equal(body.query.bool.should[0].term.u.value, 'D\\a*b', 'a term takes the value as it is');
  assert.equal(body.query.bool.should[1].wildcard.p.value, '*\\\\a\\*b', 'a wildcard escapes the value, not the pattern');
});

test('aggregations become rows; lists, metrics, times, paths and hashes are mapped', () => {
  const rows = flattenAggs({ target: { buckets: [{ key: 'WS-1', doc_count: 7, users: { meta: { list: true }, buckets: [{ key: 'ana' }, { key: '-' }] }, last: { value: 1, value_as_string: '2026-12-05T01:00:00.000Z' } }] } });
  assert.deepEqual(rows, [{ target: 'WS-1', count: 7, users: ['ana'], last: '2026-12-05T01:00:00.000Z' }]);
  const hunt = { columns: [{ field: '_time', key: 'time' }, { field: ['Image', 'process_name'], type: 'process', key: 'process' }, { field: 'Hashes', type: 'hash', key: 'hash' }, { field: 'users', type: 'user', key: 'users' }] };
  assert.deepEqual(rowFor(hunt, { _time: '1796431154.000', Image: 'C:\\Windows\\System32\\cmd.exe', Hashes: `SHA1=00,SHA256=${'AB'.repeat(32)}`, users: ['a', 'b'] }),
    { time: '2026-12-05T00:39:14.000Z', process: 'cmd.exe', hash: 'AB'.repeat(32), users: 'a, b' });
});

test('custom hunt files replace built-in ones, add new searches, and run on Splunk with the gateway limits', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-hunts-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(path.join(dir, 'splunk'), { recursive: true });
  await writeFile(path.join(dir, 'splunk', 'soc.failed-logons.spl'), '# id: soc.failed-logons\n# title: Failed sign-ins (my SOC)\n# tactics: credential-access\n# columns: src_ip:ip Source | failures Failures\nindex=main EventCode=4625 | stats count AS failures by src_ip');
  await writeFile(path.join(dir, 'splunk', 'rdp-external.spl'), '# id: rdp-external\n# title: RDP from outside\n# tactics: initial-access, lateral-movement\n# techniques: T1133\n# columns: _time Time | src_ip:ip Source | host:host Host\nindex=main EventCode=4624 Logon_Type=10');
  await writeFile(path.join(dir, 'splunk', 'broken.spl'), '# id: broken\n# title: Broken\n# tactics: impact\n# columns: x X\nindex=main | sendemail to=x@example.test');

  const searches = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const params = new URLSearchParams(body);
      searches.push({ search: params.get('search'), earliest: params.get('earliest_time') });
      res.end(`${JSON.stringify({ result: { src_ip: '203.0.113.9', failures: '12' } })}\n`);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const config = {
    maskUsers: false,
    splunk: { url: `http://127.0.0.1:${server.address().port}`, token: 'x'.repeat(32) },
    hunt: { builtinDir: path.join(ROOT, 'hunts'), dir, hours: 48, limit: 500, splunk: { processes: '', logons: '', connections: '' } },
  };
  const hunting = createHunting(config, { alertsFor: () => [], log: { warn() {}, info() {} } });
  const info = hunting.describe();
  assert.equal(info.huntFiles.problems.length, 1);
  assert.match(info.huntFiles.problems[0].error, /sendemail/);
  const standard = hunting.standard();
  const failed = standard.find((search) => search.id === 'soc.failed-logons');
  assert.equal(failed.label, 'Failed sign-ins (my SOC)');
  assert.ok(failed.custom && failed.available);
  const rdp = standard.find((search) => search.id === 'rdp-external');
  assert.equal(rdp.tacticCode, 'TA0001');
  assert.ok(standard.findIndex((search) => search.id === 'rdp-external') < standard.findIndex((search) => search.id === 'soc.failed-logons'), 'sorted by ATT&CK tactic');
  // Built-in files that need an unset base search are disabled with the reason.
  assert.match(standard.find((search) => search.id === 'soc.encoded-powershell').reason, /SIEMXR_HUNT_SPLUNK_PROCESSES/);

  const result = await hunting.run('soc.failed-logons');
  assert.equal(searches[0].search, 'search index=main EventCode=4625 | stats count AS failures by src_ip | head 500');
  assert.equal(searches[0].earliest, '-48h');
  assert.deepEqual(result.rows[0].cells, ['203.0.113.9', '12']);
  assert.deepEqual(result.rows[0].entities, [{ type: 'ip', value: '203.0.113.9' }]);
  assert.equal(result.files[0].file, 'custom/splunk/soc.failed-logons.spl');
  await assert.rejects(hunting.run('broken'), /Unknown hunt/);

  // A file with "hours" searches its own, shorter window (the last-hour network hunt), and so
  // does runHuntFile called on its own.
  await writeFile(path.join(dir, 'splunk', 'last-hour.spl'), '# id: last-hour\n# title: Last hour\n# tactics: command-and-control\n# hours: 1\n# columns: host:host Host\nindex=main');
  hunting.reload();
  const hour = await hunting.run('last-hour');
  assert.equal(searches.at(-1).earliest, '-1h');
  assert.equal(hour.window.hours, 1);
  const { runHuntFile } = await import('../services/gateway/src/hunt.mjs');
  await runHuntFile(loadHuntFiles([{ dir, origin: 'custom' }]).hunts.get('last-hour').platforms.splunk, '', config, { hours: 48, limit: 5 });
  assert.equal(searches.at(-1).earliest, '-1h', 'runHuntFile keeps the file window');

  // A new file is picked up on reload (the gateway watches the folder and calls reload).
  await writeFile(path.join(dir, 'splunk', 'new-one.spl'), '# id: new-one\n# title: New one\n# tactics: discovery\n# columns: host:host Host\nindex=main');
  hunting.reload();
  assert.ok(hunting.standard().some((search) => search.id === 'new-one'));
});

test('the hunt folder is watched: adding, then deleting, a file reports a change each time', async (t) => {
  const { watchHuntDirs } = await import('../services/gateway/src/hunt-files.mjs');
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-watch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(path.join(dir, 'splunk'), { recursive: true });
  let changes = 0;
  let wake = () => {};
  const stop = watchHuntDirs([dir, path.join(dir, 'missing')], () => { changes += 1; wake(); }, { debounceMs: 50 });
  t.after(stop);
  const changed = () => new Promise((resolve, reject) => { wake = resolve; setTimeout(() => reject(new Error('no change reported')), 3000).unref(); });
  const file = path.join(dir, 'splunk', 'live.spl');
  let next = changed();
  await writeFile(file, '# id: live\n# title: Live\n# tactics: discovery\n# columns: host:host Host\nindex=main');
  await next;
  assert.equal(changes, 1, 'several events for one write are debounced into one change');
  next = changed();
  await rm(file);
  await next;
  assert.equal(changes, 2);
});
