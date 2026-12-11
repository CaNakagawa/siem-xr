// Content repository (content.mjs, tar.mjs): settings, the archive reader, and the pinned flow
// through the gateway against a fake Forgejo and a GitHub-shaped API on loopback. A commit is
// checked into staging, previewed, and activated by the owner; a moved ref, an invalid file or a
// failing repository never changes the active copy; the token never leaves the repository host.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gunzipSync, gzipSync } from 'node:zlib';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { contentSettings, createContent } from '../services/gateway/src/content.mjs';
import { readTarGz } from '../services/gateway/src/tar.mjs';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { request } from '../packages/connectors/lib/http.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'q'.repeat(40);
const TOKEN = 'CONTENT_TOKEN_MARKER_0123456789';
const SHA = { a: 'a'.repeat(40), b: 'b'.repeat(40), c: 'c'.repeat(40), d: 'd'.repeat(40) };

// ---- A tar.gz writer for the fake repositories ------------------------------------------------

function header(name, size, type = '0', linkname = '') {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
  h.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
  h.write('00000000000\0', 136);
  h.write('        ', 148);
  h.write(type, 156);
  h.write(linkname, 157, 100);
  h.write('ustar\0', 257); h.write('00', 263);
  let sum = 0;
  for (const byte of h) sum += byte;
  h.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  return h;
}
function paxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  let length = body.length + 1;
  while (String(length).length + body.length !== length) length = String(length).length + body.length;
  return `${length}${body}`;
}
/** files: [{ name, body, type, link, pax, raw }] under one top folder, GitHub style (global pax header first). */
function tarGz(files, { top = 'team-content-0123abc', sha = SHA.a } = {}) {
  const blocks = [];
  const add = (name, body, type = '0', link = '') => {
    blocks.push(header(name, body.length, type, link), body, Buffer.alloc((512 - (body.length % 512)) % 512));
  };
  add('pax_global_header', Buffer.from(paxRecord('comment', sha)), 'g');
  add(`${top}/`, Buffer.alloc(0), '5');
  for (const file of files) {
    const name = file.raw ? file.name : `${top}/${file.name}`;
    const body = Buffer.from(file.body ?? '');
    if (file.type === '2' || file.type === '1') { add(name, Buffer.alloc(0), file.type, file.link || 'target'); continue; }
    if (file.pax) { add('PaxHeader', Buffer.from(paxRecord('path', name)), 'x'); add('short-name-ignored', body); continue; }
    if (name.length > 100) { add('././@LongLink', Buffer.from(`${name}\0`), 'L'); add(name.slice(0, 100), body); continue; }
    add(name, body, file.type || '0');
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

const playbook = (id, title = id) => `id: ${id}\ntitle: ${title}\nsteps:\n  - id: a\n    action: do it\n`;
const splunkHunt = (id, title = 'Team sign-ins') => `# id: ${id}\n# title: ${title}\n# indicator: user\n# columns: _time Time | host:host Host\n$base:logons$ user=$user$\n| table _time host\n`;
const elasticHunt = (id, extra = {}) => JSON.stringify({ id, title: 'Team hosts', indicator: 'host', columns: [{ field: '@timestamp', label: 'Time' }], query: { term: { 'host.name': '$host$' } }, ...extra });

// ---- Settings and the archive reader ----------------------------------------------------------

test('content settings: address, ref, folders; GitHub and Forgejo APIs; the token only in a header', () => {
  const gh = contentSettings({ repo: 'https://github.com/team/content', ref: 'v1.0.0' });
  assert.equal(gh.api, 'https://api.github.com/repos/team/content');
  assert.equal(gh.kind, 'github');
  const forgejo = contentSettings({ repo: 'https://git.example.org/team/content.git', ref: 'abc123', path: '/play/books/', huntsPath: 'shared/hunts/', token: TOKEN });
  assert.equal(forgejo.api, 'https://git.example.org/api/v1/repos/team/content');
  assert.equal(forgejo.kind, 'forgejo');
  assert.equal(forgejo.origin, 'https://git.example.org');
  assert.equal(forgejo.path, 'play/books');
  assert.equal(forgejo.huntsPath, 'shared/hunts');
  assert.equal(forgejo.headers.authorization, `token ${TOKEN}`);
  assert.equal(contentSettings({ repo: 'https://github.com/team/content', ref: 'main' }).huntsPath, '', 'hunts only when a folder is named');
  assert.throws(() => contentSettings({ repo: 'https://github.com/team/content' }), /SIEMXR_CONTENT_REF/);
  assert.throws(() => contentSettings({ repo: 'http://git.example.org/team/content', ref: 'v1' }), /plain HTTP/);
  assert.throws(() => contentSettings({ repo: 'https://github.com/team', ref: 'v1' }), /repository address/);
  assert.throws(() => contentSettings({ repo: 'https://github.com/team/content', ref: 'v1', path: '../etc' }), /SIEMXR_CONTENT_PATH/);
  assert.throws(() => contentSettings({ repo: 'https://github.com/team/content', ref: 'v1', huntsPath: 'a/../b' }), /SIEMXR_CONTENT_HUNTS_PATH/);
  assert.throws(() => contentSettings({ repo: 'https://user:pw@github.com/team/content', ref: 'v1' }), /credentials/);
});

test('archive reader: top folder removed, long names, links marked, unsafe paths and damage refused', () => {
  const long = `playbooks/${'x'.repeat(120)}.yaml`;
  const entries = readTarGz(tarGz([
    { name: 'playbooks/a.yaml', body: 'A' },
    { name: long, body: 'L' },
    { name: 'hunts/splunk/p.spl', body: 'P', pax: true },
    { name: 'playbooks/link.yaml', type: '2', link: '/etc/passwd' },
  ]));
  assert.deepEqual(entries.map((entry) => entry.path), ['playbooks/a.yaml', long, 'hunts/splunk/p.spl', 'playbooks/link.yaml']);
  assert.equal(entries[0].body.toString(), 'A');
  assert.equal(entries[3].link, true);
  assert.equal(entries[3].body, null, 'a link is never read or followed');
  assert.equal(readTarGz(tarGz([{ name: 'big.yaml', body: 'z'.repeat(3000) }]), { maxFileBytes: 1000 })[0].body, null, 'too large: no body');

  assert.throws(() => readTarGz(tarGz([{ name: '../escape.yaml', body: 'x' }])), /unsafe path/);
  assert.throws(() => readTarGz(tarGz([{ name: '/etc/passwd', body: 'x', raw: true }])), /unsafe path/);
  assert.throws(() => readTarGz(tarGz([{ name: 'other-top/a.yaml', body: 'x', raw: true }])), /more than one top folder/);
  assert.throws(() => readTarGz(Buffer.from('not gzip')), /not a gzip archive/);
  assert.throws(() => readTarGz(tarGz([{ name: 'a.yaml', body: 'z'.repeat(5000) }]), { maxBytes: 4096 }), /unpacks to more than/);
  assert.throws(() => readTarGz(tarGz([{ name: 'a', body: '1' }, { name: 'b', body: '2' }]), { maxFiles: 1 }), /more than 1 entries/);
  const damaged = Buffer.from(gzipSync(Buffer.concat([header('t/a', 1), Buffer.alloc(511)])));
  const raw = Buffer.from(gunzipSync(damaged));
  raw[0] ^= 1;
  assert.throws(() => readTarGz(gzipSync(raw)), /checksum/);
});

// ---- A fake Forgejo (and GitHub-shaped API) -------------------------------------------------

function fakeForge({ kind = 'forgejo' } = {}) {
  const seen = [];
  const repo = { refs: {}, archives: {}, fail: false, redirectTo: null };
  const server = http.createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization || '', ua: req.headers['user-agent'] });
    const url = new URL(req.url, 'http://x');
    const send = (status, body, headers = {}) => { res.writeHead(status, headers); res.end(body); };
    if (repo.fail) return send(500, '{"message":"boom"}');
    const prefix = kind === 'github' ? '/repos/team/content' : '/api/v1/repos/team/content';
    if (url.pathname === `${prefix}/commits`) {
      const sha = repo.refs[url.searchParams.get('sha')];
      return sha ? send(200, JSON.stringify([{ sha }]), { 'content-type': 'application/json' }) : send(404, '{"message":"not found"}');
    }
    const archive = kind === 'github' ? url.pathname.match(/^\/repos\/team\/content\/tarball\/([0-9a-f]{40})$/) : url.pathname.match(/^\/api\/v1\/repos\/team\/content\/archive\/([0-9a-f]{40})\.tar\.gz$/);
    if (archive && kind === 'github') return send(302, '', { location: repo.redirectTo || `https://codeload.github.com/team/content/legacy.tar.gz/${archive[1]}` });
    if (archive) return repo.archives[archive[1]] ? send(200, repo.archives[archive[1]]) : send(404, '{}');
    const codeload = url.pathname.match(/^\/team\/content\/legacy\.tar\.gz\/([0-9a-f]{40})$/);
    if (codeload && repo.archives[codeload[1]]) return send(200, repo.archives[codeload[1]]);
    return send(404, '{}');
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, seen, repo, url: `http://127.0.0.1:${server.address().port}` })));
}

async function start(t, env = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-content-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const lines = [];
  const put = (...args) => lines.push(args.join(' '));
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { info: put, warn: put, error: put } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const admin = async (method, pathname, body) => {
    const response = await fetch(`${base}${pathname}`, { method, headers: { authorization: `Bearer ${ADMIN}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body && JSON.stringify(body) });
    return { status: response.status, data: await response.json() };
  };
  const { data: { code } } = await admin('POST', '/api/admin/pairings', { name: 'q', analyst: 'ana' });
  const paired = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  const cookie = paired.headers.get('set-cookie').split(';')[0];
  const call = async (method, pathname, body) => {
    const response = await fetch(`${base}${pathname}`, { method, headers: { cookie, ...(body ? { 'content-type': 'application/json', 'x-siemxr-request': '1', origin: base } : {}) }, body: body && JSON.stringify(body) });
    return { status: response.status, data: await response.json() };
  };
  return { gateway, dataDir, lines, admin, call };
}

const until = async (check) => { for (let i = 0; i < 100 && !(await check()); i++) await new Promise((r) => setTimeout(r, 30)); };

// ---- The pinned flow through the gateway ------------------------------------------------------

test('first commit is activated at start; a moved ref changes nothing until checked and activated', async (t) => {
  const forge = await fakeForge();
  t.after(() => forge.server.close());
  forge.repo.refs['v1.0.0'] = SHA.a;
  forge.repo.archives[SHA.a] = tarGz([
    { name: 'playbooks/pb.repo.yaml', body: playbook('pb.repo', 'From the repository') },
    { name: 'playbooks/soc.failed-logons.yaml', body: playbook('soc.failed-logons', 'Team brute force') },
    { name: 'playbooks/README.md', body: 'not a playbook' },
    { name: 'hunts/splunk/team.signins.spl', body: splunkHunt('team.signins') },
    { name: 'hunts/README.md', body: 'docs' },
  ], { sha: SHA.a });
  const { gateway, dataDir, lines, admin, call } = await start(t, {
    SIEMXR_CONTENT_REPO: `${forge.url}/team/content`, SIEMXR_CONTENT_REF: 'v1.0.0', SIEMXR_CONTENT_HUNTS_PATH: 'hunts', SIEMXR_CONTENT_TOKEN: TOKEN,
    SIEMXR_HUNT_SPLUNK_LOGONS: 'index=auth',
  });
  await until(() => gateway.playbooks().playbooks.has('pb.repo'));
  let { data: list } = await call('GET', '/api/playbooks');
  assert.equal(list.repository.active.sha, SHA.a);
  assert.equal(list.repository.active.hunts, 1);
  assert.equal(list.repository.private, true);
  assert.equal(list.playbooks.find((p) => p.id === 'pb.repo').origin, 'repository');
  assert.equal(list.playbooks.find((p) => p.id === 'soc.failed-logons').overrides, 'built-in', 'the repository replaces the shipped example');
  assert.deepEqual((await readdir(path.join(dataDir, 'content', 'hunts', 'splunk'))), ['team.signins.spl']);
  assert.ok(forge.seen.every((r) => r.auth === `token ${TOKEN}` && r.ua === 'siem-xr-gateway'));
  assert.equal(forge.seen.length, 2, 'two requests: the commit, then its archive');

  // The tag moves to a commit with an invalid playbook: nothing changes by itself.
  forge.repo.refs['v1.0.0'] = SHA.b;
  forge.repo.archives[SHA.b] = tarGz([{ name: 'playbooks/pb.repo.yaml', body: 'id: pb.repo\ntitle: broken\n' }, { name: 'hunts/splunk/x.spl', body: 'x' }], { sha: SHA.b });
  const before = forge.seen.length;
  const reloaded = await call('POST', '/api/playbooks/sync', {});
  assert.equal(reloaded.status, 200);
  assert.equal(forge.seen.length, before, 'a headset reload never contacts the repository');
  assert.equal(reloaded.data.repository.active.sha, SHA.a);

  const checked = await admin('POST', '/api/admin/content/check');
  assert.equal(checked.status, 200);
  assert.equal(checked.data.ok, false);
  assert.equal(checked.data.sha, SHA.b);
  assert.ok(checked.data.problems.some((p) => p.file === 'playbooks/pb.repo.yaml'));
  assert.ok(checked.data.problems.some((p) => p.file.startsWith('hunts/splunk/x.spl')));
  const refused = await admin('POST', '/api/admin/content/activate', { sha: SHA.b });
  assert.equal(refused.status, 409);
  assert.equal(gateway.playbooks().playbooks.get('pb.repo').title, 'From the repository', 'the active copy stays');

  // A good commit: preview, then activate.
  forge.repo.refs['v1.0.0'] = SHA.c;
  forge.repo.archives[SHA.c] = tarGz([
    { name: 'playbooks/pb.repo.yaml', body: playbook('pb.repo', 'Second version') },
    { name: 'hunts/splunk/team.signins.spl', body: splunkHunt('team.signins', 'Team sign-ins v2') },
    { name: 'hunts/elastic/team.hosts.json', body: elasticHunt('team.hosts') },
  ], { sha: SHA.c });
  assert.equal((await admin('POST', '/api/admin/content/check')).status, 429, 'one check every 3 seconds');
  await new Promise((r) => setTimeout(r, 3_100));
  const good = await admin('POST', '/api/admin/content/check');
  assert.equal(good.data.ok, true);
  assert.deepEqual(good.data.preview.playbooks, { added: [], changed: ['pb.repo.yaml'], removed: ['soc.failed-logons.yaml'] });
  assert.deepEqual(good.data.preview.hunts, { added: ['elastic/team.hosts.json'], changed: ['splunk/team.signins.spl'], removed: [] });
  assert.match(good.data.huntText['splunk/team.signins.spl'], /\$base:logons\$/, 'the owner reads the query before activating');
  assert.equal(gateway.playbooks().playbooks.get('pb.repo').title, 'From the repository', 'a check activates nothing');
  const { data: listed } = await call('GET', '/api/playbooks');
  assert.ok(!JSON.stringify(listed).includes('$base:logons$'), 'headsets never see query text from the preview');
  const activated = await admin('POST', '/api/admin/content/activate', { sha: SHA.c });
  assert.equal(activated.status, 200);
  assert.equal(activated.data.repository.active.sha, SHA.c);
  assert.equal(gateway.playbooks().playbooks.get('pb.repo').title, 'Second version');
  assert.ok(!gateway.playbooks().playbooks.has('soc.failed-logons') || gateway.playbooks().playbooks.get('soc.failed-logons').origin === 'built-in');
  ({ data: list } = await call('GET', '/api/playbooks'));
  assert.equal(list.repository.active.hunts, 2);

  // The repository fails: the check says so, the active copy stays, the token shows nowhere.
  forge.repo.fail = true;
  await new Promise((r) => setTimeout(r, 3_100));
  const failed = await admin('POST', '/api/admin/content/check');
  assert.equal(failed.data.ok, false);
  assert.match(failed.data.status.error, /HTTP 500/);
  assert.equal(failed.data.status.active.sha, SHA.c);
  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"content_activated"/);
  const everything = JSON.stringify([checked.data, good.data, failed.data, list, lines, audit, await readFile(path.join(dataDir, 'content', 'sync.json'), 'utf8')]);
  assert.ok(!everything.includes(TOKEN));
});

test('repository hunts cannot choose an index, replace gateway hunts or reuse a playbook id', async (t) => {
  const forge = await fakeForge();
  t.after(() => forge.server.close());
  forge.repo.refs.main = SHA.d;
  forge.repo.archives[SHA.d] = tarGz([
    { name: 'hunts/elastic/team.hosts.json', body: elasticHunt('team.hosts', { index: 'secret-*' }) },
    { name: 'hunts/splunk/process.tree.spl', body: splunkHunt('process.tree') },
    { name: 'playbooks/same.id.yaml', body: playbook('same.id') },
    { name: 'playbooks/same.id.yml', body: playbook('same.id') }, // a file is named after its id: .yaml and .yml can still clash
    { name: 'playbooks/link.yaml', type: '2', link: '/etc/passwd' },
  ], { sha: SHA.d });
  const { admin, gateway } = await start(t, { SIEMXR_CONTENT_REPO: `${forge.url}/team/content`, SIEMXR_CONTENT_REF: 'main', SIEMXR_CONTENT_HUNTS_PATH: 'hunts' });
  await until(async () => (await admin('GET', '/api/admin/content')).data.repository.candidate);
  const { data } = await admin('GET', '/api/admin/content');
  assert.equal(data.repository.active, null, 'nothing activated');
  assert.ok(!gateway.playbooks().playbooks.has('same.id'));
  const checked = await admin('POST', '/api/admin/content/check');
  const problems = checked.data.problems.map((p) => `${p.file}: ${p.error}`).join('\n');
  assert.match(problems, /team\.hosts\.json: repository hunts cannot choose an index/);
  assert.match(problems, /process\.tree.*gateway hunt/);
  assert.match(problems, /the id same\.id is used by another file/);
  assert.match(problems, /link\.yaml: a link or special file/);
});

test('GitHub: the archive comes from codeload without the token; another redirect host is refused', async (t) => {
  const forge = await fakeForge({ kind: 'github' });
  t.after(() => forge.server.close());
  forge.repo.refs['v2.0.0'] = SHA.a;
  forge.repo.archives[SHA.a] = tarGz([{ name: 'playbooks/pb.gh.yaml', body: playbook('pb.gh') }], { sha: SHA.a });
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-gh-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = { playbooks: { cacheDir: path.join(dir, 'content', 'playbooks') }, hunt: { cacheDir: path.join(dir, 'content', 'hunts') }, content: { repo: 'https://github.com/team/content', ref: 'v2.0.0', token: TOKEN } };
  const send = (url, options) => request(url.replace('https://api.github.com', forge.url).replace('https://codeload.github.com', forge.url), options);
  const content = createContent(config, { send, log: { warn() {}, info() {} } });
  const status = await content.startup();
  assert.equal(status.active.sha, SHA.a);
  assert.deepEqual(await readdir(config.playbooks.cacheDir), ['pb.gh.yaml']);
  const codeload = forge.seen.find((r) => r.url.startsWith('/team/content/legacy.tar.gz/'));
  assert.ok(codeload, 'the archive came through the redirect');
  assert.equal(codeload.auth, '', 'the token is not sent to the redirect host');
  assert.ok(forge.seen.filter((r) => r.url.startsWith('/repos/')).every((r) => r.auth === `token ${TOKEN}`));

  forge.repo.redirectTo = 'https://attacker.example/x.tar.gz';
  const refused = await content.check();
  assert.equal(refused.ok, false);
  assert.match(refused.status.error, /attacker\.example, which is not allowed/);
  assert.equal(content.status().active.sha, SHA.a);
});

test('without a repository: headset reload and admin check answer 409', async (t) => {
  const { call, admin } = await start(t);
  assert.equal((await call('POST', '/api/playbooks/sync', {})).status, 409);
  assert.equal((await admin('POST', '/api/admin/content/check')).status, 409);
  assert.equal((await admin('GET', '/api/admin/content')).data.repository.configured, false);
});
