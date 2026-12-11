// Content repository: the gateway reads playbooks, and hunts when SIEMXR_CONTENT_HUNTS_PATH is
// set, from one commit of a GitHub or Forgejo/Gitea repository. The headset never talks to the
// repository: it gets the content from the gateway, already checked.
//
// Off unless SIEMXR_CONTENT_REPO is set. Read only, two requests per check: the commit that
// SIEMXR_CONTENT_REF names now, then the archive of that commit. The token (SIEMXR_CONTENT_TOKEN,
// credential store) goes only to the repository host, never to a redirect host. HTTPS only,
// except loopback (the connectors' rule).
//
// Pinned to a commit: a check downloads and validates the commit into a staging folder and shows
// what would change; only Activate (the owner, on the control page) swaps it in. A branch or tag
// that moves later changes nothing until the owner checks and activates again. A failed check or
// an invalid file never replaces the active copy. The first commit is activated by itself when
// nothing is active yet, so an existing playbooks-only setup keeps working.

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { checkBaseUrl, loadCa, request } from '../../../packages/connectors/lib/http.mjs';
import { PLAYBOOK_LIMITS, loadPlaybooks } from './playbooks.mjs';
import { PLATFORMS, loadHuntFiles } from './hunt-files.mjs';
import { readTarGz } from './tar.mjs';

const REF = /^(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;
const SUBPATH = /^(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$/;
const FILE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ya?ml$/;
const HUNT_FILE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(spl|kql|json)$/;
const SHA = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
export const CONTENT_LIMITS = { archiveBytes: 20 * 1024 * 1024, unpackedBytes: 50 * 1024 * 1024, huntFiles: 2000, huntBytes: 64 * 1024, previewText: 2000 };

/** Checks the settings; returns { api, kind, origin, display, ref, path, huntsPath, headers, ca }. Throws with the variable to fix. */
export function contentSettings(content) {
  const base = new URL(checkBaseUrl(content.repo, 'SIEMXR_CONTENT_REPO'));
  const parts = base.pathname.split('/').filter(Boolean);
  if (parts.length !== 2) throw new Error('SIEMXR_CONTENT_REPO: the repository address, e.g. https://github.com/<owner>/<repo>');
  const [owner, name] = [parts[0], parts[1].replace(/\.git$/, '')];
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(name)) throw new Error('SIEMXR_CONTENT_REPO: owner and repository names have letters, digits, dots, dashes and underscores');
  if (!REF.test(content.ref || '')) throw new Error('SIEMXR_CONTENT_REF: the tag, branch or commit to read (e.g. v1.0.0); the gateway pins the commit it names when you activate it');
  const subpath = String(content.path || 'playbooks').replace(/^\/+|\/+$/g, '');
  if (!SUBPATH.test(subpath)) throw new Error('SIEMXR_CONTENT_PATH: a folder inside the repository, e.g. playbooks');
  const huntsPath = String(content.huntsPath || '').replace(/^\/+|\/+$/g, '');
  if (huntsPath && !SUBPATH.test(huntsPath)) throw new Error('SIEMXR_CONTENT_HUNTS_PATH: a folder inside the repository, e.g. hunts');
  const github = base.hostname === 'github.com' || base.hostname === 'www.github.com';
  const api = github ? `https://api.github.com/repos/${owner}/${name}` : `${base.origin}/api/v1/repos/${owner}/${name}`;
  const headers = { accept: github ? 'application/vnd.github+json' : 'application/json', 'user-agent': 'siem-xr-gateway' };
  if (content.token) headers.authorization = `token ${content.token}`;
  return { api, kind: github ? 'github' : 'forgejo', origin: base.origin, display: `${base.host}/${owner}/${name}`, ref: content.ref, path: subpath, huntsPath, headers, ca: loadCa(content.caFile) };
}

const sha256 = (body) => createHash('sha256').update(body).digest('hex');
const fail = (message, statusCode = 409) => Object.assign(new Error(message), { statusCode });

/** Added, changed and removed names between two lists of { name, sha256 }. */
function changes(before = [], after = []) {
  const old = new Map(before.map((file) => [file.name, file.sha256]));
  const now = new Map(after.map((file) => [file.name, file.sha256]));
  return {
    added: [...now.keys()].filter((name) => !old.has(name)),
    changed: [...now.keys()].filter((name) => old.has(name) && old.get(name) !== now.get(name)),
    removed: [...old.keys()].filter((name) => !now.has(name)),
  };
}

/** Replace folder `to` with folder `from` (rename beside, then swap): a reader never sees half of it. */
function swap(from, to) {
  const old = `${to}.old-${process.pid}`;
  rmSync(old, { recursive: true, force: true });
  try { renameSync(to, old); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  renameSync(from, to);
  rmSync(old, { recursive: true, force: true });
}

/**
 * The content repository of one gateway. Playbooks go to config.playbooks.cacheDir, hunts to
 * config.hunt.cacheDir. `send` is replaceable in tests; `knownHunts` (id -> { kind, types }) and
 * `isReserved` (id -> bool) come from the hunting engine, to check playbook steps and hunt ids.
 */
export function createContent(config, { send = request, log = console, knownHunts = () => new Map(), isReserved = () => false } = {}) {
  const playbooksDir = config.playbooks.cacheDir;
  const huntsDir = config.hunt?.cacheDir || null;
  const root = path.dirname(playbooksDir);
  const metaFile = path.join(root, 'sync.json');
  const staging = path.join(root, `.staging-${process.pid}`);
  let settings = null;
  let settingsError = null;
  if (config.content) {
    try { settings = contentSettings(config.content); } catch (error) { settingsError = error.message; }
  }
  let meta = null;
  try { meta = JSON.parse(readFileSync(metaFile, 'utf8')); } catch { /* never synced */ }
  let lastError = settingsError;
  let candidate = null;
  let running = null;

  const enc = (value) => encodeURIComponent(value);
  const commitsUrl = () => (settings.kind === 'github'
    ? `${settings.api}/commits?sha=${enc(settings.ref)}&per_page=1`
    : `${settings.api}/commits?sha=${enc(settings.ref)}&limit=1&stat=false&verification=false&files=false`);
  const archiveUrl = (sha) => (settings.kind === 'github' ? `${settings.api}/tarball/${sha}` : `${settings.api}/archive/${sha}.tar.gz`);

  async function resolveCommit() {
    const response = await send(commitsUrl(), { headers: settings.headers, ca: settings.ca, timeoutMs: 20000, maxBytes: 2 * 1024 * 1024 });
    let list = null;
    try { list = JSON.parse(response.body); } catch { /* reported below */ }
    const sha = Array.isArray(list) ? String(list[0]?.sha || '') : '';
    if (!SHA.test(sha)) throw new Error(`${settings.ref} is not a tag, branch or commit in ${settings.display}`);
    return sha;
  }

  async function download(sha) {
    const options = { timeoutMs: 60000, maxBytes: CONTENT_LIMITS.archiveBytes, redirect: 'return' };
    const first = await send(archiveUrl(sha), { ...options, headers: settings.headers, ca: settings.ca });
    if (!first.location) return first.raw;
    // GitHub sends the archive from codeload.github.com; Forgejo may send it from its own host.
    const next = new URL(first.location);
    const sameHost = next.origin === settings.origin || next.origin === new URL(settings.api).origin;
    const allowed = settings.kind === 'github' ? next.origin === 'https://codeload.github.com' : sameHost;
    if (!allowed) throw new Error(`the repository sent the download to ${next.host}, which is not allowed`);
    // The token stays with the repository host: a redirect URL carries its own short-lived access.
    const headers = sameHost ? settings.headers : { accept: '*/*', 'user-agent': settings.headers['user-agent'] };
    const second = await send(next.href, { ...options, headers, ca: sameHost ? settings.ca : undefined });
    if (second.location) throw new Error('the repository redirected the download more than once');
    return second.raw;
  }

  async function checkOnce() {
    const sha = await resolveCommit();
    const entries = readTarGz(await download(sha), { maxBytes: CONTENT_LIMITS.unpackedBytes });
    rmSync(staging, { recursive: true, force: true });
    mkdirSync(path.join(staging, 'playbooks'), { recursive: true, mode: 0o700 });
    mkdirSync(path.join(staging, 'hunts'), { recursive: true, mode: 0o700 });
    const problems = [];
    const notes = [];
    const files = { playbooks: [], hunts: [] };
    const seen = { playbooks: false, hunts: false };
    for (const entry of entries) {
      if (entry.path.startsWith(`${settings.path}/`)) {
        seen.playbooks = true;
        const name = entry.path.slice(settings.path.length + 1);
        if (name.includes('/') || !/\.ya?ml$/.test(name)) continue; // sub-folders and other files are not playbooks
        const shown = `${settings.path}/${name}`;
        if (!FILE.test(name)) { problems.push({ file: shown, error: 'the file name has characters a playbook file cannot use' }); continue; }
        if (entry.link || entry.special) { problems.push({ file: shown, error: 'a link or special file, not a regular file' }); continue; }
        if (!entry.body || entry.size > PLAYBOOK_LIMITS.bytes) { problems.push({ file: shown, error: `larger than ${PLAYBOOK_LIMITS.bytes} bytes` }); continue; }
        if (files.playbooks.length >= PLAYBOOK_LIMITS.files) { problems.push({ file: shown, error: `more than ${PLAYBOOK_LIMITS.files} playbook files` }); continue; }
        writeFileSync(path.join(staging, 'playbooks', name), entry.body, { mode: 0o600 });
        files.playbooks.push({ name, sha256: sha256(entry.body) });
      }
      if (settings.huntsPath && entry.path.startsWith(`${settings.huntsPath}/`)) {
        seen.hunts = true;
        const [platform, name, ...deeper] = entry.path.slice(settings.huntsPath.length + 1).split('/');
        if (deeper.length || !name || !Object.hasOwn(PLATFORMS, platform) || !name.endsWith(PLATFORMS[platform])) continue; // not a hunt file
        const shown = `${settings.huntsPath}/${platform}/${name}`;
        if (!HUNT_FILE.test(name)) { problems.push({ file: shown, error: 'the file name has characters a hunt file cannot use' }); continue; }
        if (entry.link || entry.special) { problems.push({ file: shown, error: 'a link or special file, not a regular file' }); continue; }
        if (!entry.body || entry.size > CONTENT_LIMITS.huntBytes) { problems.push({ file: shown, error: `larger than ${CONTENT_LIMITS.huntBytes} bytes` }); continue; }
        if (files.hunts.length >= CONTENT_LIMITS.huntFiles) { problems.push({ file: shown, error: `more than ${CONTENT_LIMITS.huntFiles} hunt files` }); continue; }
        mkdirSync(path.join(staging, 'hunts', platform), { recursive: true, mode: 0o700 });
        writeFileSync(path.join(staging, 'hunts', platform, name), entry.body, { mode: 0o600 });
        files.hunts.push({ name: `${platform}/${name}`, sha256: sha256(entry.body) });
      }
    }
    if (!seen.playbooks) (files.hunts.length ? notes : problems).push({ file: settings.path, error: `no such folder in the repository at ${sha.slice(0, 12)}` });
    if (settings.huntsPath && !seen.hunts) problems.push({ file: settings.huntsPath, error: `no such folder in the repository at ${sha.slice(0, 12)}` });

    // Validate everything the way the gateway will load it, before anything is activated.
    const huntSet = loadHuntFiles([{ dir: path.join(staging, 'hunts'), origin: 'repository' }]);
    for (const problem of huntSet.problems) problems.push({ file: problem.file.replace(/^repository\//, `${settings.huntsPath}/`), error: problem.error });
    for (const hunt of huntSet.hunts.values()) {
      if (isReserved(hunt.id)) problems.push({ file: `${settings.huntsPath}/${Object.values(hunt.platforms)[0].platform}/${hunt.id}`, error: `"${hunt.id}" is a gateway hunt and cannot be replaced by a file` });
      for (const one of Object.values(hunt.platforms)) {
        if (one.index !== undefined) problems.push({ file: one.file.replace(/^repository\//, `${settings.huntsPath}/`), error: 'repository hunts cannot choose an index: the owner sets it (SIEMXR_HUNT_ELASTIC_INDEX, SIEMXR_HUNT_WAZUH_INDEX)' });
      }
    }
    const known = new Map([...knownHunts(), ...[...huntSet.hunts.values()].map((hunt) => [hunt.id, { kind: hunt.indicator ? 'pivot' : 'standard', types: hunt.indicator ? [hunt.indicator] : [], label: hunt.title }])]);
    const playbookSet = loadPlaybooks([{ dir: path.join(staging, 'playbooks'), origin: 'repository' }], { knownHunts: known });
    for (const problem of playbookSet.problems) problems.push({ file: `${settings.path}/${problem.file}`, error: problem.error });
    for (const playbook of playbookSet.playbooks.values()) {
      if (playbook.overrides === 'repository') problems.push({ file: `${settings.path}/${playbook.file}`, error: `the id ${playbook.id} is used by another file in the same folder` });
    }

    const active = meta ? { playbooks: meta.playbooks || meta.files?.filter((file) => file.sha256) || [], hunts: meta.hunts || [] } : { playbooks: [], hunts: [] };
    const preview = { playbooks: changes(active.playbooks, files.playbooks), hunts: changes(active.hunts, files.hunts) };
    // The query text of new and changed hunts, for the owner to read before activating.
    const huntText = Object.fromEntries([...preview.hunts.added, ...preview.hunts.changed].slice(0, 100)
      .map((name) => [name, readFileSync(path.join(staging, 'hunts', name), 'utf8').slice(0, CONTENT_LIMITS.previewText)]));
    candidate = { sha, at: new Date().toISOString(), files, problems: problems.slice(0, 200), notes, preview, huntText };
    return candidate;
  }

  function activateChecked(sha) {
    if (!candidate || candidate.sha !== sha) throw fail('Check the repository first: that commit is not the one checked.');
    if (candidate.problems.length) throw fail(`Commit ${sha.slice(0, 12)} has ${candidate.problems.length} problem(s); it was not activated.`);
    swap(path.join(staging, 'playbooks'), playbooksDir);
    if (huntsDir) swap(path.join(staging, 'hunts'), huntsDir);
    rmSync(staging, { recursive: true, force: true });
    meta = {
      repo: settings.display, ref: settings.ref, sha, path: settings.path, huntsPath: settings.huntsPath, at: new Date().toISOString(),
      playbooks: candidate.files.playbooks, hunts: candidate.files.hunts,
    };
    writeFileSync(`${metaFile}.tmp`, `${JSON.stringify(meta, null, 1)}\n`, { mode: 0o600 });
    renameSync(`${metaFile}.tmp`, metaFile);
    candidate = null;
    return meta;
  }

  const sameSource = () => meta && settings && meta.repo === settings.display && meta.path === settings.path && (meta.huntsPath || '') === settings.huntsPath;

  return {
    configured: Boolean(config.content),
    /** Download and validate the commit the ref names now; activate nothing. Never throws. */
    async check() {
      if (!settings) return { ok: false, status: this.status() };
      running ||= checkOnce().then(() => { lastError = null; }, (error) => {
        // The request helper leaves headers out of its errors, so the token never shows here.
        lastError = String(error.message).slice(0, 300);
        candidate = null;
        rmSync(staging, { recursive: true, force: true });
        log.warn?.(`[content] check of ${settings.display}@${settings.ref} failed: ${lastError}`);
      }).finally(() => { running = null; });
      await running;
      if (!candidate) return { ok: false, status: this.status() };
      const { sha, problems, notes, preview, huntText } = candidate;
      return { ok: problems.length === 0, sha, problems, notes, preview, huntText, status: this.status() };
    },
    /** Swap in the checked commit `sha`. Throws (409) when it was not checked or has problems. */
    activate(sha) {
      if (!settings) throw fail('No content repository is set (SIEMXR_CONTENT_REPO).');
      if (!SHA.test(String(sha || ''))) throw fail('Activate needs the full commit id that was checked.', 400);
      activateChecked(sha);
      log.info?.(`[content] activated ${settings.display}@${sha.slice(0, 12)}`);
      return this.status();
    },
    /** At start: activate the first commit when nothing is active yet; never move to a new commit. */
    async startup() {
      if (!settings) return this.status();
      if (meta?.sha) {
        if (!sameSource() || meta.ref !== settings.ref) log.info?.(`[content] the active copy is ${meta.repo}@${meta.sha.slice(0, 12)}; check and activate on the control page to change it`);
        return this.status();
      }
      const result = await this.check();
      if (result.ok) {
        activateChecked(result.sha);
        log.info?.(`[content] first copy activated: ${settings.display}@${result.sha.slice(0, 12)}`);
      } else if (result.problems?.length) {
        log.warn?.(`[content] ${settings.display}@${result.sha.slice(0, 12)} not activated: ${result.problems.length} problem(s), see the control page`);
      }
      return this.status();
    },
    /** Where the content comes from, what is active and what was checked; no token, no file contents. */
    status() {
      if (!config.content) return { configured: false };
      const active = meta ? {
        repo: meta.repo, ref: meta.ref, sha: meta.sha || null, at: meta.at,
        playbooks: (meta.playbooks || meta.files?.filter((file) => file.sha256) || []).length, hunts: (meta.hunts || []).length,
      } : null;
      return {
        configured: true,
        repo: settings?.display || null, ref: settings?.ref || config.content.ref || null, kind: settings?.kind || null,
        path: settings?.path || null, huntsPath: settings?.huntsPath || '', private: Boolean(config.content.token),
        active,
        lastSync: sameSource() ? meta.at : null,
        files: active?.playbooks ?? 0,
        ...(meta && settings && !sameSource() ? { stale: `the active copy is from ${meta.repo}@${(meta.sha || meta.ref).slice(0, 12)}` } : {}),
        ...(candidate ? { candidate: { sha: candidate.sha, at: candidate.at, problems: candidate.problems.length, ready: candidate.problems.length === 0 && candidate.sha !== meta?.sha } } : {}),
        ...(lastError ? { error: lastError } : {}),
      };
    },
  };
}
