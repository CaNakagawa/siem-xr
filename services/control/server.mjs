// Desktop control app, first form (docs/DESKTOP_CONTROL.md): a local
// page on 127.0.0.1, opened in the default browser, that starts and stops the gateway, edits the
// settings file, stores credentials and tests each source.
//
// Access: a browser running as the same account as this page gets a session directly (owner.mjs,
// Linux); otherwise a one-time launch token (in the URL fragment, never sent in a request line) is
// needed. Either is exchanged for an HttpOnly, SameSite=Strict cookie named after the port: browsers share cookies across ports, so two control
// pages on 127.0.0.1 would otherwise replace each other's session. Every API call also needs the X-SIEMXR-Control header,
// the exact Host 127.0.0.1:<port> (against DNS rebinding) and, when present, the same Origin.
// Secret values come in (PUT) and are never sent back. Request bodies are never logged.

import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, loadEnvironment } from '../gateway/src/config.mjs';
import { SETTINGS_GROUPS, SOURCE_SECRETS, checkSettings, readSettings, settingsFile, writeSettings } from '../gateway/src/settings.mjs';
import { buildConnectors } from '../gateway/src/server.mjs';
import { sameAccount } from './owner.mjs';
import { createCredentials } from './credentials.mjs';
import { createLifecycle } from './lifecycle.mjs';
import { PROBE_SOURCES } from './probe.mjs';
import { checkCa, defaultCaPath } from './ca-check.mjs';
import { firewall, firewallRule, isLoopback, judgeListeners, listeners, privateAddresses } from './network.mjs';
import { createQuest } from './quest.mjs';
import { attention, certSummary, summary } from './overview.mjs';
import { realpathSync, statSync } from 'node:fs';
import { contentSettings } from '../gateway/src/content.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROBE = path.join(HERE, 'probe.mjs');
const STATIC = { '/': ['ui/index.html', 'text/html; charset=utf-8'], '/app.js': ['ui/app.js', 'text/javascript; charset=utf-8'], '/style.css': ['ui/style.css', 'text/css; charset=utf-8'] };
const COOKIE_PREFIX = 'siemxr_control_';
const NO_SESSION = 'This page could not confirm it is your account. Open the link printed by npm run control.';
const REPUTATION_NOTICE = {
  abuseipdb: 'AbuseIPDB receives each public IP address you look up.',
  virustotal: 'VirusTotal receives each public IP address, domain or file hash you look up.',
};
const same = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const fail = (status, error, message) => Object.assign(new Error(message || error), { status, error });

/**
 * baseEnv: the environment the gateway is started with (process environment plus .env, without
 * decrypted secrets). The control app reads secrets only to call the gateway's admin API.
 */
export function createControlServer({ baseEnv = process.env, lifecycleOptions = {}, credentialsOptions = {}, probeTimeoutMs = 45000, questOptions = {}, networkOptions = {}, ownerOptions = {} } = {}) {
  let config;
  let appliedEnv;
  let lifecycle;
  const quest = createQuest(questOptions);
  let restartNeeded = false;
  const credentials = createCredentials(baseEnv, credentialsOptions);
  const file = settingsFile(baseEnv);
  function reload() {
    appliedEnv = loadEnvironment(baseEnv).env;
    config = loadConfig({ ...appliedEnv });
    lifecycle = createLifecycle(config, { env: baseEnv, ...lifecycleOptions });
  }
  reload();

  let launch = randomBytes(32).toString('base64url');
  const sessions = new Set();
  let port = 0;
  const cookieName = () => `${COOKIE_PREFIX}${port}`;

  async function body(req) {
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) throw fail(415, 'json_required');
    let text = '';
    for await (const chunk of req) { text += chunk; if (text.length > 64 * 1024) throw fail(413, 'body_too_large'); }
    try { return JSON.parse(text || '{}'); } catch { throw fail(400, 'invalid_json'); }
  }

  function guard(req) {
    if (req.headers.host !== `127.0.0.1:${port}`) throw fail(403, 'wrong_host', 'Open the control page at 127.0.0.1.');
    if (req.headers.origin && req.headers.origin !== `http://127.0.0.1:${port}`) throw fail(403, 'cross_origin');
    if (req.headers['x-siemxr-control'] !== '1') throw fail(403, 'missing_header');
  }
  function session(req) {
    const prefix = `${cookieName()}=`;
    const value = String(req.headers.cookie || '').split(';').map((part) => part.trim()).find((part) => part.startsWith(prefix))?.slice(prefix.length);
    if (!value || ![...sessions].some((known) => same(known, value))) throw fail(401, 'no_session', NO_SESSION);
  }

  function grouped() {
    const saved = readSettings(file);
    return Object.fromEntries(Object.entries(SETTINGS_GROUPS).map(([group, keys]) => [group, Object.fromEntries(keys.map((key) => [key, saved[key] ?? ''])) ]));
  }

  async function state() {
    const gateway = await lifecycle.status();
    let sources = null;
    let sourcesError = null;
    if (gateway.running) { try { sources = await lifecycle.sources(); } catch (error) { sourcesError = error.message; } }
    const secrets = credentials.status();
    const lan = lanMode();
    const configured = PROBE_SOURCES.filter((source) => config[source]);
    const cert = lan ? certSummary(config.tlsCert, config.host) : null;
    const caCheck = lan ? await cachedCa() : null;
    const facts = { gateway, sources, sourcesError, configured, secrets, sourceSecrets: SOURCE_SECRETS, cert, ca: caCheck, restartNeeded: restartNeeded && gateway.running, lan, profile: config.profile, reputation: config.reputation };
    return {
      gateway, sources, sourcesError, settings: grouped(), settingsFile: file, secrets, sourceSecrets: SOURCE_SECRETS, reputationNotice: REPUTATION_NOTICE, restartNeeded: facts.restartNeeded,
      summary: summary(facts), attention: attention(facts),
      // What the gateway uses now for each setting the page does not hold yet (from .env). These keys
      // never hold secrets (checkSettings refuses them in the settings file); shown as placeholders.
      inherited: Object.fromEntries(Object.values(SETTINGS_GROUPS).flat().filter((key) => appliedEnv[key] && !(readSettings(file)[key])).map((key) => [key, String(appliedEnv[key]).slice(0, 300)])),
    };
  }

  // The CA check runs openssl; the page refreshes every 10 s, so reuse the answer until the file changes.
  let caMemo = { key: null, value: null };
  async function cachedCa() {
    let mtime = 0;
    try { mtime = statSync(caPath()).mtimeMs; } catch { /* missing: checkCa says so */ }
    const key = `${caPath()}|${mtime}|${config.host}`;
    if (caMemo.key !== key) caMemo = { key, value: await ca() };
    return caMemo.value;
  }

  async function saveSettings(input) {
    const values = input.values;
    if (!values || typeof values !== 'object') throw fail(400, 'values_required');
    const current = readSettings(file);
    if ('SIEMXR_REPUTATION' in values) {
      const asked = String(values.SIEMXR_REPUTATION).split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);
      const before = String(current.SIEMXR_REPUTATION || '').split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);
      const added = asked.filter((provider) => !before.includes(provider));
      if (added.some((provider) => !REPUTATION_NOTICE[provider])) throw fail(400, 'unknown_provider', 'Reputation providers: abuseipdb, virustotal.');
      if (added.length && input.acknowledgeReputation !== true) throw fail(400, 'acknowledge_required', added.map((provider) => REPUTATION_NOTICE[provider]).join(' '));
      values.SIEMXR_REPUTATION = asked.join(',');
    }
    const merged = { ...current, ...values };
    for (const key of ['SIEMXR_HUNTS_DIR', 'SIEMXR_PLAYBOOKS_DIR']) if (values[key]) checkOwnFolder(key, String(values[key]));
    for (const key of ['SIEMXR_HUNT_ELASTIC_INDEX', 'SIEMXR_HUNT_WAZUH_INDEX']) {
      if (values[key] && !/^[A-Za-z0-9*._,:-]{1,200}$/.test(String(values[key]))) throw fail(400, 'invalid_settings', `${key}: an index pattern such as logs-* (letters, digits, * . _ , : -)`);
    }
    // Check the whole result the way the gateway will read it before writing anything.
    // Connectors check their own rules (https only off loopback, CA files) when built; nothing is contacted.
    try {
      // A secret may be saved after its address: stand-ins let the address and TLS rules be checked now.
      // Missing secrets show as "not set" and fail the source test, never the save.
      const current = loadEnvironment(baseEnv).env;
      const standIns = Object.fromEntries(Object.values(SOURCE_SECRETS).flat().filter((name) => !current[name]).map((name) => [name, 'stand-in']));
      const candidate = loadConfig({ ...standIns, ...current, ...merged, SIEMXR_ADMIN_TOKEN: 'c'.repeat(32) });
      try { buildConnectors(candidate); } catch (error) { if (!/^No source configured/.test(error.message)) throw error; }
      if (candidate.content) contentSettings(candidate.content); // address, ref, folders and CA file; nothing is contacted
      checkSettings(merged);
    } catch (error) { throw fail(400, 'invalid_settings', error.message); }
    writeSettings(file, merged);
    reload();
    restartNeeded = true;
    return { saved: Object.keys(values) };
  }

  /**
   * A folder the owner names for hunts or playbooks: absolute, an existing directory of this
   * account that other accounts cannot change, and not the repository copy (data/content).
   */
  function checkOwnFolder(key, value) {
    if (!path.isAbsolute(value)) throw fail(400, 'invalid_settings', `${key}: an absolute path, such as /srv/siem-xr/hunts`);
    let real, info;
    try { real = realpathSync(value); info = statSync(real); } catch { throw fail(400, 'invalid_settings', `${key}: ${value} does not exist`); }
    if (!info.isDirectory()) throw fail(400, 'invalid_settings', `${key}: ${value} is not a folder`);
    if (typeof process.getuid === 'function' && info.uid !== process.getuid()) throw fail(400, 'invalid_settings', `${key}: ${value} belongs to another account`);
    if (process.platform !== 'win32' && (info.mode & 0o022)) throw fail(400, 'invalid_settings', `${key}: other accounts can change ${value} (chmod go-w)`);
    const copy = path.join(lifecycle.files.dataDir, 'content');
    if (real === copy || real.startsWith(`${copy}${path.sep}`)) throw fail(400, 'invalid_settings', `${key}: that is the repository copy; choose a folder of your own`);
  }

  const lanMode = () => !isLoopback(String(config.host));
  const caPath = () => defaultCaPath(appliedEnv);
  const ca = () => checkCa(caPath(), { address: lanMode() ? config.host : undefined, ...(networkOptions.openssl ? { openssl: networkOptions.openssl } : {}) });

  async function networkState(headset) {
    const listening = await listeners(config.port, networkOptions.exec);
    const wall = await firewall(networkOptions.exec);
    const rule = lanMode() && headset ? firewallRule({ tool: wall.tool, headset, address: config.host, port: config.port }) : null;
    return {
      mode: lanMode() ? 'lan' : 'loopback', host: config.host, port: config.port,
      addresses: privateAddresses(networkOptions.interfaces),
      listeners: { ...listening, problems: listening.checked ? judgeListeners(listening.addresses, lanMode() ? [config.host] : []) : [] },
      firewall: wall, rule,
    };
  }

  async function questState() {
    const adb = await quest.available();
    let devices = [];
    let devicesError = null;
    if (adb.found) { try { devices = await quest.devices(); } catch (error) { devicesError = error.message; } }
    const checked = await ca();
    // The configured CA failed, but gateway-cert.sh's default one may be fine: point to it.
    let suggestion = null;
    const standard = defaultCaPath({ ...appliedEnv, SIEMXR_GATEWAY_CA: '' });
    if (!checked.ok && standard !== checked.file) {
      const other = await checkCa(standard, { address: lanMode() ? config.host : undefined, ...(networkOptions.openssl ? { openssl: networkOptions.openssl } : {}) });
      if (other.ok) suggestion = { file: other.file, validTo: other.validTo };
    }
    return { adb, devices, devicesError, ca: checked, suggestion, mode: lanMode() ? 'lan' : 'loopback', port: config.port, deviceCaPath: '/sdcard/Download/siemxr-gateway-ca.crt' };
  }

  /** Actions that change the headset need { confirm: true } from the page, which asks the user first. */
  async function questAction(serial, action, input) {
    if (input.confirm !== true) throw fail(400, 'confirm_required', 'Confirm on the page first.');
    try {
      if (action === 'push') {
        const checked = await ca();
        if (!checked.ok) throw fail(409, 'ca_not_ok', checked.problems.join(' '));
        if (input.fingerprint !== checked.fingerprint) throw fail(409, 'fingerprint_changed', 'The CA changed since the page showed it. Check it again.');
        return await quest.pushCa(serial, checked);
      }
      if (action === 'install-screen') return await quest.openInstallScreen(serial);
      if (action === 'reverse') {
        if (lanMode()) throw fail(409, 'lan_mode', 'adb reverse is for a gateway on 127.0.0.1. In LAN mode the headset connects over Wi-Fi.');
        return await quest.reverse(serial, config.port);
      }
    } catch (error) {
      if (error.status) throw error;
      throw fail(502, 'adb_failed', error.message);
    }
    throw fail(404, 'not_found');
  }

  function runProbe(input) {
    if (!PROBE_SOURCES.includes(input.source)) throw fail(404, 'unknown_source');
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [PROBE], { env: baseEnv, stdio: ['pipe', 'pipe', 'ignore'] });
      let out = '';
      const timer = setTimeout(() => { child.kill('SIGKILL'); resolve({ source: input.source, state: 'error', errorClass: 'timeout', hint: 'The test took too long.' }); }, probeTimeoutMs);
      child.stdout.on('data', (chunk) => { out += chunk; });
      child.on('error', reject);
      child.on('close', () => {
        clearTimeout(timer);
        try { resolve(JSON.parse(out.trim().split('\n').pop())); } catch { resolve({ source: input.source, state: 'error', errorClass: 'query', hint: 'The test did not finish.' }); }
      });
      child.stdin.end(JSON.stringify({ source: input.source, settings: input.settings || {}, secrets: input.secrets || {} }));
    });
  }

  async function route(req, res, url) {
    const { pathname } = url;
    if (req.method === 'GET' && STATIC[pathname]) {
      if (req.headers.host !== `127.0.0.1:${port}`) throw fail(403, 'wrong_host');
      const [name, type] = STATIC[pathname];
      res.writeHead(200, { 'content-type': type });
      return res.end(await readFile(path.join(HERE, name)));
    }
    if (!pathname.startsWith('/api/')) throw fail(404, 'not_found');
    guard(req);
    if (req.method === 'POST' && pathname === '/api/session') {
      const { launch: given } = await body(req);
      if (given !== undefined && launch && same(given, launch)) launch = null; // one use
      else if (!sameAccount(req, port, ownerOptions)) {
        throw fail(401, given === undefined ? 'not_owner' : 'bad_launch_token', given === undefined ? NO_SESSION : 'This link was already used. Run npm run control again.');
      }
      const token = randomBytes(32).toString('base64url');
      sessions.add(token);
      res.setHeader('set-cookie', `${cookieName()}=${token}; HttpOnly; SameSite=Strict; Path=/`);
      return json(res, 200, { ok: true });
    }
    session(req);
    if (req.method === 'GET' && pathname === '/api/state') return json(res, 200, await state());
    if (req.method === 'POST' && pathname === '/api/gateway/start') { const result = await lifecycle.start(); restartNeeded = false; return json(res, 200, result); }
    if (req.method === 'POST' && pathname === '/api/gateway/stop') return json(res, 200, await lifecycle.stop());
    if (req.method === 'POST' && pathname === '/api/pairing') {
      const input = await body(req);
      const name = String(input.name || 'quest3').trim();
      const analyst = String(input.analyst || '').trim() || name;
      if (!/^[\w .-]{1,40}$/.test(name)) throw fail(400, 'invalid_name', 'Headset name: 1-40 letters, digits, spaces, dots or dashes.');
      if (!/^[\w .@-]{1,64}$/.test(analyst)) throw fail(400, 'invalid_analyst', 'Analyst: 1-64 letters, digits, spaces, dots, dashes or @.');
      if (!(await lifecycle.status()).running) throw fail(409, 'gateway_stopped', 'Start the gateway first.');
      // The code goes only to this page, which shows it; it is never logged here.
      return json(res, 200, await lifecycle.pair({ name, analyst }));
    }
    if (req.method === 'POST' && pathname === '/api/gateway/restart') {
      if ((await lifecycle.status()).running) await lifecycle.stop();
      const result = await lifecycle.start();
      restartNeeded = false;
      return json(res, 200, result);
    }
    if (req.method === 'PUT' && pathname === '/api/settings') return json(res, 200, await saveSettings(await body(req)));
    // Content repository: status, check (download and validate, activates nothing), activate a checked commit.
    if (pathname === '/api/content' || pathname === '/api/content/check' || pathname === '/api/content/activate') {
      const action = pathname === '/api/content' ? 'status' : pathname.slice('/api/content/'.length);
      if ((action === 'status') !== (req.method === 'GET') || !['GET', 'POST'].includes(req.method)) throw fail(405, 'method_not_allowed');
      const sha = action === 'activate' ? String((await body(req)).sha || '') : undefined;
      if (action === 'activate' && !/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(sha)) throw fail(400, 'invalid_sha', 'Activate needs the full commit id that was checked.');
      if (!(await lifecycle.status()).running) throw fail(409, 'gateway_stopped', 'Start the gateway first: it reads the repository.');
      return json(res, 200, await lifecycle.content(action, sha));
    }
    const secret = pathname.match(/^\/api\/secrets\/([A-Z][A-Z0-9_]{1,63})$/);
    if (secret && req.method === 'PUT') {
      const { value } = await body(req);
      let result;
      try { result = credentials.set(secret[1], value); } catch (error) { throw fail(400, 'invalid_secret', error.message); }
      restartNeeded = true;
      return json(res, 200, result);
    }
    if (secret && req.method === 'DELETE') {
      let result;
      try { result = credentials.remove(secret[1]); } catch (error) { throw fail(400, 'invalid_secret', error.message); }
      restartNeeded = true;
      return json(res, 200, result);
    }
    if (req.method === 'GET' && pathname === '/api/network') {
      const headset = url.searchParams.get('headset');
      return json(res, 200, await networkState(headset && /^[\d.]{7,15}$/.test(headset) ? headset : null));
    }
    if (req.method === 'GET' && pathname === '/api/quest') return json(res, 200, await questState());
    const device = pathname.match(/^\/api\/quest\/([A-Za-z0-9][A-Za-z0-9._:%-]{0,90})(?:\/(push|install-screen|reverse))?$/);
    if (device) {
      let serial;
      try { serial = decodeURIComponent(device[1]); } catch { throw fail(400, 'bad_serial'); }
      if (req.method === 'GET' && !device[2]) {
        try { return json(res, 200, { ...(await quest.info(serial)), reverse: await quest.reverseList(serial) }); } catch (error) { throw error.status ? error : fail(502, 'adb_failed', error.message); }
      }
      if (req.method === 'POST' && device[2]) return json(res, 200, await questAction(serial, device[2], await body(req)));
    }
    const test = pathname.match(/^\/api\/test\/([a-z]+)$/);
    if (test && req.method === 'POST') return json(res, 200, await runProbe({ ...(await body(req)), source: test[1] }));
    throw fail(404, 'not_found');
  }

  const server = http.createServer(async (req, res) => {
    res.setHeader('content-security-policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('cache-control', 'no-store');
    res.setHeader('cross-origin-resource-policy', 'same-origin');
    try {
      await route(req, res, new URL(req.url, 'http://127.0.0.1'));
    } catch (error) {
      if (!res.headersSent) json(res, error.status || 500, { error: error.error || 'failed', message: String(error.message || '').slice(0, 600) });
    }
  });

  return {
    async listen(wanted = 0) {
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(wanted, '127.0.0.1', resolve); });
      port = server.address().port;
      return { port, url: `http://127.0.0.1:${port}/#launch=${launch}` };
    },
    close: () => new Promise((resolve) => server.close(resolve)),
    get lifecycle() { return lifecycle; },
  };
}

function json(res, status, value) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(value));
}
