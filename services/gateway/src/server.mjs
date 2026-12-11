// SIEM XR gateway: polls the configured sources, normalizes their alerts, and serves them
// to paired headsets (REST + Server-Sent Events) together with the WebXR app.
//
// The headset never receives SIEM credentials. It authenticates with a session cookie it
// obtained by entering a one-time pairing code; administrators create codes from the
// gateway host with `npm run pair`.

import http from 'node:http';
import { randomUUID } from 'node:crypto';
import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { buildGraph, maskAlert, SEVERITY_RANK, STATUSES } from '../../../packages/schema/index.mjs';
import { createSplunkConnector } from '../../../packages/connectors/splunk.mjs';
import { createElasticConnector } from '../../../packages/connectors/elastic.mjs';
import { createEdrLabConnector } from '../../../packages/connectors/edr-lab.mjs';
import { createFixtureConnector } from '../../../packages/connectors/fixtures.mjs';
import { createWazuhConnector } from '../../../packages/connectors/wazuh.mjs';
import { createSentinelConnector } from '../../../packages/connectors/sentinel.mjs';
import { loadConfig, needsAdminListener } from './config.mjs';
import { analystOf, digest, lockDataDir, openState, safeEqual } from './state.mjs';

import { createDesktop, inputMessage } from './desktop.mjs';
import { createHunting, isReservedHunt } from './hunt.mjs';
import { watchHuntDirs } from './hunt-files.mjs';
import { loadPlaybooks, playbookSummary, suggestPlaybooks } from './playbooks.mjs';
import { createContent } from './content.mjs';
import { createShell, shellInput } from './shell.mjs';
import { ANALYST_PATTERN, openCases, caseTimeline, caseReport } from './cases.mjs';
import { createAssistant } from './ai.mjs';
import { fitTriage, triage, triageHuntCount, TRIAGE_LIMITS } from './triage.mjs';
import { createOidc } from './oidc.mjs';
import { openLayouts, sanitizeLayout } from './layout.mjs';
import { classifySourceError, cleanSourceError, newestAlertTime } from './source-status.mjs';
import { cleanTriage } from '../../../apps/xr/src/triage-reasons.js';
export const VERSION = '1.1.0';
const COOKIE = 'siemxr_session';
const HUNTS_PER_MINUTE = 30; // per session, hunts and triage hunts together (docs/HUNTING.md)
const OIDC_COOKIE = 'siemxr_oidc';
const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json',
};

// Everything the app loads is same-origin, three.js included (vendored in apps/xr/vendor/).
const SECURITY_HEADERS = {
  'content-security-policy': [
    "default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data: blob:",
    "connect-src 'self'", "font-src 'self'", "manifest-src 'self'", "worker-src 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'",
  ].join('; '),
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'permissions-policy': 'xr-spatial-tracking=(self), camera=(), microphone=(self), geolocation=()', // microphone: opt-in voice commands (voice.js)
};

export function buildConnectors(config) {
  const connectors = [];
  if (config.exampleAlerts > 0) connectors.push(createFixtureConnector({ file: config.fixtureFile, limit: config.exampleAlerts, source: 'examples' }));
  if (config.splunk) {
    const splunk = createSplunkConnector(config.splunk);
    if (splunk.defaultCa && config.enterprise) throw new Error("SIEMXR_ENTERPRISE=true: Splunk's default SplunkCommonCA is not accepted; give Splunk a certificate from your own CA");
    connectors.push(splunk);
  }
  if (config.elastic) connectors.push(createElasticConnector(config.elastic));
  if (config.edrLab) connectors.push(createEdrLabConnector(config.edrLab));
  if (config.wazuh) connectors.push(createWazuhConnector(config.wazuh));
  if (config.sentinel) connectors.push(createSentinelConnector(config.sentinel));
  if (connectors.length === 0) throw new Error('No source configured: set SPLUNK_URL, ELASTIC_URL, WAZUH_URL, SENTINEL_WORKSPACE_ID, EDR_LAB_URL, or SIEMXR_FIXTURES=true');
  return connectors;
}

export async function createGateway(config, { connectors = buildConnectors(config), log = console, createHuntingEngine = createHunting } = {}) {
  const qrInstance = randomUUID();
  const store = await openState(config.dataDir);
  const releaseLock = lockDataDir(config.dataDir);
  const desktop = createDesktop(config, store);
  const shell = createShell(config, store);
  const alerts = new Map();
  const sources = new Map(connectors.map((connector) => [connector.name, { ...connector.describe(), ok: null, lastRun: null, lastSuccessAt: null, lastError: null, errorClass: null, count: 0, newestAt: null }]));
  const clients = new Set();
  const failedPairing = new Map();
  // Every failed code from any address, so many addresses on a shared network cannot try
  // codes in parallel: after PAIRING_GLOBAL_LIMIT failures in 10 minutes, pairing pauses.
  let failedPairingAll = [];
  const PAIRING_GLOBAL_LIMIT = 30;
  // Idle sign-out: a session with no request from its headset for config.idleMinutes ends.
  // The headset reports presence every 15 s while it is worn, and stops when it is taken off.
  const lastSeen = new Map(); // session token -> time of its last request
  const idleExpired = (token) => config.idleMinutes > 0 && lastSeen.has(token) && Date.now() - lastSeen.get(token) > config.idleMinutes * 60_000;
  const maskSalt = digest(`mask|${config.adminToken}`);
  let pollTimer = null;
  let heartbeatTimer = null;

  const viewWithStatus = (alert, local) => {
    const withStatus = local ? { ...alert, status: local.status, statusBy: local.by, statusAt: local.at, statusRevision: local.revision ?? 0, ...(local.verdict ? { statusVerdict: local.verdict } : {}), ...(local.reason ? { statusReason: local.reason } : {}) } : alert;
    return config.maskUsers ? maskAlert(withStatus, maskSalt) : withStatus;
  };

  const view = (alert) => viewWithStatus(alert, store.state.statuses[alert.id]);
  // Hunts see real values (masking is applied to what they return) and the current status.
  const hunting = createHuntingEngine(config, { // tests may wrap the engine (slow hunts, say)
    maskSalt,
    log,
    alertsFor: () => [...alerts.values()].map((alert) => ({ ...alert, status: store.state.statuses[alert.id]?.status || alert.status })),
  });
  // Hunt files: a change in hunts/ or SIEMXR_HUNTS_DIR reloads the catalogue and tells the headsets.
  const stopHuntWatch = hunting.watch(() => {
    const { hunts, problems } = hunting.reload();
    log.info?.(`[hunt] hunt files reloaded: ${hunts} hunt(s), ${problems.length} problem(s)`);
    broadcast('hunts', { hunts, problems: problems.length });
    reloadPlaybooks(); // playbook steps name hunts
  });
  // Playbooks (playbooks.mjs): shipped examples, then the content repository copy, then the
  // owner's folder; a change in either folder, a sync or a hunt change reloads them.
  const playbookDirs = [
    { dir: config.playbooks?.builtinDir, origin: 'built-in' },
    { dir: config.playbooks?.cacheDir, origin: 'repository' },
    { dir: config.playbooks?.dir, origin: 'local' },
  ].filter((entry) => entry.dir);
  let playbookSet = { playbooks: new Map(), problems: [] };
  function reloadPlaybooks({ announce = true } = {}) {
    playbookSet = loadPlaybooks(playbookDirs, { knownHunts: hunting.known() });
    for (const problem of playbookSet.problems) log.warn?.(`[playbooks] ${problem.origin}/${problem.file}: ${problem.error}`);
    if (announce) broadcast('playbooks', { playbooks: playbookSet.playbooks.size, problems: playbookSet.problems.length });
    return playbookSet;
  }
  // The owner's folder is created (owner-only) so that adding the first playbook is noticed.
  if (config.playbooks?.dir) { try { mkdirSync(config.playbooks.dir, { recursive: true, mode: 0o700 }); } catch { /* read-only data dir: playbooks load at start only */ } }
  reloadPlaybooks({ announce: false });
  const stopPlaybookWatch = watchHuntDirs(playbookDirs.filter((entry) => entry.origin !== 'repository').map((entry) => entry.dir), () => reloadPlaybooks());
  const content = createContent(config, { log, knownHunts: () => hunting.known(), isReserved: isReservedHunt });
  let lastContentCheck = 0;
  /** After an activation: hunts first (playbook steps name hunts), then playbooks; tell the headsets. */
  function reloadContent() {
    const { hunts, problems } = hunting.reload();
    broadcast('hunts', { hunts, problems: problems.length });
    return reloadPlaybooks();
  }
  const huntRate = new Map(); // session token -> recent hunt times (reserved before a hunt or triage runs)
  const assistant = createAssistant(config.ai || {});
  const oidc = createOidc(config.oidc || null);
  const aiRate = new Map(); // session token -> recent questions
  const cases = await openCases(config.dataDir, store.audit);
  const layouts = await openLayouts(config.dataDir); // the default room layout (0.9.3)
  // Shared room: who else is in the room, what they look at, and which case they have open.
  // In memory only; an entry lapses PRESENCE_TTL after the device's last report.
  const presence = new Map(); // deviceId -> { deviceId, name, mode, alertId, caseId, at }
  const PRESENCE_TTL = 30_000;
  // A case id is shown only to devices whose analyst may open that case.
  const presenceList = (viewer) => [...presence.values()].map(({ at, ...rest }) => ({ ...rest, caseId: rest.caseId && viewer && cases.canRead(rest.caseId, viewer) ? rest.caseId : null, seenAt: new Date(at).toISOString() }));
  const prunePresence = () => {
    let changed = false;
    for (const [id, entry] of presence) if (Date.now() - entry.at > PRESENCE_TTL || !store.state.devices.some((d) => d.id === id && !d.revokedAt)) { presence.delete(id); changed = true; }
    if (changed) broadcast('presence', (viewer) => ({ present: presenceList(viewer) }));
  };
  // Case changes reach only the devices whose analyst may open that case.
  const caseChanged = (item, device) => broadcast('case', (viewer) => (cases.access(item, viewer)
    ? { id: item.id, revision: item.revision, title: item.title, by: analystOf(device), deviceId: device.id } : undefined));

  /** Send an event to every live session. `data` may be a function of the receiving device (undefined skips it). */
  const broadcast = (event, data) => {
    const shared = typeof data === 'function' ? null : `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of clients) {
      const auth = idleExpired(client.token) ? null : store.deviceForSession(client.token);
      if (!auth) { client.res.end(); clients.delete(client); continue; }
      if (shared) { client.res.write(shared); continue; }
      const own = data(auth.device);
      if (own !== undefined) client.res.write(`event: ${event}\ndata: ${JSON.stringify(own)}\n\n`);
    }
  };
  const actor = (device) => ({ deviceId: device.id, analyst: analystOf(device) });
  // What this headset may use: the palm menu shows only these (scene/menu.js).
  const features = (device) => ({
    profile: config.profile,
    ai: assistant.enabled,
    voice: config.profile !== 'v1',
    desktop: device.desktop === true && desktop.ready(),
    shell: device.shell === true && shell.ready(),
    reputation: Boolean(config.hunt.abuseipdbKey || config.hunt.virustotalKey),
    lead: device.role === 'lead',
    // Training mode (chosen on the device): the labelled example alerts exist only when the owner keeps them.
    training: config.exampleAlerts > 0,
    playbooks: playbookSet.playbooks.size > 0,
  });

  // Retention (0.9.7): closed cases, orphaned reports and stale local statuses, at start and twice a day.
  async function expire() {
    if (!config.retentionDays) return;
    const removed = await cases.expire(config.retentionDays);
    const statuses = await store.pruneStatuses(config.retentionDays, new Set(alerts.keys()));
    const triaged = await store.pruneTriage(config.retentionDays);
    if (removed.cases || removed.reports || statuses || triaged) log.warn?.(`[retention] removed ${removed.cases} case(s), ${removed.reports} report(s), ${statuses} status(es), ${triaged} triage log entr${triaged === 1 ? 'y' : 'ies'} older than ${config.retentionDays} days`);
  }
  let retentionTimer = null;

  async function pollOnce() {
    const fresh = [];
    let healthChanged = false;
    await Promise.all(connectors.map(async (connector) => {
      const source = sources.get(connector.name);
      const previousHealth = source.ok;
      try {
        const found = await connector.fetchAlerts({ lookbackMinutes: config.lookbackMinutes, limit: 500 });
        for (const alert of found) {
          if (!alerts.has(alert.id)) fresh.push(alert);
          alerts.set(alert.id, alert);
        }
        const now = new Date().toISOString();
        // newestAt tells "receiving data" apart from "connected, nothing recent" (source-status.mjs).
        Object.assign(source, { ok: true, lastRun: now, lastSuccessAt: now, lastError: null, errorClass: null, count: found.length, newestAt: newestAlertTime(found) || source.newestAt || null });
      } catch (error) {
        Object.assign(source, { ok: false, lastRun: new Date().toISOString(), lastError: cleanSourceError(error.message), errorClass: classifySourceError(error) });
        log.warn?.(`[source ${connector.name}] ${source.lastError}`);
      }
      if (previousHealth !== source.ok) healthChanged = true;
    }));
    if (healthChanged) broadcast('sources', { sources: [...sources.values()] });
    if (alerts.size > config.maxAlerts) {
      const keep = [...alerts.values()].sort((a, b) => b.time.localeCompare(a.time)).slice(0, config.maxAlerts);
      alerts.clear();
      for (const alert of keep) alerts.set(alert.id, alert);
    }
    const kept = fresh.filter((alert) => alerts.has(alert.id));
    if (kept.length) broadcast('alerts', { alerts: kept.map(view) });
    return kept;
  }

  function query(url) {
    const minSeverity = url.searchParams.get('severity');
    const source = url.searchParams.get('source');
    const status = url.searchParams.get('status');
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 200, 1), 1000);
    return [...alerts.values()]
      .map(view)
      .filter((alert) => !minSeverity || SEVERITY_RANK[alert.severity] >= (SEVERITY_RANK[minSeverity] || 0))
      .filter((alert) => !source || alert.source === source)
      .filter((alert) => !status || alert.status === status)
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.time.localeCompare(a.time))
      .slice(0, limit);
  }

  const handler = async (req, res) => {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    const url = new URL(req.url, 'http://gateway.invalid');
    try {
      if (url.pathname.startsWith('/api/')) return await api(req, res, url);
      if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'method_not_allowed' });
      return await serveStatic(res, url.pathname);
    } catch (error) {
      if (error.statusCode) return json(res, error.statusCode, { error: error.code || 'bad_request', message: error.message });
      log.error?.(`[gateway] ${req.method} ${url.pathname}: ${error.stack || error}`);
      return json(res, 500, { error: 'internal_error' });
    }
  };

  async function api(req, res, url) {
    const { pathname } = url;
    const address = req.socket.remoteAddress;

    if (req.method === 'GET' && pathname === '/api/health') return json(res, 200, { ok: true, version: VERSION, sso: Boolean(oidc), codePairing: config.codePairing !== false, ...(url.searchParams.has('qr') ? {qrInstance} : {}) });

    // Single sign-on (oidc.mjs): the browser goes to the identity provider and comes back here.
    if (req.method === 'GET' && (pathname === '/api/oidc/login' || pathname === '/api/oidc/callback')) {
      if (!oidc) return json(res, 404, { error: 'not_found' });
      if (pathname === '/api/oidc/login') {
        const { url: target, state } = await oidc.begin();
        // Lax: the provider sends the browser back with a top-level cross-site GET.
        res.writeHead(302, { location: target, 'set-cookie': `${OIDC_COOKIE}=${state}; HttpOnly; Secure; SameSite=Lax; Path=/api/oidc; Max-Age=600`, 'cache-control': 'no-store' });
        return res.end();
      }
      const clearFlow = `${OIDC_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/api/oidc; Max-Age=0`;
      try {
        if (url.searchParams.get('error')) throw Object.assign(new Error('The identity provider did not sign you in.'), { statusCode: 401 });
        const person = await oidc.finish({ code: url.searchParams.get('code'), state: url.searchParams.get('state'), cookieState: readCookie(req.headers.cookie, OIDC_COOKIE) });
        const signed = await store.createSsoSession(person, config.sessionHours, address);
        lastSeen.set(signed.token, Date.now());
        // A same-origin page then opens the room, so the SameSite=Strict session cookie is sent.
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': [clearFlow, cookie(signed.token, config.sessionHours * 3600)] });
        return res.end('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>SIEM XR</title><p>Signed in. <a href="/">Open SIEM XR</a></p>');
      } catch (error) {
        await store.audit('sso_failed', { sourceAddress: address, reason: String(error.message).slice(0, 120) });
        res.writeHead(error.statusCode && error.statusCode < 500 ? error.statusCode : 502, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': clearFlow });
        return res.end(`<!doctype html><meta charset="utf-8"><title>SIEM XR</title><p>Sign-in failed: ${String(error.message).replace(/[<>&"]/g, '')}</p><p><a href="/">Back</a></p>`);
      }
    }

    // Administration: loopback only, admin bearer token.
    if (pathname.startsWith('/api/admin/')) {
      if (!LOOPBACK_ADDRESSES.has(address)) return json(res, 403, { error: 'admin_loopback_only' });
      const header = String(req.headers.authorization || '');
      if (!header.startsWith('Bearer ') || !safeEqual(header.slice(7), config.adminToken)) return json(res, 401, { error: 'unauthorized' });
      if (req.method === 'POST' && pathname === '/api/admin/pairings') {
        if (config.codePairing === false) return json(res, 403, { error: 'sso_required', message: 'Pairing codes are off (SSO only).' });
        const body = await readJson(req);
        const name = String(body.name || '').trim();
        if (!/^[\w .-]{1,40}$/.test(name)) return json(res, 400, { error: 'invalid_name', message: 'Use 1-40 letters, digits, spaces, dots, dashes.' });
        const analyst = body.analyst === undefined ? name : String(body.analyst).trim();
        if (!ANALYST_PATTERN.test(analyst)) return json(res, 400, { error: 'invalid_analyst', message: 'Use 1-64 letters, digits, spaces, dots, dashes, @.' });
        if (body.role !== undefined && !['analyst', 'lead'].includes(body.role)) return json(res, 400, { error: 'invalid_role', message: 'Role is analyst or lead.' });
        return json(res, 201, await store.createPairing(name, body.desktop === true, body.qr === true, { analyst, role: body.role || 'analyst', shell: body.shell === true }));
      }
      // Content repository (content.mjs): the owner checks a commit, reads what would change, activates it.
      if (pathname.startsWith('/api/admin/content')) {
        if (req.method === 'GET' && pathname === '/api/admin/content') return json(res, 200, { repository: content.status(), playbooks: playbookSet.playbooks.size, playbookProblems: playbookSet.problems.length });
        if (req.method !== 'POST' || !['/api/admin/content/check', '/api/admin/content/activate'].includes(pathname)) return json(res, 404, { error: 'not_found' });
        if (!content.configured) return json(res, 409, { error: 'no_repository', message: 'No content repository is set (SIEMXR_CONTENT_REPO).' });
        if (pathname === '/api/admin/content/check') {
          if (Date.now() - lastContentCheck < 3_000) return json(res, 429, { error: 'too_many_checks', message: 'One check every 3 seconds. Wait a moment.' });
          lastContentCheck = Date.now();
          const result = await content.check();
          await store.audit('content_checked', { repo: result.status.repo, ref: result.status.ref, sha: result.sha || null, ok: result.ok, problems: result.problems?.length ?? null });
          return json(res, 200, result); // a failed check is an answer (ok: false, status.error), not a gateway error
        }
        const body = await readJson(req, 2048);
        try {
          const status = content.activate(String(body.sha || ''));
          const set = reloadContent();
          await store.audit('content_activated', { repo: status.repo, ref: status.ref, sha: status.active.sha, playbooks: status.active.playbooks, hunts: status.active.hunts });
          return json(res, 200, { repository: status, playbooks: set.playbooks.size, playbookProblems: set.problems.length });
        } catch (error) {
          return json(res, error.statusCode || 500, { error: 'not_activated', message: error.message });
        }
      }
      if (req.method === 'GET' && pathname === '/api/admin/devices') {
        return json(res, 200, { devices: store.state.devices, sources: [...sources.values()] });
      }
      const revoke = pathname.match(/^\/api\/admin\/devices\/([0-9a-f-]{36})\/revoke$/);
      if (req.method === 'POST' && revoke) {
        const device = await store.revokeDevice(revoke[1]);
        if (!device) return json(res, 404, { error: 'not_found' });
        desktop.stopDevice(device.id);
        shell.stopDevice(device.id);
        broadcast('ping', {});
        return json(res, 200, { device });
      }
      return json(res, 404, { error: 'not_found' });
    }

    if (req.method === 'POST' && pathname === '/api/pair') {
      requireSameOrigin(req);
      if (config.codePairing === false) return json(res, 403, { error: 'sso_required', message: 'Sign in with single sign-on.' });
      const failures = (failedPairing.get(address) || []).filter((time) => Date.now() - time < 10 * 60_000);
      failedPairingAll = failedPairingAll.filter((time) => Date.now() - time < 10 * 60_000);
      if (failures.length >= 10 || failedPairingAll.length >= PAIRING_GLOBAL_LIMIT) return json(res, 429, { error: 'too_many_attempts', message: 'Wait 10 minutes.' });
      const body = await readJson(req);
      const code = String(body.code || '').replace(/\D/g, '');
      const credential = Object.hasOwn(body,'invite')
        ? (typeof body.invite === 'string' && /^[A-Za-z0-9_-]{43}$/.test(body.invite) ? body.invite : '')
        : (code.length === 8 ? code : '');
      const paired = credential ? await store.redeemPairing(credential, config.sessionHours, address) : null;
      if (!paired) {
        failedPairing.set(address, [...failures, Date.now()]);
        failedPairingAll.push(Date.now());
        if (failedPairingAll.length === PAIRING_GLOBAL_LIMIT) log.warn?.(`[pairing] ${PAIRING_GLOBAL_LIMIT} wrong codes in 10 minutes: pairing paused for every address`);
        await store.audit('pairing_failed', { sourceAddress: address });
        return json(res, 401, { error: 'invalid_code' });
      }
      lastSeen.set(paired.token, Date.now());
      res.setHeader('set-cookie', cookie(paired.token, config.sessionHours * 3600));
      return json(res, 201, { device: publicDevice(paired.device), desktop: paired.device.desktop === true, shell: paired.device.shell === true, expiresAt: paired.expiresAt });
    }

    // Everything below needs a paired device.
    const token = readCookie(req.headers.cookie, COOKIE);
    const auth = store.deviceForSession(token);
    if (!auth) return json(res, 401, { error: 'not_paired' });
    if (idleExpired(token)) {
      lastSeen.delete(token);
      desktop.stopOwner(token);
      shell.stopOwner(token);
      await store.endSession(token, null);
      await store.audit('session_idle', { deviceId: auth.device.id, analyst: analystOf(auth.device), minutes: config.idleMinutes });
      res.setHeader('set-cookie', cookie('', 0));
      return json(res, 401, { error: 'not_paired', message: `Signed out after ${config.idleMinutes} minutes without the headset.` });
    }
    lastSeen.set(token, Date.now());

    if (req.method === 'GET' && pathname === '/api/me') {
      return json(res, 200, { device: publicDevice(auth.device), expiresAt: auth.session.expiresAt, maskUsers: config.maskUsers, version: VERSION, aiAlertContext: assistant.alertContext, features: features(auth.device), idleMinutes: config.idleMinutes });
    }
    if (req.method === 'POST' && pathname === '/api/logout') {
      requireSameOrigin(req);
      desktop.stopOwner(token);
      shell.stopOwner(token);
      await store.endSession(token, auth.device);
      lastSeen.delete(token);
      res.setHeader('set-cookie', cookie('', 0));
      return json(res, 200, { ok: true });
    }
    if (pathname.startsWith('/api/desktop')) {
      if (pathname === '/api/desktop' && req.method === 'GET')
        return json(res, 200, { allowed: auth.device.desktop === true, ready: desktop.ready(), autoLogin: desktop.autoLogin() });
      if (auth.device.desktop !== true) return json(res, 403, {error:'rdp_permission_required'});
      if (req.method === 'POST') requireSameOrigin(req);
      if (pathname === '/api/desktop' && req.method === 'POST') {
        const session = desktop.start(token,auth.device);
        try { await store.audit('desktop_opened',{ ...actor(auth.device), autoLogin:session.autoLogin }); }
        catch (error) { desktop.stopOwner(token); throw error; }
        return json(res,201,session);
      }
      const route = /^\/api\/desktop\/([a-f0-9-]{36})\/(frame|input|close)$/.exec(pathname);
      if (!route) return json(res,404,{error:'not_found'});
      const [,id,action] = route;
      if (req.method === 'POST' && action === 'input') {
        const message = inputMessage(await readJson(req));
        const session = desktop.get(token,id);
        if (session.process.stdin.writableLength > 4096) return json(res,429,{error:'input_busy'});
        session.process.stdin.write(message);
        return json(res,200,{ok:true});
      }
      const session = desktop.get(token,id);
      if (req.method === 'POST' && action === 'close') {
        desktop.stopOwner(token);
        return json(res,200,{ok:true});
      }
      if (req.method === 'GET' && action === 'frame') {
        res.setHeader('cache-control','no-store');
        if (!session.image || url.searchParams.get('after') === String(session.revision)) {
          res.writeHead(204); return res.end();
        }
        res.writeHead(200,{'content-type':'image/png','x-frame-revision':String(session.revision)});
        return res.end(session.image);
      }
      return json(res,405,{error:'method_not_allowed'});
    }
    if (pathname.startsWith('/api/shell')) {
      // Host access: its own explicit grant (0.9.7; separate from the remote desktop), plus SIEMXR_SHELL=1.
      if (pathname === '/api/shell' && req.method === 'GET') return json(res, 200, { allowed: auth.device.shell === true, ready: shell.ready() });
      if (auth.device.shell !== true) return json(res, 403, { error: 'host_access_required', message: 'Pair this device with shell access: npm run pair -- --name quest --shell' });
      if (req.method === 'POST') requireSameOrigin(req);
      if (pathname === '/api/shell' && req.method === 'POST') {
        const session = shell.start(token, auth.device);
        await store.audit('shell_opened', { ...actor(auth.device) });
        return json(res, 201, session);
      }
      const route = /^\/api\/shell\/([a-f0-9-]{36})\/(output|input|close)$/.exec(pathname);
      if (!route) return json(res, 404, { error: 'not_found' });
      const [, id, action] = route;
      if (req.method === 'GET' && action === 'output') {
        res.setHeader('cache-control', 'no-store');
        return json(res, 200, shell.read(token, id, Math.max(0, Number(url.searchParams.get('after')) || 0)));
      }
      if (req.method === 'POST' && action === 'input') { shell.write(token, id, shellInput(await readJson(req))); return json(res, 200, { ok: true }); }
      if (req.method === 'POST' && action === 'close') { shell.stopOwner(token); return json(res, 200, { ok: true }); }
      return json(res, 405, { error: 'method_not_allowed' });
    }
    // Triage: the context of a device, user or indicator, or of an alert's main indicators, in one
    // request (triage.mjs). Each context hunt counts against the hunt rate.
    if (pathname === '/api/triage') {
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const body = await readJson(req);
      const training = body.training === true;
      let indicators = Array.isArray(body.indicators) ? body.indicators.map((one) => ({ type: String(one?.type || ''), value: String(one?.value || '').trim() })).filter((one) => one.type && one.value) : [];
      let at = typeof body.at === 'string' ? body.at : null;
      let rule = null;
      if (body.alertId) {
        const alert = alerts.get(String(body.alertId));
        if (!alert || (!training && String(alert.source).toLowerCase() === 'examples')) return json(res, 404, { error: 'not_found', message: 'No such alert.' });
        // The device and the user first, then the indicators of compromise.
        const order = ['host', 'user', 'ip', 'hash', 'domain', 'process', 'file'];
        indicators = view(alert).entities.filter((entity) => order.includes(entity.type)).sort((a, b) => order.indexOf(a.type) - order.indexOf(b.type));
        at = alert.time; // the context of the moment the alert fired
        rule = alert.rule || null;
      }
      indicators = indicators.slice(0, TRIAGE_LIMITS.indicators);
      if (!indicators.length) return json(res, 400, { error: 'bad_request', message: 'Name an indicator or an alert to triage.' });
      indicators = fitTriage(indicators, HUNTS_PER_MINUTE); // never more than one minute's hunts
      const caseId = body.caseId ? String(body.caseId) : '';
      if (caseId) cases.get(caseId, auth.device, 'write');
      // Reserve the most this triage can run (TRIAGE_PLAN: a host runs 6) in the same synchronous
      // step as the check, before any query starts, so concurrent triages and hunts cannot pass the
      // limit together. Before 2026-12-10 it checked 3 per indicator and counted only afterwards.
      const most = triageHuntCount(indicators);
      const recent = (huntRate.get(token) || []).filter((time) => Date.now() - time < 60_000);
      if (recent.length + most > HUNTS_PER_MINUTE) return json(res, 429, { error: 'too_many_hunts', message: `At most ${HUNTS_PER_MINUTE} hunts a minute (this triage can run ${most}). Wait a moment.` });
      const reservedAt = Date.now();
      huntRate.set(token, [...recent, ...Array.from({ length: most }, () => reservedAt)]);
      // Earlier verdicts on the same host or user (and rule) come from the triage log.
      const result = await triage(hunting, indicators, { training, at, rule, history: store.triageLog({ limit: Infinity }), alertId: body.alertId ? String(body.alertId) : null });
      // Give back the hunts it did not run (pivots no source answers). On an error the reservation stays.
      const reserved = huntRate.get(token) || [];
      for (let unused = most - result.ran; unused > 0; unused -= 1) {
        const index = reserved.lastIndexOf(reservedAt);
        if (index < 0) break;
        reserved.splice(index, 1);
      }
      await store.audit('triage', { ...actor(auth.device), indicators: indicators.map((one) => one.type), hunts: result.ran, ...(body.alertId ? { alertId: String(body.alertId) } : {}), ...(caseId ? { caseId } : {}) });
      if (caseId) {
        const lines = result.indicators.map((one) => `Triage of ${one.subject.type} ${one.subject.value}: ${[...(one.highlights || []).map((item) => `${item.title} ${item.values.join(' · ')}`), ...one.facts.map((fact) => `${fact.title} ${fact.values.join(', ')}`)].join('; ') || 'nothing found'}${one.lastSeen ? `; last seen ${one.lastSeen}` : ''}`);
        const item = await cases.addContext(caseId, lines, auth.device);
        result.case = cases.summary(item);
        caseChanged(item, auth.device);
      }
      return json(res, 200, result);
    }
    if (pathname === '/api/hunt' || pathname === '/api/hunt/pivots') {
      if (req.method === 'GET' && pathname === '/api/hunt') return json(res, 200, { standard: hunting.standard(), ...hunting.describe() });
      if (req.method === 'GET') return json(res, 200, hunting.catalog(String(url.searchParams.get('type') || ''), String(url.searchParams.get('value') || '')));
      if (req.method !== 'POST' || pathname !== '/api/hunt') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const recent = (huntRate.get(token) || []).filter((time) => Date.now() - time < 60_000);
      if (recent.length >= HUNTS_PER_MINUTE) return json(res, 429, { error: 'too_many_hunts', message: `At most ${HUNTS_PER_MINUTE} hunts a minute. Wait a moment.` });
      huntRate.set(token, [...recent, Date.now()]);
      const body = await readJson(req);
      const id = String(body.id || ''), type = String(body.type || ''), value = String(body.value || '').trim();
      const caseId = body.caseId ? String(body.caseId) : '';
      if (caseId) cases.get(caseId, auth.device, 'write'); // 404 before running if the case does not exist or is not this analyst's
      // `at`: the alert the hunt started from; the gateway then searches around that time.
      const result = await hunting.run(id, type, value, { training: body.training === true, at: typeof body.at === 'string' ? body.at : null }); // examples only in training mode
      // The audit records what was asked; user names are left out (they may be masked on screen).
      await store.audit('hunt', { ...actor(auth.device), hunt: id, ...(type && type !== 'user' ? { type, value } : type ? { type } : {}), external: result.sources.some((source) => source.external), ...(result.files ? { files: result.files.map((file) => `${file.file}@${file.sha256}`) } : {}), ...(caseId ? { caseId } : {}) });
      // In a case, the gateway keeps its own copy of the result (the headset cannot forge rows).
      if (caseId) { const item = await cases.addHunt(caseId, result, auth.device); result.case = cases.summary(item); caseChanged(item, auth.device); }
      return json(res, 200, result);
    }
    if (pathname === '/api/playbooks' || pathname.startsWith('/api/playbooks/')) return playbooksApi(req, res, pathname, url, auth);
    if (pathname === '/api/cases' || pathname.startsWith('/api/cases/')) return casesApi(req, res, pathname, auth);
    if (pathname === '/api/ai') {
      if (req.method === 'GET') return json(res, 200, { enabled: assistant.enabled, alertContext: assistant.alertContext, ...assistant.describe() });
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const recent = (aiRate.get(token) || []).filter((time) => Date.now() - time < 60_000);
      if (recent.length >= 10) return json(res, 429, { error: 'too_many_questions', message: 'At most 10 questions a minute. Wait a moment.' });
      aiRate.set(token, [...recent, Date.now()]);
      const body = await readJson(req, 16 * 1024);
      // Alert data is shared only when the gateway owner allows it (SIEMXR_AI_ALERT_CONTEXT=case) and
      // the analyst chose it, and only as the gateway holds it (masked).
      const ids = assistant.alertContext && body.context === 'case' && Array.isArray(body.alertIds) ? body.alertIds.slice(0, 8).map(String) : [];
      const shared = ids.map((id) => alerts.get(id)).filter(Boolean).map(view);
      try {
        const answer = await assistant.ask({ providerId: String(body.provider || ''), question: body.question, alerts: shared });
        await store.audit('ai_question', { ...actor(auth.device), provider: answer.provider, model: answer.model, shared: answer.shared, alerts: shared.length, length: String(body.question || '').length });
        return json(res, 200, { ...answer, ...(body.context === 'case' && !assistant.alertContext ? { contextRefused: true } : {}) });
      } catch (error) {
        return json(res, error.statusCode || 500, { error: 'ai_error', message: error.message });
      }
    }
    if (pathname === '/api/layout') {
      if (req.method === 'GET') return json(res, 200, { default: layouts.get(), canSave: auth.device.role === 'lead' });
      // The shared default is the same for every device: only a lead may change it (0.9.7).
      if ((req.method === 'DELETE' || req.method === 'PUT') && auth.device.role !== 'lead') return json(res, 403, { error: 'lead_only', message: 'Only a lead can change the shared default layout.' });
      if (req.method === 'DELETE') {
        requireSameOrigin(req);
        await layouts.clear();
        await store.audit('layout_default_cleared', { ...actor(auth.device) });
        return json(res, 200, { default: null });
      }
      if (req.method !== 'PUT') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const layout = sanitizeLayout((await readJson(req, 128 * 1024)).layout);
      if (!layout) return json(res, 400, { error: 'invalid_layout', message: 'The layout has no usable window positions.' });
      const saved = await layouts.save(layout, auth.device);
      await store.audit('layout_default_saved', { ...actor(auth.device), windows: Object.keys(layout).filter((key) => layout[key]?.p).length });
      return json(res, 200, { default: saved });
    }
    if (pathname === '/api/presence') {
      if (req.method === 'GET') return json(res, 200, { self: auth.device.id, present: presenceList(auth.device) });
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const body = await readJson(req, 2048);
      const entry = {
        ...actor(auth.device), name: analystOf(auth.device),
        mode: ['room', 'hunt', 'desktop'].includes(body.mode) ? body.mode : 'room',
        alertId: typeof body.alertId === 'string' && alerts.has(body.alertId) ? body.alertId : null,
        caseId: typeof body.caseId === 'string' && /^[0-9a-f-]{36}$/.test(body.caseId) ? body.caseId : null,
      };
      const before = presence.get(entry.deviceId);
      presence.set(entry.deviceId, { ...entry, at: Date.now() });
      if (!before || before.mode !== entry.mode || before.alertId !== entry.alertId || before.caseId !== entry.caseId) broadcast('presence', (viewer) => ({ present: presenceList(viewer) }));
      return json(res, 200, { self: auth.device.id, present: presenceList(auth.device) });
    }
    if (req.method === 'GET' && pathname === '/api/sources') return json(res, 200, { sources: [...sources.values()] });
    if (req.method === 'GET' && pathname === '/api/alerts') return json(res, 200, { alerts: query(url) });
    if (req.method === 'GET' && pathname === '/api/graph') return json(res, 200, buildGraph(query(url)));
    if (req.method === 'GET' && pathname === '/api/stream') {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
      res.write(`event: hello\ndata: ${JSON.stringify({ device: auth.device.name })}\n\n`);
      const client = { res, token };
      clients.add(client);
      req.on('close', () => clients.delete(client));
      return undefined;
    }
    // Triage log: every status change, newest first, to complete in the browser what was decided
    // quickly in the headset (verdict, reason, note).
    if (pathname === '/api/triage-log' && req.method === 'GET') {
      const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 200, 1), 1000);
      return json(res, 200, { entries: store.triageLog({ limit }), you: analystOf(auth.device), lead: auth.device.role === 'lead' });
    }
    const logMatch = pathname.match(/^\/api\/triage-log\/([0-9a-f-]{36})$/);
    if (logMatch && req.method === 'PATCH') {
      requireSameOrigin(req);
      const body = await readJson(req);
      const entry = store.triageLog({ limit: Infinity }).find((item) => item.id === logMatch[1]);
      if (!entry) return json(res, 404, { error: 'not_found' });
      let changes;
      try { changes = cleanTriage(entry.status, { verdict: body.verdict, reason: body.reason, note: body.note }); } catch (error) { return json(res, 400, { error: 'invalid_triage', message: error.message }); }
      // An empty string clears a field.
      for (const key of ['verdict', 'reason', 'note']) if (body[key] === '' && changes[key] === undefined) changes[key] = '';
      const edited = await store.editTriage(entry.id, changes, auth.device);
      if (edited.error === 'forbidden') return json(res, 403, { error: 'forbidden', message: 'Only the analyst who made this change, or a lead, can complete it.' });
      if (edited.error) return json(res, 404, { error: 'not_found' });
      if (edited.status && alerts.has(entry.alertId)) broadcast('status', { alert: viewWithStatus(alerts.get(entry.alertId), edited.status) });
      return json(res, 200, { entry: edited.entry });
    }
    const statusMatch = pathname.match(/^\/api\/alerts\/(.+)\/status$/);
    if (req.method === 'POST' && statusMatch) {
      requireSameOrigin(req);
      const id = decodeURIComponent(statusMatch[1]);
      if (!alerts.has(id)) return json(res, 404, { error: 'not_found' });
      const body = await readJson(req);
      if (!STATUSES.includes(body.status)) return json(res, 400, { error: 'invalid_status', allowed: STATUSES });
      const alert = alerts.get(id);
      if (!alert) return json(res, 404, { error: 'not_found' });
      if (body.expected !== undefined) {
        const current = view(alert);
        if (body.expected?.status !== current.status || body.expected?.revision !== (current.statusRevision ?? 0)) {
          return json(res, 409, { error: 'status_conflict', message: 'Alert has changed. Review its current status.', alert: current });
        }
      }
      // Triage done inside a case goes in that case's journal (only if the alert is linked to it).
      // A case this analyst cannot write (deleted on another device, say) never blocks the triage itself.
      const caseId = typeof body.caseId === 'string' && /^[0-9a-f-]{36}$/.test(body.caseId) && cases.canRead(body.caseId, auth.device) ? body.caseId : '';
      let details;
      try { details = cleanTriage(body.status, body); } catch (error) { return json(res, 400, { error: 'invalid_triage', message: error.message }); }
      const seen = view(alert); // masked, as the analyst saw it: the triage log keeps this copy
      const snapshot = { title: seen.title, severity: seen.severity, source: seen.source, rule: seen.rule || null, time: seen.time, status: seen.status,
        host: seen.entities.find((e) => e.type === 'host')?.value || null, user: seen.entities.find((e) => e.type === 'user')?.value || null,
        entities: seen.entities.slice(0, 8) };
      const record = await store.setStatus(id, body.status, auth.device, { ...details, via: body.via, snapshot });
      const updated = viewWithStatus(alert, record);
      broadcast('status', { alert: updated });
      if (caseId) { const item = await cases.recordTriage(caseId, updated, body.status, auth.device); if (item) caseChanged(item, auth.device); }
      return json(res, 200, { alert: updated });
    }
    const detailMatch = pathname.match(/^\/api\/alerts\/(.+)$/);
    if (req.method === 'GET' && detailMatch) {
      const alert = alerts.get(decodeURIComponent(detailMatch[1]));
      return alert ? json(res, 200, { alert: view(alert) }) : json(res, 404, { error: 'not_found' });
    }
    return json(res, 404, { error: 'not_found' });
  }

  // ---- Playbooks (playbooks.mjs, content.mjs) -------------------------------------------------
  async function playbooksApi(req, res, pathname, url, auth) {
    if (req.method === 'GET' && pathname === '/api/playbooks') {
      return json(res, 200, {
        playbooks: [...playbookSet.playbooks.values()].map(playbookSummary).sort((a, b) => a.title.localeCompare(b.title)),
        problems: playbookSet.problems, repository: content.status(),
      });
    }
    if (req.method === 'GET' && pathname === '/api/playbooks/suggest') {
      const alert = alerts.get(String(url.searchParams.get('alertId') || ''));
      if (!alert) return json(res, 404, { error: 'not_found', message: 'No such alert.' });
      return json(res, 200, { alertId: alert.id, suggestions: suggestPlaybooks(alert, playbookSet.playbooks) });
    }
    // A headset reloads the active copy only: a new commit is activated by the owner on the control
    // page (content.mjs), never from a headset, and nothing here contacts the repository.
    if (pathname === '/api/playbooks/sync') {
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      if (!content.configured) return json(res, 409, { error: 'no_repository', message: 'No content repository is set (SIEMXR_CONTENT_REPO).' });
      const set = reloadContent();
      const status = content.status();
      return json(res, 200, { repository: status, playbooks: set.playbooks.size, problems: set.problems.length });
    }
    const match = pathname.match(/^\/api\/playbooks\/([a-z0-9][a-z0-9._-]{0,63})$/);
    if (req.method === 'GET' && match) {
      const playbook = playbookSet.playbooks.get(match[1]);
      return playbook ? json(res, 200, { playbook }) : json(res, 404, { error: 'not_found' });
    }
    return json(res, req.method === 'GET' ? 404 : 405, { error: req.method === 'GET' ? 'not_found' : 'method_not_allowed' });
  }

  // ---- Cases (cases.mjs) ----------------------------------------------------------------------
  async function casesApi(req, res, pathname, auth) {
    const full = (item) => ({ case: { ...item, timeline: caseTimeline(item) } });
    if (pathname === '/api/cases') {
      if (req.method === 'GET') return json(res, 200, { cases: cases.list(auth.device) });
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const body = await readJson(req);
      const alert = body.alertId ? alerts.get(String(body.alertId)) : null;
      if (body.alertId && !alert) return json(res, 404, { error: 'not_found', message: 'No such alert.' });
      return json(res, 201, full(await cases.create({ title: body.title, alert: alert ? view(alert) : null }, auth.device)));
    }
    // Playbook runs: POST /api/cases/<id>/playbooks { playbookId } starts one;
    // POST /api/cases/<id>/playbooks/<runId> { step, option | text | skip } completes its current step.
    const run = pathname.match(/^\/api\/cases\/([0-9a-f-]{36})\/playbooks(?:\/([0-9a-f-]{36}))?$/);
    if (run) {
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
      requireSameOrigin(req);
      const body = await readJson(req, 16 * 1024);
      const [, caseId, runId] = run;
      let item;
      if (!runId) {
        const playbook = playbookSet.playbooks.get(String(body.playbookId || ''));
        if (!playbook) return json(res, 404, { error: 'not_found', message: 'No such playbook.' });
        item = await cases.startPlaybook(caseId, playbook, auth.device);
      } else {
        const entry = (cases.get(caseId, auth.device, 'write').playbooks || []).find((one) => one.runId === runId);
        item = await cases.playbookStep(caseId, runId, entry ? playbookSet.playbooks.get(entry.id) : null, { step: String(body.step || ''), option: body.option, text: body.text, skip: body.skip === true }, auth.device);
      }
      caseChanged(item, auth.device);
      return json(res, 200, { case: { ...item, timeline: caseTimeline(item) } });
    }
    const match = pathname.match(/^\/api\/cases\/([0-9a-f-]{36})(?:\/(notes|alerts|indicators|report|members))?$/);
    if (!match) return json(res, 404, { error: 'not_found' });
    const [, id, part] = match;
    if (req.method === 'GET' && !part) return json(res, 200, full(cases.get(id, auth.device)));
    if (req.method === 'GET' && part === 'report') {
      const item = cases.get(id, auth.device);
      res.writeHead(200, { 'content-type': 'text/markdown; charset=utf-8', 'cache-control': 'no-store', 'content-disposition': `attachment; filename="case-${id.slice(0, 8)}.md"` });
      return res.end(caseReport(item, { version: VERSION, statuses: store.state.statuses }));
    }
    requireSameOrigin(req);
    if (req.method === 'POST' && part === 'report') {
      // Save the report on the gateway host too, so it can be read after taking the headset off.
      const markdown = caseReport(cases.get(id, auth.device), { version: VERSION, statuses: store.state.statuses });
      const name = await cases.saveReport(id, auth.device, markdown);
      return json(res, 200, { file: `data/reports/${name}`, bytes: Buffer.byteLength(markdown) });
    }
    if (req.method === 'DELETE' && !part) { await cases.remove(id, auth.device); return json(res, 200, { ok: true }); }
    const body = await readJson(req, 128 * 1024);
    const changed = (item) => { caseChanged(item, auth.device); return json(res, 200, full(item)); };
    if (req.method === 'PATCH' && !part) return changed(await cases.update(id, body, auth.device));
    if ((req.method === 'POST' || req.method === 'DELETE') && part === 'members') return changed(await cases.setMember(id, body.analyst, req.method === 'POST', auth.device));
    if (req.method === 'POST' && part === 'notes') return changed(await cases.addNote(id, body.text, auth.device));
    if (req.method === 'POST' && part === 'indicators') return changed(await cases.addIndicator(id, body, auth.device));
    if (req.method === 'POST' && part === 'alerts') {
      const alert = alerts.get(String(body.alertId || ''));
      if (!alert) return json(res, 404, { error: 'not_found', message: 'No such alert.' });
      return changed(await cases.addAlert(id, view(alert), auth.device));
    }
    return json(res, 405, { error: 'method_not_allowed' });
  }

  async function serveStatic(res, pathname) {
    const relative = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
    const file = path.resolve(config.staticDir, relative);
    if (!file.startsWith(config.staticDir + path.sep) || relative.split('/').some((part) => part.startsWith('.'))) {
      return json(res, 404, { error: 'not_found' });
    }
    let content;
    try { content = await readFile(file); } catch { return json(res, 404, { error: 'not_found' }); }
    res.writeHead(200, { 'content-type': CONTENT_TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-cache' });
    return res.end(content);
  }

  const server = config.tlsCert
    ? https.createServer({ cert: readFileSync(config.tlsCert), key: readFileSync(config.tlsKey) }, handler)
    : http.createServer(handler);

  // Bound to one LAN address, the gateway would not answer on loopback, and the admin API (pairing,
  // devices, revoke) answers only on loopback. A second listener on 127.0.0.1, same port, serves
  // just the admin API and the health check. Plain HTTP is fine there: it never leaves the host.
  const adminServer = needsAdminListener(config.host)
    ? http.createServer((req, res) => {
      const pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname;
      if (pathname !== '/api/health' && !pathname.startsWith('/api/admin/')) return json(res, 404, { error: 'not_found', message: 'This loopback listener serves only the admin API.' });
      return handler(req, res);
    })
    : null;

  return {
    server,
    alerts,
    sources,
    store,
    pollOnce,
    content,
    playbooks: () => playbookSet,
    async start() {
      await pollOnce();
      await expire();
      // The content repository: the first commit is activated at start when nothing is active yet, in
      // the background (a slow repository never delays the gateway); later commits need the owner.
      if (content.configured) content.startup().then((status) => { if (status.active?.sha) reloadContent(); }).catch((error) => log.error?.(error));
      retentionTimer = setInterval(() => { expire().catch((error) => log.error?.(error)); }, 12 * 3_600_000);
      pollTimer = setInterval(() => { pollOnce().catch((error) => log.error?.(error)); }, config.pollSeconds * 1000);
      heartbeatTimer = setInterval(() => { broadcast('ping', {}); prunePresence(); }, 20_000);
      await listen(server, config.port, config.host);
      if (adminServer) {
        try {
          await listen(adminServer, server.address().port, '127.0.0.1');
        } catch (error) {
          await new Promise((resolve) => server.close(resolve));
          if (error.code === 'EADDRINUSE') throw new Error(`127.0.0.1:${config.port} is already in use (another gateway?); the admin listener needs it`);
          throw error;
        }
      }
      return server.address();
    },
    async stop() {
      desktop.close();
      stopHuntWatch();
      stopPlaybookWatch();
      shell.close();
      clearInterval(pollTimer);
      clearInterval(heartbeatTimer);
      clearInterval(retentionTimer);
      for (const client of clients) client.res.end();
      clients.clear();
      await new Promise((resolve) => server.close(resolve));
      if (adminServer?.listening) await new Promise((resolve) => adminServer.close(resolve));
      releaseLock();
    },
  };
}

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    const failed = (error) => reject(error);
    server.once('error', failed);
    server.listen(port, host, () => { server.off('error', failed); resolve(); });
  });
}

/**
 * Create a one-time pairing code and print it (gateway started in a terminal). The code is the same
 * kind `npm run pair` creates: 8 digits, 10 minutes, one use, audited, no host access.
 */
export async function printStartPairing(store, { name = 'headset', print = console.log } = {}) {
  const { code, expiresAt } = await store.createPairing(name);
  print(`Pairing code for a headset ("${name}", analyst ${name}): ${code.slice(0, 4)} ${code.slice(4)}`);
  print(`Enter it on the headset's pairing screen before ${new Date(expiresAt).toLocaleTimeString()}. It works once. Type p and Enter for a new code.`);
  return { code, expiresAt };
}

/**
 * Codes printed in the terminal (at start and on each "p"). At most `max` stay valid at once: a new
 * code cancels the oldest unused one, so pressing p again and again does not leave many codes open.
 */
export function startCodes(store, { max = 3, name = 'headset', print = console.log } = {}) {
  const issued = [];
  return async function next() {
    const made = await printStartPairing(store, { name, print });
    issued.push(made.code);
    while (issued.length > max) {
      if (await store.cancelPairing(issued.shift())) print(`The oldest unused code was cancelled: at most ${max} codes from this terminal stay valid.`);
    }
    return made;
  };
}

function publicDevice(device) {
  return { id: device.id, name: device.name, analyst: analystOf(device), role: device.role === 'lead' ? 'lead' : 'analyst', createdAt: device.createdAt };
}

function cookie(value, maxAge) {
  return `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

function readCookie(header, name) {
  for (const part of String(header || '').split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return '';
}

function httpError(statusCode, code, message) {
  return Object.assign(new Error(message), { statusCode, code });
}

// State-changing browser requests must carry a custom header (which a cross-site form cannot
// send without a CORS preflight the gateway never approves) and, when present, a same-origin Origin.
function requireSameOrigin(req) {
  if (req.headers['x-siemxr-request'] !== '1') throw httpError(403, 'missing_request_header', 'Send the X-SIEMXR-Request: 1 header.');
  const origin = req.headers.origin;
  if (origin && origin !== 'null') {
    const host = req.headers.host;
    let originHost;
    try { originHost = new URL(origin).host; } catch { originHost = ''; }
    if (originHost !== host) throw httpError(403, 'cross_origin', 'Cross-origin request refused.');
  }
}

async function readJson(req, limit = 16 * 1024) {
  if (!String(req.headers['content-type'] || '').startsWith('application/json')) throw httpError(415, 'json_required', 'Send application/json.');
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw httpError(413, 'body_too_large', 'Request body too large.');
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { throw httpError(400, 'invalid_json', 'Body is not valid JSON.'); }
}

function json(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  try {
    const config = loadConfig();
    const gateway = await createGateway(config);
    const address = await gateway.start();
    const scheme = config.tlsCert ? 'https' : 'http';
    console.log(`SIEM XR gateway ${VERSION} on ${scheme}://${address.address.includes(':') ? `[${address.address}]` : address.address}:${address.port}`);
    console.log(`Sources: ${[...gateway.sources.values()].map((source) => `${source.name}=${source.ok ? `ok (${source.count})` : `error: ${source.lastError}`}`).join(', ')}`);
    console.log(`Users masked: ${config.maskUsers}. Profile: ${config.profile}. Pair a headset with: npm run pair -- --name quest3`);
    if (config.content) console.log(`Playbooks: ${gateway.content.status().repo || 'content repository (check SIEMXR_CONTENT_REPO)'}@${config.content.ref || '?'} is read at start and on Sync (SIEMXR_CONTENT_REPO).`);
    if (config.profileOff.length) console.warn(`[profile] v1 keeps these off although keys are set: ${config.profileOff.join(', ')}. Reputation lookups: name the provider in SIEMXR_REPUTATION. The rest: SIEMXR_PROFILE=lab.`);
    const stored = Object.entries(config.secrets?.sources || {}).filter(([, source]) => source !== 'env').length;
    console.log(`Secrets: ${stored} from the credential store or files, ${Object.values(config.secrets?.sources || {}).filter((source) => source === 'env').length} in plain text (npm run secrets -- list).`);
    for (const warning of config.secrets?.warnings || []) console.warn(`[secrets] ${warning}`);
    if (config.secrets?.settings?.length) console.log(`Settings: ${config.secrets.settings.length} from ${config.secrets.settingsFile} (the desktop control app), over .env.`);
    if (config.reputation.length) console.log(`Reputation lookups on: ${config.reputation.join(', ')}. Looked-up public indicators are sent to these providers.`);
    // Only on an interactive terminal: under ./install.sh start or systemd the output goes to a log
    // file or the journal, which must never hold a pairing code (SECURITY.md, audit log).
    if (config.startPairing && process.stdout.isTTY) {
      const nextCode = startCodes(gateway.store);
      await nextCode();
      if (process.stdin.isTTY) {
        createInterface({ input: process.stdin }).on('line', (line) => {
          if (line.trim().toLowerCase() === 'p') nextCode().catch((error) => console.error(`siem-xr: ${error.message}`));
        });
      }
    }
    const shutdown = async () => { await gateway.stop(); process.exit(0); };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  } catch (error) {
    console.error(`siem-xr: ${error.message}`);
    process.exit(1);
  }
}
