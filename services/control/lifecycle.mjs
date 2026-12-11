// Gateway lifecycle for the desktop control app (docs/DESKTOP_CONTROL.md): the Node version of `./install.sh start | stop | status`, with the same files
// (data/gateway.pid, data/gateway.log) so the two can be used side by side.
//
// The admin token stays in this process. Nothing here prints a secret.

import { spawn as spawnChild, execFileSync } from 'node:child_process';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { needsAdminListener } from '../gateway/src/config.mjs';
import { request } from '../../packages/connectors/lib/http.mjs';
import { ERROR_HINTS, classifySourceError, sourceState } from '../gateway/src/source-status.mjs';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const SERVER = path.join(ROOT, 'services/gateway/src/server.mjs');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Where the gateway's files are, from its configuration. */
export function gatewayFiles(config) {
  const dataDir = path.resolve(ROOT, config.dataDir);
  return { dataDir, pidFile: path.join(dataDir, 'gateway.pid'), logFile: path.join(dataDir, 'gateway.log'), lockFile: path.join(dataDir, 'gateway.lock') };
}

/** How this computer reaches the gateway's admin API (the same rule as cli.mjs). */
export function adminBase(config) {
  const wildcard = ['0.0.0.0', '::', ''].includes(String(config.host || ''));
  if (needsAdminListener(config.host) || wildcard) return { url: `http://127.0.0.1:${config.port}`, tls: false };
  const host = config.host.includes(':') ? `[${config.host}]` : config.host;
  return config.tlsCert ? { url: `https://${host}:${config.port}`, tls: true } : { url: `http://${host}:${config.port}`, tls: false };
}

function readPid(file) {
  try { const pid = Number.parseInt(readFileSync(file, 'utf8'), 10); return Number.isInteger(pid) && pid > 0 ? pid : null; } catch { return null; }
}
function alive(pid) {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
}

/**
 * Is this command line (arguments and working directory) this folder's gateway? `node`, any
 * options, then services/gateway/src/server.mjs of this checkout, absolute (the control app) or
 * relative to the working directory (install.sh and the systemd unit run it from ROOT).
 */
export function isGatewayCommand(args, cwd) {
  if (!Array.isArray(args) || args.length < 2 || !cwd) return false;
  if (!/^node(js)?$/i.test(path.basename(args[0]))) return false;
  return args.slice(1).some((arg) => !arg.startsWith('-') && path.resolve(cwd, arg) === SERVER);
}

/**
 * 'yes' when process `pid` is this folder's gateway, 'no' when it is something else, 'unknown'
 * when that cannot be checked here. A pid file outlives its process and the system reuses the
 * numbers, so a live number alone does not say it is still the gateway. Linux: /proc cmdline and
 * cwd (not environ, which holds the admin token). Elsewhere: 'unknown'.
 */
export function gatewayIdentity(pid, { platform = process.platform, proc = '/proc' } = {}) {
  if (platform !== 'linux') return 'unknown';
  let args, cwd;
  try {
    args = readFileSync(path.join(proc, String(pid), 'cmdline'), 'utf8').split('\0').filter(Boolean);
    cwd = readlinkSync(path.join(proc, String(pid), 'cwd'));
  } catch {
    return 'unknown'; // gone, another user's process, or no /proc
  }
  return isGatewayCommand(args, cwd) ? 'yes' : 'no';
}

/** Is the systemd user service running the gateway? Then it owns start and stop. */
export function serviceActive(run = execFileSync) {
  try { run('systemctl', ['--user', 'is-active', '--quiet', 'siem-xr'], { stdio: 'ignore', timeout: 5000 }); return true; } catch { return false; }
}

export function createLifecycle(config, { env = process.env, ca, spawn = spawnChild, service = () => serviceActive(), installedVersion, identify = gatewayIdentity } = {}) {
  const files = gatewayFiles(config);
  const base = adminBase(config);
  const version = installedVersion || JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

  async function call(method, pathname, { admin = false, timeoutMs = 3000 } = {}) {
    const headers = admin ? { authorization: `Bearer ${config.adminToken}` } : {};
    const response = await request(`${base.url}${pathname}`, { method, headers, ca: base.tls ? ca : undefined, timeoutMs });
    return JSON.parse(response.body);
  }

  async function health() {
    try { return await call('GET', '/api/health', { timeoutMs: 2000 }); } catch { return null; }
  }

  /** One object for the app: running or not, who started it, version, and why not when it failed. */
  async function status() {
    const pid = readPid(files.pidFile);
    const lockPid = readPid(files.lockFile);
    const running = await health();
    return {
      running: Boolean(running?.ok),
      version: running?.version || null,
      installedVersion: version,
      outdated: Boolean(running?.version && running.version !== version),
      service: service(),
      pid: alive(pid) ? pid : alive(lockPid) ? lockPid : null,
      address: base.url,
      lanBound: needsAdminListener(config.host),
      host: config.host,
      port: config.port,
      tls: Boolean(config.tlsCert),
      publicOrigin: env.SIEMXR_PUBLIC_ORIGIN || null,
    };
  }

  /** A one-time pairing code for a headset (analyst role, no host access), from the admin API. */
  async function pair({ name, analyst }) {
    const response = await request(`${base.url}/api/admin/pairings`, {
      method: 'POST', ca: base.tls ? ca : undefined, timeoutMs: 5000,
      headers: { authorization: `Bearer ${config.adminToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ name, analyst, role: 'analyst' }),
    });
    let data = {};
    try { data = JSON.parse(response.body); } catch { /* not JSON */ }
    if (response.status !== 201 || !/^\d{8}$/.test(String(data.code || ''))) {
      throw Object.assign(new Error(data.message || `The gateway did not make a code (HTTP ${response.status}).`), { status: response.status === 403 ? 403 : 502, error: data.error || 'pairing_failed' });
    }
    return { code: data.code, expiresAt: data.expiresAt, name, analyst };
  }

  /**
   * The content repository through the admin API: GET status, POST check (download and validate
   * the commit the ref names; activates nothing), POST activate { sha }. Errors keep the gateway's
   * message and status.
   */
  async function content(action = 'status', sha) {
    const pathname = action === 'status' ? '/api/admin/content' : `/api/admin/content/${action}`;
    const response = await request(`${base.url}${pathname}`, {
      method: action === 'status' ? 'GET' : 'POST', ca: base.tls ? ca : undefined, timeoutMs: action === 'check' ? 90000 : 5000,
      headers: { authorization: `Bearer ${config.adminToken}`, ...(action === 'activate' ? { 'content-type': 'application/json' } : {}) },
      ...(action === 'activate' ? { body: JSON.stringify({ sha }) } : {}),
    }).catch((error) => {
      let data = {};
      try { data = JSON.parse(String(error.message).replace(/^[^{]*/, '')); } catch { /* not JSON */ }
      throw Object.assign(new Error(data.message || error.message), { status: [409, 429].includes(error.status) ? error.status : 502, error: data.error || 'content_failed' });
    });
    return JSON.parse(response.body);
  }

  /** Sources as the running gateway sees them, with the app's state and hint. No alert content. */
  async function sources() {
    const { sources: list } = await call('GET', '/api/admin/devices', { admin: true });
    return list.map((source) => {
      // A gateway older than this app records no errorClass: classify its error text here.
      const errorClass = source.errorClass || (source.ok === false && source.lastError ? classifySourceError({ code: String(source.lastError).match(/\b(E[A-Z]{3,})\b/)?.[1], message: source.lastError }) : null);
      return {
      name: source.name, kind: source.kind || null,
      // A gateway older than this app reports no newestAt at all: freshness unknown until it restarts.
      state: source.ok === true && !('newestAt' in source) ? 'connected' : sourceState(source, { lookbackMinutes: config.lookbackMinutes }),
      count: source.count ?? 0, newestAt: source.newestAt || null, lastRun: source.lastRun || null, lastSuccessAt: source.lastSuccessAt || null,
      errorClass, hint: errorClass ? ERROR_HINTS[errorClass] : source.ok === true && !('newestAt' in source) ? 'The running gateway is older than this app: restart it to see whether data is recent.' : null, error: source.ok === false ? source.lastError : null,
      };
    });
  }

  function logTail(lines = 20) {
    try { return readFileSync(files.logFile, 'utf8').split('\n').slice(-lines - 1).join('\n').trim(); } catch { return ''; }
  }

  async function stop({ waitMs = 10000 } = {}) {
    if (service()) throw new Error('The gateway runs as the siem-xr user service: stop it with systemctl --user stop siem-xr');
    const live = [...new Set([readPid(files.pidFile), readPid(files.lockFile)])].filter(alive);
    if (!live.length) {
      rmSync(files.pidFile, { force: true }); // no such process any more: the file is stale
      return { stopped: false, reason: (await health()) ? 'a gateway answers but was not started from this folder (no pid file or lock)' : 'not running' };
    }
    // Signal only a process confirmed to be this folder's gateway; never a reused number.
    const pid = live.find((candidate) => identify(candidate) === 'yes');
    if (!pid) {
      const other = live[0];
      const why = identify(other) === 'no'
        ? 'is not the SIEM XR gateway (the number was probably reused after the gateway ended)'
        : 'could not be confirmed as the SIEM XR gateway on this system';
      throw new Error(`process ${other}, named in gateway.pid or gateway.lock, ${why}. Nothing was stopped and both files were left as they are; check it with "ps -p ${other} -o args=" before removing them.`);
    }
    process.kill(pid, 'SIGTERM');
    const isGateway = () => alive(pid) && identify(pid) === 'yes';
    const started = Date.now();
    while (isGateway() && Date.now() - started < waitMs) await sleep(100);
    if (isGateway()) throw new Error(`the gateway (process ${pid}) did not stop within ${waitMs / 1000} s`);
    rmSync(files.pidFile, { force: true });
    return { stopped: true, pid };
  }

  async function start({ waitMs = 15000 } = {}) {
    if (service()) throw new Error('The gateway runs as the siem-xr user service: start it with systemctl --user start siem-xr');
    const now = await status();
    if (now.running && !now.outdated) return { started: false, reason: 'already running', status: now };
    if (now.running && now.outdated) await stop();
    mkdirSync(files.dataDir, { recursive: true, mode: 0o700 });
    const log = openSync(files.logFile, 'a', 0o600);
    // stdout is a file, so the gateway never prints a pairing code into it (G03).
    const child = spawn(process.execPath, [SERVER], { cwd: ROOT, env, detached: true, stdio: ['ignore', log, log] });
    closeSync(log);
    let exited = null;
    child.once('exit', (code) => { exited = code ?? 'signal'; });
    child.unref();
    writeFileSync(files.pidFile, `${child.pid}\n`, { mode: 0o600 });
    const started = Date.now();
    while (Date.now() - started < waitMs) {
      if (exited !== null) {
        rmSync(files.pidFile, { force: true });
        const tail = logTail(8);
        throw new Error(`the gateway stopped at start (exit ${exited})${tail ? `:\n${tail}` : ''}`);
      }
      const up = await health();
      if (up?.ok) return { started: true, pid: child.pid, status: await status() };
      await sleep(200);
    }
    throw new Error(`the gateway did not answer within ${waitMs / 1000} s (log: ${files.logFile})`);
  }

  return { status, sources, start, stop, health, logTail, files, base, pair, content };
}

/** True when a gateway pid file names a live process (used by tests and the app's shutdown). */
export const pidAlive = (file) => existsSync(file) && alive(readPid(file));
