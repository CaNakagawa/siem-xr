// Persistent gateway state (devices, sessions, pairing codes, local alert statuses) and the
// audit log. Secrets are stored only as SHA-256 digests. Files are owner-only.

import { createHash, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import { appendFile, mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export const digest = (value) => createHash('sha256').update(String(value)).digest('hex');

export function safeEqual(a, b) {
  const left = Buffer.from(digest(a));
  const right = Buffer.from(digest(b));
  return timingSafeEqual(left, right);
}

/** The person behind a device: the analyst named at pairing (devices paired before 0.9.7: the device name). */
export const analystOf = (device) => device?.analyst || device?.name || '';

const EMPTY = () => ({ version: 1, devices: [], sessions: [], pairings: [], statuses: {}, triage: [] });
/** Triage log entries kept (newest), and how long (with SIEMXR_RETENTION_DAYS). */
export const TRIAGE_LOG_MAX = 5000;

/**
 * Claim the data folder for this process: two gateways on one folder would overwrite each other's
 * state, cases and pairing codes. Returns a release function. A lock left by a process that no
 * longer runs is taken over; one held by this same process (tests) is allowed.
 */
export function lockDataDir(dataDir) {
  const file = path.join(dataDir, 'gateway.lock');
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      writeFileSync(file, `${process.pid}\n`, { flag: 'wx', mode: 0o600 });
      return () => { try { if (readFileSync(file, 'utf8').trim() === String(process.pid)) rmSync(file); } catch { /* already gone */ } };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const pid = Number.parseInt(readFileSync(file, 'utf8'), 10);
      if (pid === process.pid) return () => {};
      if (Number.isInteger(pid) && pid > 0 && running(pid)) {
        throw new Error(`another gateway (process ${pid}) already uses ${dataDir}; stop it first, or give this one its own SIEMXR_DATA_DIR`);
      }
      rmSync(file, { force: true });
    }
  }
  throw new Error(`could not lock ${dataDir}`);
}

function running(pid) {
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
}

export async function openState(dataDir) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const info = await stat(dataDir);
  if (process.platform !== 'win32' && (info.mode & 0o022) !== 0) {
    throw new Error(`${dataDir} can be written by other users; use a private folder (chmod 700)`);
  }
  const file = path.join(dataDir, 'state.json');
  const auditFile = path.join(dataDir, 'audit.jsonl');
  let state;
  try {
    state = { ...EMPTY(), ...JSON.parse(await readFile(file, 'utf8')) };
  } catch (error) {
    if (error.code !== 'ENOENT') throw new Error(`${file}: ${error.message}`);
    state = EMPTY();
  }

  let writing = Promise.resolve();
  const persist = () => {
    writing = writing.then(async () => {
      const temp = `${file}.${process.pid}.tmp`;
      await writeFile(temp, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
      await rename(temp, file);
    });
    return writing;
  };

  const audit = (action, details = {}) => appendFile(
    auditFile,
    `${JSON.stringify({ at: new Date().toISOString(), action, ...details })}\n`,
    { mode: 0o600 },
  );

  const prune = () => {
    const now = Date.now();
    state.sessions = state.sessions.filter((item) => Date.parse(item.expiresAt) > now);
    state.pairings = state.pairings.filter((item) => Date.parse(item.expiresAt) > now);
  };

  return {
    get state() { return state; },
    audit,

    /**
     * A one-time code (or QR invite) for one analyst on one device. `analyst` is the person the
     * gateway owner vouches for; `role` is 'analyst' or 'lead'. Host access is two separate,
     * explicit grants: `desktop` (remote desktop) and `shell` (the preconfigured shell).
     */
    async createPairing(name, desktop = false, qr = false, { analyst = name, role = 'analyst', shell = false } = {}) {
      prune();
      const code = qr ? randomBytes(32).toString('base64url') : String(randomInt(0, 100_000_000)).padStart(8, '0');
      const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
      state.pairings.push({ digest: digest(code), name, expiresAt, desktop, shell: shell === true, analyst, role });
      await persist();
      await audit('pairing_created', { deviceName: name, analyst, role, expiresAt, desktop, shell: shell === true, qr });
      return qr ? { invite: code, expiresAt } : { code, expiresAt };
    },

    /** Withdraw an unused code (a newer one replaced it). Audited without the code; false if already used or expired. */
    async cancelPairing(code, reason = 'replaced') {
      prune();
      const wanted = digest(code);
      const pairing = state.pairings.find((item) => item.digest === wanted);
      if (!pairing) return false;
      state.pairings = state.pairings.filter((item) => item !== pairing);
      await persist();
      await audit('pairing_cancelled', { deviceName: pairing.name, reason });
      return true;
    },

    /** Exchange a one-time code for a device and a session token. Returns null if the code is wrong. */
    async redeemPairing(code, sessionHours, sourceAddress) {
      prune();
      const wanted = digest(code);
      const pairing = state.pairings.find((item) => item.digest === wanted);
      if (!pairing) return null;
      state.pairings = state.pairings.filter((item) => item !== pairing);
      const device = {
        desktop: pairing.desktop === true, shell: pairing.shell === true, id: randomUUID(), name: pairing.name,
        analyst: pairing.analyst || pairing.name, role: pairing.role === 'lead' ? 'lead' : 'analyst',
        createdAt: new Date().toISOString(), revokedAt: null,
      };
      state.devices.push(device);
      const token = randomBytes(32).toString('base64url');
      const expiresAt = new Date(Date.now() + sessionHours * 3_600_000).toISOString();
      state.sessions.push({ digest: digest(token), deviceId: device.id, expiresAt });
      await persist();
      await audit('device_paired', { deviceId: device.id, deviceName: device.name, analyst: device.analyst, role: device.role, sourceAddress });
      return { device, token, expiresAt };
    },

    /** A session for a person who signed in with SSO (oidc.mjs): a device record per sign-in, no host access. */
    async createSsoSession({ analyst, role, subject }, sessionHours, sourceAddress) {
      prune();
      // Cases belong to analyst names, so a name stays with the first account (issuer + subject)
      // that signed in with it. Another account that now shows the same name is refused.
      const account = digest(String(subject || ''));
      const key = `name:${analyst}`; // prefixed: a name such as __proto__ stays a plain key
      state.ssoNames ||= {};
      if (Object.hasOwn(state.ssoNames, key) && state.ssoNames[key] !== account) {
        throw Object.assign(new Error(`The name "${analyst}" already belongs to another account. Ask the owner to check the identity provider.`), { statusCode: 403, code: 'sso_name_taken' });
      }
      state.ssoNames[key] = account;
      const device = {
        desktop: false, shell: false, id: randomUUID(), name: 'sso', analyst, role: role === 'lead' ? 'lead' : 'analyst', sso: true,
        createdAt: new Date().toISOString(), revokedAt: null,
      };
      state.devices.push(device);
      const token = randomBytes(32).toString('base64url');
      const expiresAt = new Date(Date.now() + sessionHours * 3_600_000).toISOString();
      state.sessions.push({ digest: digest(token), deviceId: device.id, expiresAt });
      await persist();
      await audit('sso_signed_in', { deviceId: device.id, analyst, role: device.role, subject: digest(subject).slice(0, 16), sourceAddress });
      return { device, token, expiresAt };
    },

    deviceForSession(token) {
      if (!token) return null;
      const wanted = digest(token);
      const session = state.sessions.find((item) => item.digest === wanted && Date.parse(item.expiresAt) > Date.now());
      if (!session) return null;
      const device = state.devices.find((item) => item.id === session.deviceId);
      if (!device || device.revokedAt) return null;
      return { device, session };
    },

    async endSession(token, device) {
      const wanted = digest(token);
      state.sessions = state.sessions.filter((item) => item.digest !== wanted);
      await persist();
      if (device) await audit('session_ended', { deviceId: device.id, analyst: analystOf(device) });
    },

    /** Local alert statuses older than `days` whose alert the gateway no longer holds. */
    async pruneStatuses(days, liveIds) {
      if (!days) return 0;
      const limit = Date.now() - days * 86_400_000;
      let removed = 0;
      for (const [id, record] of Object.entries(state.statuses)) {
        if (!liveIds.has(id) && Date.parse(record.at) < limit) { delete state.statuses[id]; removed++; }
      }
      if (removed) await persist();
      return removed;
    },

    async revokeDevice(id) {
      const device = state.devices.find((item) => item.id === id);
      if (!device) return null;
      device.revokedAt = device.revokedAt || new Date().toISOString();
      state.sessions = state.sessions.filter((item) => item.deviceId !== id);
      await persist();
      await audit('device_revoked', { deviceId: id, deviceName: device.name });
      return device;
    },

    /**
     * A status change, with its verdict and reason when given (triage-reasons.js). Every change is
     * also a triage log entry, so a quick decision in the headset can be completed in the browser.
     * `snapshot` is the alert as the analyst saw it (title, severity, host...), for the log page.
     */
    async setStatus(alertId, status, device, { verdict, reason, note, via, snapshot } = {}) {
      const revision = (state.statuses[alertId]?.revision ?? 0) + 1;
      const at = new Date().toISOString();
      const record = { status, revision, by: analystOf(device), deviceId: device.id, at, ...(verdict ? { verdict } : {}), ...(reason ? { reason } : {}) };
      const previous = state.statuses[alertId]?.status || snapshot?.status || 'open';
      state.statuses[alertId] = record;
      const entry = {
        id: randomUUID(), alertId, at, by: analystOf(device), deviceId: device.id, deviceName: device.name,
        via: via === 'headset' ? 'headset' : via === 'browser' ? 'browser' : 'unknown',
        status, previous, ...(verdict ? { verdict } : {}), ...(reason ? { reason } : {}), ...(note ? { note } : {}),
        ...(snapshot ? { alert: snapshot } : {}),
      };
      state.triage = [...(state.triage || []), entry].slice(-TRIAGE_LOG_MAX);
      record.entryId = entry.id;
      await persist();
      await audit('alert_status_changed', { alertId, status, ...(verdict ? { verdict } : {}), via: entry.via, deviceId: device.id, deviceName: device.name, analyst: analystOf(device) });
      return record;
    },

    /** The triage log, newest first. */
    triageLog({ limit = 200 } = {}) {
      return [...(state.triage || [])].reverse().slice(0, limit);
    },

    /**
     * Complete a log entry later (verdict, reason, note). Only its analyst or a lead may. When it
     * is still the alert's current status, the status record follows (the wall shows the verdict).
     */
    async editTriage(entryId, changes, device) {
      const entry = (state.triage || []).find((item) => item.id === entryId);
      if (!entry) return { error: 'not_found' };
      if (entry.by !== analystOf(device) && device.role !== 'lead') return { error: 'forbidden' };
      for (const key of ['verdict', 'reason', 'note']) {
        if (changes[key] === undefined) continue;
        if (changes[key] === '' || changes[key] === null) delete entry[key];
        else entry[key] = changes[key];
      }
      entry.editedAt = new Date().toISOString();
      entry.editedBy = analystOf(device);
      const current = state.statuses[entry.alertId];
      let status = null;
      if (current && current.entryId === entry.id) {
        for (const key of ['verdict', 'reason']) { if (entry[key]) current[key] = entry[key]; else delete current[key]; }
        status = current;
      }
      await persist();
      await audit('triage_completed', { alertId: entry.alertId, entryId, fields: Object.keys(changes), deviceId: device.id, analyst: analystOf(device) });
      return { entry, status };
    },

    /** Triage log entries older than `days` (SIEMXR_RETENTION_DAYS). */
    async pruneTriage(days) {
      if (!days) return 0;
      const limit = Date.now() - days * 86_400_000;
      const before = (state.triage || []).length;
      state.triage = (state.triage || []).filter((entry) => Date.parse(entry.at) >= limit);
      const removed = before - state.triage.length;
      if (removed) await persist();
      return removed;
    },
  };
}
