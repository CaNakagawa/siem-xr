// Settings file written by the desktop control app (docs/DESKTOP_CONTROL.md):
// the non-secret connection settings, in ~/.config/siem-xr/settings.env (SIEMXR_SETTINGS_FILE),
// owner-only. Secrets never go here: they live in the credential store (secrets.mjs).
//
// Only the keys in SETTINGS_KEYS are accepted. A key set in this file wins over the same key in
// .env, so what the app saved is what the gateway uses; real environment variables passed to the
// process by hand are overridden too, except SIEMXR_SETTINGS_FILE itself.

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEnv } from 'node:util';
import { SECRET_NAMES } from './secrets.mjs';

/** Non-secret settings the app may write, grouped for the forms. */
export const SETTINGS_GROUPS = {
  gateway: ['SIEMXR_HOST', 'SIEMXR_PORT', 'SIEMXR_TLS_CERT', 'SIEMXR_TLS_KEY', 'SIEMXR_PUBLIC_ORIGIN', 'SIEMXR_GATEWAY_CA', 'SIEMXR_LOOKBACK_MINUTES'],
  splunk: ['SPLUNK_URL', 'SPLUNK_USERNAME', 'SPLUNK_CA_FILE', 'SPLUNK_TLS_SERVERNAME', 'SPLUNK_SEARCH', 'SPLUNK_ALERT_SOURCE'],
  elastic: ['ELASTIC_URL', 'ELASTIC_CA_FILE', 'ELASTIC_INDEX'],
  wazuh: ['WAZUH_URL', 'WAZUH_USERNAME', 'WAZUH_CA_FILE', 'WAZUH_TLS_SERVERNAME', 'WAZUH_INDEX', 'WAZUH_MIN_LEVEL'],
  sentinel: ['SENTINEL_TENANT_ID', 'SENTINEL_CLIENT_ID', 'SENTINEL_WORKSPACE_ID', 'SENTINEL_MIN_SEVERITY'],
  reputation: ['SIEMXR_REPUTATION'],
  // Where hunts and playbooks come from (content.mjs): the owner's folders and the content repository.
  content: ['SIEMXR_HUNTS_DIR', 'SIEMXR_PLAYBOOKS_DIR', 'SIEMXR_CONTENT_REPO', 'SIEMXR_CONTENT_REF', 'SIEMXR_CONTENT_PATH', 'SIEMXR_CONTENT_HUNTS_PATH', 'SIEMXR_CONTENT_CA_FILE'],
  // What the hunts read in this environment: Splunk base searches ($base:...$) and indexes.
  hunts: ['SIEMXR_HUNT_SPLUNK_PROCESSES', 'SIEMXR_HUNT_SPLUNK_LOGONS', 'SIEMXR_HUNT_SPLUNK_CONNECTIONS', 'SIEMXR_HUNT_ELASTIC_INDEX', 'SIEMXR_HUNT_WAZUH_INDEX'],
};
export const SETTINGS_KEYS = Object.values(SETTINGS_GROUPS).flat();

/** The secret names each source needs (shown as "set" or "not set", never as values). */
export const SOURCE_SECRETS = {
  splunk: ['SPLUNK_TOKEN', 'SPLUNK_PASSWORD'],
  elastic: ['ELASTIC_API_KEY'],
  wazuh: ['WAZUH_PASSWORD'],
  sentinel: ['SENTINEL_CLIENT_SECRET'],
  reputation: ['SIEMXR_ABUSEIPDB_KEY', 'SIEMXR_VIRUSTOTAL_KEY'],
  content: ['SIEMXR_CONTENT_TOKEN'],
};

export const settingsFile = (env = process.env) => path.resolve(env.SIEMXR_SETTINGS_FILE || path.join(os.homedir(), '.config', 'siem-xr', 'settings.env'));

/** Throws unless every key is an allowed setting and every value fits on one line. */
export function checkSettings(values) {
  for (const [key, value] of Object.entries(values)) {
    if (SECRET_NAMES.includes(key)) throw new Error(`${key} is a secret: save it in the credential store, not in the settings file`);
    if (!SETTINGS_KEYS.includes(key)) throw new Error(`${key} is not a setting the app can change`);
    if (typeof value !== 'string' || /[\r\n\0]/.test(value) || value.length > 2000) throw new Error(`${key}: the value must be one line of text`);
  }
  return values;
}

/** Read the settings file; {} when it does not exist. Refuses a file other users can read or change. */
export function readSettings(file) {
  if (!existsSync(file)) return {};
  const info = statSync(file);
  if (process.platform !== 'win32' && (info.mode & 0o077)) throw new Error(`${file} can be read by other users (chmod 600 ${file})`);
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && info.uid !== process.getuid()) throw new Error(`${file} belongs to another user`);
  return checkSettings(parseEnv(readFileSync(file, 'utf8')));
}

/** Write the whole settings file (owner-only, atomic). Empty values remove the key. */
export function writeSettings(file, values) {
  const clean = Object.fromEntries(Object.entries(checkSettings(values)).filter(([, value]) => value !== ''));
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  // Node's parseEnv takes '...' and `...` literally (no escapes), so pick a quote the value lacks.
  const quote = (value) => {
    if (/^[\w.:/@,+=-]*$/.test(value)) return value;
    if (!value.includes("'")) return `'${value}'`;
    if (!value.includes('`')) return `\`${value}\``;
    throw new Error('a value cannot hold both \' and ` (settings file)');
  };
  const body = ['# SIEM XR settings, written by the desktop control app. No secrets here (credential store).',
    ...SETTINGS_KEYS.filter((key) => key in clean).map((key) => `${key}=${quote(clean[key])}`), ''].join('\n');
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, body, { mode: 0o600 });
  chmodSync(temp, 0o600);
  renameSync(temp, file);
  return clean;
}

/** The environment with the settings file applied over it. */
export function applySettings(env = process.env, file = settingsFile(env)) {
  const values = readSettings(file);
  return { env: { ...env, ...values }, settings: Object.keys(values), settingsFile: file };
}
