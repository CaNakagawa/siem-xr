// Local credential store: the gateway's secrets (SIEM credentials, API keys, the admin token)
// kept out of .env, encrypted on disk with systemd-creds (the per-user key, sealed to the TPM2
// when the machine has one), and decrypted only in the gateway process at start.
//
// For each secret, the first source that has it wins:
//   1. $CREDENTIALS_DIRECTORY/<NAME>      the gateway runs as a systemd service (LoadCredentialEncrypted=)
//   2. <store>/<NAME>.cred                the local store: SIEMXR_CREDENTIALS_DIR, default
//                                         ~/.config/siem-xr/credentials (npm run secrets -- set NAME)
//   3. <NAME>_FILE=/path                  a file readable only by its owner (Docker, Vault Agent...)
//   4. <NAME> in the environment or .env  still accepted, with a warning: plain text
//
// Values never reach logs: only names and sources are reported.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Every variable that holds a secret value. */
export const SECRET_NAMES = [
  'SIEMXR_ADMIN_TOKEN',
  'SPLUNK_TOKEN', 'SPLUNK_PASSWORD', 'ELASTIC_API_KEY', 'WAZUH_PASSWORD', 'SENTINEL_CLIENT_SECRET', 'EDR_LAB_TOKEN',
  'SIEMXR_OIDC_CLIENT_SECRET',
  'SIEMXR_ABUSEIPDB_KEY', 'SIEMXR_VIRUSTOTAL_KEY', 'SIEMXR_CONTENT_TOKEN',
  'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'DEEPSEEK_API_KEY', 'SIEMXR_AI_CUSTOM_KEY',
  'SPLUNK_HEC_TOKEN', 'SPLUNK_LOADER_TOKEN', 'ELASTIC_LOADER_API_KEY',
];
const NAME = /^[A-Z][A-Z0-9_]{1,63}$/;

export const storeDir = (env = process.env) => path.resolve(env.SIEMXR_CREDENTIALS_DIR || path.join(os.homedir(), '.config', 'siem-xr', 'credentials'));
export const credFile = (dir, name) => path.join(dir, `${name}.cred`);

/** Throws unless the name is one of the gateway's secrets. */
export function checkName(name) {
  if (!NAME.test(name || '') || !SECRET_NAMES.includes(name)) throw new Error(`${name || '(empty)'} is not a gateway secret. Known: ${SECRET_NAMES.join(', ')}`);
  return name;
}

/** Runs systemd-creds in the user scope. stdin carries the value, never the command line. */
export function systemdCreds(args, input) {
  try {
    return execFileSync('systemd-creds', ['--user', ...args], { input, stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 1024 * 1024, timeout: 15000 });
  } catch (error) {
    if (error.code === 'ENOENT') throw new Error('systemd-creds is not installed (systemd 256 or later). Use <NAME>_FILE with a file only you can read instead.');
    throw new Error(`systemd-creds ${args[0]} failed: ${String(error.stderr || error.message).trim().split('\n').pop()}`);
  }
}

export function encryptSecret(dir, name, value, run = systemdCreds) {
  checkName(name);
  if (!value) throw new Error('empty value');
  run(['encrypt', `--name=${name}`, '-', credFile(dir, name)], Buffer.from(value));
}

export function decryptSecret(dir, name, run = systemdCreds) {
  return run(['decrypt', `--name=${name}`, credFile(dir, name), '-']).toString('utf8').replace(/\r?\n$/, '');
}

/** A *_FILE secret: refused when group or others can read it, or when it is not a regular file. */
function readSecretFile(file, name) {
  const info = statSync(file);
  if (!info.isFile()) throw new Error(`${name}_FILE is not a regular file`);
  if (process.platform !== 'win32' && (info.mode & 0o077)) throw new Error(`${name}_FILE can be read by other users (chmod 600 ${file})`);
  return readFileSync(file, 'utf8').replace(/\r?\n$/, '');
}

/**
 * The environment with every secret resolved from the most protected source that has it.
 * Returns { env, sources: { NAME: 'service'|'store'|'file'|'env' }, warnings: [...] }.
 */
export function resolveSecrets(env = process.env, { run = systemdCreds, dir = storeDir(env) } = {}) {
  const out = { ...env };
  const sources = {};
  const warnings = [];
  const serviceDir = env.CREDENTIALS_DIRECTORY;
  for (const name of SECRET_NAMES) {
    const plain = env[name] !== undefined && env[name] !== '';
    let value, source;
    try {
      if (serviceDir && existsSync(path.join(serviceDir, name))) { value = readFileSync(path.join(serviceDir, name), 'utf8').replace(/\r?\n$/, ''); source = 'service'; }
      else if (existsSync(credFile(dir, name))) { value = decryptSecret(dir, name, run); source = 'store'; }
      else if (env[`${name}_FILE`]) { value = readSecretFile(env[`${name}_FILE`], name); source = 'file'; }
      else if (plain) { value = env[name]; source = 'env'; }
    } catch (error) {
      throw new Error(`Secret ${name}: ${error.message}`);
    }
    if (source === undefined) continue;
    out[name] = value;
    sources[name] = source;
    if (source === 'env') warnings.push(`${name} is in plain text in .env or the environment: move it with npm run secrets -- migrate ${name}`);
    else if (plain) warnings.push(`${name} is also in .env; the ${source === 'store' ? 'credential store' : source} value is used. Remove the .env line.`);
  }
  return { env: out, sources, warnings };
}
