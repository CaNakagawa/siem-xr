// Credentials for the desktop control app: write, replace, remove, and "is it set?".
// Values go to the credential store (secrets.mjs, systemd-creds on Linux) and are never returned.

import { chmodSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { checkName, credFile, decryptSecret, encryptSecret, storeDir, systemdCreds } from '../gateway/src/secrets.mjs';
import { SOURCE_SECRETS } from '../gateway/src/settings.mjs';

export function createCredentials(env = process.env, { run = systemdCreds, dir = storeDir(env) } = {}) {
  /** Where each secret comes from: store, service, file, plain (in .env), or none. Never the value. */
  function status(names = Object.values(SOURCE_SECRETS).flat()) {
    return Object.fromEntries(names.map((name) => {
      checkName(name);
      if (env.CREDENTIALS_DIRECTORY && existsSync(`${env.CREDENTIALS_DIRECTORY}/${name}`)) return [name, 'service'];
      if (existsSync(credFile(dir, name))) return [name, 'store'];
      if (env[`${name}_FILE`]) return [name, 'file'];
      if (env[name]) return [name, 'plain'];
      return [name, 'none'];
    }));
  }

  /** Store a value; it is read back to check, then forgotten. */
  function set(name, value) {
    checkName(name);
    if (typeof value !== 'string' || !value || /[\r\n\0]/.test(value) || value.length > 8192) throw new Error(`${name}: give one line of text`);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
    encryptSecret(dir, name, value, run);
    chmodSync(credFile(dir, name), 0o600);
    if (decryptSecret(dir, name, run) !== value) {
      rmSync(credFile(dir, name), { force: true });
      throw new Error(`${name}: the stored value did not read back; nothing was kept`);
    }
    return { name, source: 'store' };
  }

  function remove(name) {
    checkName(name);
    const file = credFile(dir, name);
    const existed = existsSync(file);
    rmSync(file, { force: true });
    return { name, removed: existed };
  }

  return { status, set, remove, dir };
}
