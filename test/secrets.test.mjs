// Local credential store: source order, plain-text warnings, *_FILE permissions, unknown names,
// and (when systemd-creds is available) a real encrypt/decrypt round trip in a temporary folder.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmod, mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { checkName, decryptSecret, encryptSecret, resolveSecrets } from '../services/gateway/src/secrets.mjs';

/** A stand-in for systemd-creds that "encrypts" by reversing the text. */
function fakeRun(files) {
  return (args, input) => {
    if (args[0] === 'encrypt') { files.set(args[3], Buffer.from([...input.toString()].reverse().join(''))); return Buffer.alloc(0); }
    if (args[0] === 'decrypt') return Buffer.from([...files.get(args[2]).toString()].reverse().join(''));
    throw new Error('unexpected');
  };
}

test('secrets come from the service, then the store, then *_FILE, then plain .env (with warnings)', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-secrets-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = path.join(dir, 'store');
  const service = path.join(dir, 'service');
  await mkdir(store); await mkdir(service);
  const files = new Map();
  const run = (args, input) => {
    const result = fakeRun(files)(args, input);
    return result;
  };
  encryptSecret(store, 'SPLUNK_PASSWORD', 'from-store', run);
  // existsSync must see the store file: write a placeholder where the fake keeps it.
  await writeFile(path.join(store, 'SPLUNK_PASSWORD.cred'), 'x');
  await writeFile(path.join(service, 'WAZUH_PASSWORD'), 'from-service\n');
  const keyFile = path.join(dir, 'elastic.key');
  await writeFile(keyFile, 'from-file\n');
  await chmod(keyFile, 0o600);

  const { env, sources, warnings } = resolveSecrets({
    CREDENTIALS_DIRECTORY: service,
    SPLUNK_PASSWORD: 'old-plain', WAZUH_PASSWORD: '', ELASTIC_API_KEY_FILE: keyFile, SIEMXR_ADMIN_TOKEN: 'plain-token', SPLUNK_URL: 'https://x',
  }, { dir: store, run });
  assert.equal(env.WAZUH_PASSWORD, 'from-service');
  assert.equal(env.SPLUNK_PASSWORD, 'from-store', 'the store wins over a stale .env line');
  assert.equal(env.ELASTIC_API_KEY, 'from-file');
  assert.equal(env.SIEMXR_ADMIN_TOKEN, 'plain-token');
  assert.equal(env.SPLUNK_URL, 'https://x', 'other settings pass through');
  assert.deepEqual(sources, { SIEMXR_ADMIN_TOKEN: 'env', SPLUNK_PASSWORD: 'store', ELASTIC_API_KEY: 'file', WAZUH_PASSWORD: 'service' });
  assert.ok(warnings.some((w) => /SIEMXR_ADMIN_TOKEN is in plain text/.test(w)));
  assert.ok(warnings.some((w) => /SPLUNK_PASSWORD is also in \.env/.test(w)));
  assert.ok(warnings.every((w) => !/from-|plain-token|old-plain/.test(w)), 'warnings never carry values');
});

test('a *_FILE readable by others is refused, and unknown names are rejected', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-secrets-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'k');
  await writeFile(file, 'v');
  await chmod(file, 0o644);
  assert.throws(() => resolveSecrets({ WAZUH_PASSWORD_FILE: file }, { dir, run: () => { throw new Error('no'); } }), /can be read by other users/);
  assert.throws(() => checkName('PATH'), /not a gateway secret/);
  assert.equal(checkName('WAZUH_PASSWORD'), 'WAZUH_PASSWORD');
});

let haveCreds = false;
try { execFileSync('systemd-creds', ['--version'], { stdio: 'ignore' }); haveCreds = true; } catch { /* not available */ }

test('systemd-creds round trip in the user scope (skipped without systemd-creds)', { skip: !haveCreds }, async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-secrets-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  try { encryptSecret(dir, 'EDR_LAB_TOKEN', 'round-trip-value'); } catch (error) { t.skip(`user credentials unavailable here: ${error.message}`); return; }
  assert.equal(decryptSecret(dir, 'EDR_LAB_TOKEN'), 'round-trip-value');
  const { env, sources } = resolveSecrets({}, { dir });
  assert.equal(env.EDR_LAB_TOKEN, 'round-trip-value');
  assert.equal(sources.EDR_LAB_TOKEN, 'store');
  // A file encrypted for one name does not decrypt under another.
  assert.throws(() => decryptSecret(dir, 'EDR_LAB_TOKEN', (args) => execFileSync('systemd-creds', ['--user', 'decrypt', '--name=WAZUH_PASSWORD', args[2], '-'], { stdio: ['pipe', 'pipe', 'pipe'] })));
});
