#!/usr/bin/env node
// Create (or reset) the gateway's read-only Splunk user and store its password in .env.
//
//   node scripts/splunk-user.mjs [https://splunk:8089] [user] [role]
//
// For Splunk servers where token authentication is unavailable (for example while the KV Store
// is down). The owner types a Splunk admin name and password at the prompt; they are used for
// these REST calls only, never stored or printed. The new user's password is random (288 bits),
// goes straight into .env (mode 600), and is never shown. The user must have only the given role,
// which the owner creates beforehand with the `search` capability on the indexes SIEM XR may read.
// Afterwards it runs `npm run check` and restarts the gateway.

import { readFileSync, appendFileSync, chmodSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { checkBaseUrl, loadCa, request } from '../packages/connectors/lib/http.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENV_FILE = path.join(ROOT, '.env');
const envText = readFileSync(ENV_FILE, 'utf8');
const envValue = (key) => envText.match(new RegExp(`^${key}=(.*)$`, 'm'))?.[1]?.trim();
// The Splunk management URL: the first argument, else SPLUNK_URL from .env.
const [urlArg = envValue('SPLUNK_URL'), userName = 'siemxr', role = 'siemxr_read'] = process.argv.slice(2);
if (!urlArg) { console.error('usage: node scripts/splunk-user.mjs <https://splunk-host:8089> [user] [role]  (or set SPLUNK_URL in .env)'); process.exit(2); }
const baseUrl = checkBaseUrl(urlArg, 'Splunk URL');
const caFile = envValue('SPLUNK_CA_FILE') || 'data/splunk-ca.pem';
const ca = loadCa(path.resolve(ROOT, caFile));
const servername = envValue('SPLUNK_TLS_SERVERNAME') || 'SplunkServerDefaultCert';

function ask(question, hidden = false) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) rl._writeToOutput = (text) => { if (text.startsWith(question)) process.stdout.write(question); };
    rl.question(question, (answer) => { rl.close(); if (hidden) process.stdout.write('\n'); resolve(answer); });
  });
}

const basic = (name, password) => `Basic ${Buffer.from(`${name}:${password}`, 'utf8').toString('base64')}`;
async function call(method, pathname, authorization, form) {
  const body = form ? new URLSearchParams({ ...form, output_mode: 'json' }).toString() : undefined;
  const url = `${baseUrl}${pathname}${form ? '' : `${pathname.includes('?') ? '&' : '?'}output_mode=json`}`;
  const headers = { authorization, ...(body ? { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(body) } : {}) };
  const response = await request(url, { method, headers, body, ca, servername, timeoutMs: 20000 });
  return JSON.parse(response.body);
}

if (/^SPLUNK_PASSWORD=/m.test(envText)) {
  console.error('SPLUNK_PASSWORD is already in .env. Remove that line first to reset the password.');
  process.exit(1);
}
if (userName.includes(':')) throw new Error('the user name must not contain ":"');

console.log(`Splunk ${baseUrl}: create read-only user "${userName}" with role "${role}" only.`);
const adminName = (await ask('Splunk admin user [admin]: ')).trim() || 'admin';
const adminAuth = basic(adminName, await ask('Splunk admin password (not shown, not stored): ', true));

const roleEntry = (await call('GET', `/services/authorization/roles/${encodeURIComponent(role)}`, adminAuth)).entry?.[0]?.content;
const extra = (roleEntry?.capabilities || []).filter((capability) => capability !== 'search');
if (!roleEntry) throw new Error(`role ${role} not found; create it first`);
if (extra.length || roleEntry.imported_roles?.length) {
  throw new Error(`role ${role} has more than the search capability (${[...extra, ...(roleEntry.imported_roles || []).map((name) => `imports ${name}`)].join(', ')}); fix the role first`);
}

const password = randomBytes(36).toString('base64url');
let exists = true;
try { await call('GET', `/services/authentication/users/${encodeURIComponent(userName)}`, adminAuth); } catch (error) { if (error.status === 404) exists = false; else throw error; }
if (exists) await call('POST', `/services/authentication/users/${encodeURIComponent(userName)}`, adminAuth, { password, roles: role });
else await call('POST', '/services/authentication/users', adminAuth, { name: userName, password, roles: role, realname: 'SIEM XR gateway (read-only)', defaultApp: 'search' });

// Prove the new login works and carries only the read-only role.
const context = (await call('GET', '/services/authentication/current-context', basic(userName, password))).entry?.[0]?.content;
if (!context || context.username !== userName || context.roles.join() !== role) throw new Error(`unexpected roles for ${userName}: ${context?.roles}`);
console.log(`${exists ? 'Reset' : 'Created'} ${userName}; it logs in with role ${context.roles.join(', ')} only.`);

const lines = [];
if (!/^SPLUNK_URL=/m.test(envText)) lines.push(`SPLUNK_URL=${baseUrl}`);
if (!/^SPLUNK_USERNAME=/m.test(envText)) lines.push(`SPLUNK_USERNAME=${userName}`);
lines.push(`SPLUNK_PASSWORD=${password}`);
appendFileSync(ENV_FILE, `${envText.endsWith('\n') ? '' : '\n'}${lines.join('\n')}\n`);
chmodSync(ENV_FILE, 0o600);
console.log('Stored in .env (owner-only). The password was not shown.');

console.log('\nChecking sources (npm run check):');
spawnSync('npm', ['run', '--silent', 'check'], { cwd: ROOT, stdio: 'inherit' });
console.log('\nRestarting the gateway:');
spawnSync('./install.sh', ['stop'], { cwd: ROOT, stdio: 'inherit' });
spawnSync('./install.sh', ['start'], { cwd: ROOT, stdio: 'inherit' });
