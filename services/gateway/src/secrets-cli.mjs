// npm run secrets -- <command>: manage the gateway's local credential store (secrets.mjs).
//   list                 where each secret comes from (never its value)
//   set <NAME>           type a value (hidden) or pipe it on stdin; stored encrypted
//   migrate <NAME>|--all move values from .env into the store and remove their .env lines
//                        (a backup .env.bak-<time>-secrets is written first)
//   remove <NAME>        delete a stored secret
// Run it on the gateway host, as the user that runs the gateway. Restart the gateway afterwards.

import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { ROOT } from './config.mjs';
import { SECRET_NAMES, checkName, credFile, decryptSecret, encryptSecret, storeDir } from './secrets.mjs';

const ENV_FILE = path.join(ROOT, '.env');
const dir = storeDir();
const [command, ...args] = process.argv.slice(2);

const envLines = () => (existsSync(ENV_FILE) ? readFileSync(ENV_FILE, 'utf8').split('\n') : []);
const inDotEnv = (name) => envLines().some((line) => line.startsWith(`${name}=`));

function ensureDir() {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
}

function store(name, value) {
  ensureDir();
  encryptSecret(dir, name, value);
  chmodSync(credFile(dir, name), 0o600);
  if (decryptSecret(dir, name) !== value) throw new Error(`${name}: the stored value does not read back; nothing else was changed`);
}

/** A value typed without echo, or read from a pipe. */
function readValue(name) {
  if (!process.stdin.isTTY) {
    return new Promise((resolve) => { let data = ''; process.stdin.on('data', (chunk) => { data += chunk; }); process.stdin.on('end', () => resolve(data.replace(/\r?\n$/, ''))); });
  }
  process.stdout.write(`${name} (input hidden): `);
  return new Promise((resolve, reject) => {
    let value = '';
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.on('data', function onData(chunk) {
      for (const char of chunk.toString('utf8')) {
        if (char === '\r' || char === '\n') { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', onData); process.stdout.write('\n'); return resolve(value); }
        if (char === '\u0003') { process.stdin.setRawMode(false); process.stdout.write('\n'); return reject(new Error('cancelled')); }
        if (char === '\u007f' || char === '\b') value = value.slice(0, -1);
        else value += char;
      }
    });
  });
}

function removeFromDotEnv(names) {
  const lines = envLines();
  const kept = lines.filter((line) => !names.some((name) => line.startsWith(`${name}=`)));
  if (kept.length === lines.length) return null;
  const backup = `${ENV_FILE}.bak-${new Date().toISOString().replace(/\D/g, '').slice(0, 14)}-secrets`;
  copyFileSync(ENV_FILE, backup);
  chmodSync(backup, 0o600);
  writeFileSync(ENV_FILE, kept.join('\n'));
  return backup;
}

async function main() {
  if (command === 'list') {
    console.log(`Credential store: ${dir}`);
    for (const name of SECRET_NAMES) {
      const sources = [
        process.env.CREDENTIALS_DIRECTORY && existsSync(path.join(process.env.CREDENTIALS_DIRECTORY, name)) ? 'systemd service' : null,
        existsSync(credFile(dir, name)) ? 'store (encrypted)' : null,
        process.env[`${name}_FILE`] ? `file ${process.env[`${name}_FILE`]}` : null,
        inDotEnv(name) ? '.env (plain text)' : process.env[name] ? 'environment (plain text)' : null,
      ].filter(Boolean);
      if (sources.length) console.log(`  ${name.padEnd(28)} ${sources.join(' + ')}${sources.length > 1 ? '   <- the first one is used' : ''}`);
    }
    const plain = SECRET_NAMES.filter((name) => inDotEnv(name) && !existsSync(credFile(dir, name)));
    if (plain.length) console.log(`\nStill in plain text in .env: ${plain.join(', ')}\nMove them with: npm run secrets -- migrate --all`);
    return;
  }
  if (command === 'set') {
    const name = checkName(args[0]);
    store(name, await readValue(name));
    console.log(`${name} stored in ${credFile(dir, name)} (encrypted).${inDotEnv(name) ? ` It is still in .env: run npm run secrets -- migrate ${name} or delete that line.` : ''} Restart the gateway.`);
    return;
  }
  if (command === 'migrate') {
    const names = args[0] === '--all' ? SECRET_NAMES.filter((name) => inDotEnv(name)) : [checkName(args[0])];
    if (!names.length) return console.log('No secrets left in .env.');
    for (const name of names) {
      const value = process.env[name];
      if (!value) throw new Error(`${name} has no value in .env (run with npm run secrets, which loads .env)`);
      store(name, value);
      console.log(`  ${name}: stored (encrypted) and verified`);
    }
    const backup = removeFromDotEnv(names);
    console.log(`${names.length} secret(s) moved out of .env.${backup ? ` Backup of the old .env: ${backup} (delete it once the gateway starts fine).` : ''} Restart the gateway.`);
    return;
  }
  if (command === 'remove') {
    const name = checkName(args[0]);
    if (!existsSync(credFile(dir, name))) return console.log(`${name} is not in the store.`);
    rmSync(credFile(dir, name));
    console.log(`${name} removed from the store. Restart the gateway.`);
    return;
  }
  console.log('Usage: npm run secrets -- list | set <NAME> | migrate <NAME>|--all | remove <NAME>');
  process.exitCode = 2;
}

main().catch((error) => { console.error(`secrets: ${error.message}`); process.exitCode = 1; });
