#!/usr/bin/env node
// Save the Linux login the remote desktop uses, so the headset skips xrdp's login screen (0.9.1).
//
//   npm run rdp-login              ask for the user and password here, on the gateway computer
//   npm run rdp-login -- --status  say whether a login is saved (never shows the password)
//   npm run rdp-login -- --forget  delete it; the headset shows xrdp's login screen again
//
// The password is typed on this computer's keyboard (not shown) and stored in data/rdp-login,
// owner-only (mode 600), like the SIEM credentials in .env. The gateway reads it at each Connect
// and hands it to the local RDP helper over a private pipe; it never reaches the headset or the
// browser. Anyone with this computer's account, or a paired device with the RDP grant, then gets
// the signed-in desktop: revoke a lost headset with `npm run devices`.

import { writeFileSync, renameSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { userInfo } from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { readLogin, helperSupportsLogin } from '../services/gateway/src/desktop.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.resolve(ROOT, process.env.SIEMXR_DATA_DIR || 'data');
const FILE = path.join(DATA, 'rdp-login');
const arg = process.argv[2];

if (arg === '--status') {
  const login = readLogin(DATA);
  console.log(!login ? 'No login saved: the headset shows the xrdp login screen.' : login.error ? login.error : `Saved for Linux user "${login.username}".`);
  if (login && !login.error) console.log(helperSupportsLogin(DATA) ? 'The headset signs in automatically.' : 'The RDP helper predates 0.9.1: run npm run build:rdp, until then the login screen is shown.');
  process.exit(0);
}
if (arg === '--forget') {
  if (existsSync(FILE)) { rmSync(FILE); console.log('Deleted data/rdp-login. The headset shows the xrdp login screen again.'); }
  else console.log('No login was saved.');
  process.exit(0);
}
if (arg) { console.error('Usage: npm run rdp-login [-- --status | --forget]'); process.exit(1); }

function ask(question, hidden = false) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) rl._writeToOutput = (text) => { if (text.startsWith(question)) process.stdout.write(question); };
    let answered = false;
    // Ctrl+C or Ctrl+D (input closed) cancels cleanly instead of leaving the prompt unsettled.
    rl.on('close', () => { if (!answered) { process.stdout.write('\nCancelled; nothing saved.\n'); process.exit(130); } });
    rl.on('SIGINT', () => rl.close());
    rl.question(question, (answer) => { answered = true; rl.close(); if (hidden) process.stdout.write('\n'); resolve(answer); });
  });
}

const fallback = userInfo().username;
const username = (await ask(`Linux user for the remote desktop [${fallback}]: `)).trim() || fallback;
const password = await ask('Its password (not shown): ', true);
const again = await ask('Again, to confirm: ', true);
if (!password || password !== again) { console.error('The passwords were empty or did not match; nothing saved.'); process.exit(1); }
if (username.length > 255 || password.length > 255 || /\0/.test(username + password)) { console.error('User or password too long or invalid; nothing saved.'); process.exit(1); }

mkdirSync(DATA, { recursive: true, mode: 0o700 });
const tmp = `${FILE}.${process.pid}.tmp`;
writeFileSync(tmp, JSON.stringify({ username, password }), { mode: 0o600, flag: 'wx' });
renameSync(tmp, FILE);
console.log(`Saved for "${username}" in data/rdp-login (owner-only). The password was not shown.`);
console.log('Next Connect on the headset signs in without the login screen. If the password is wrong, xrdp shows its login screen.');
console.log('To undo: npm run rdp-login -- --forget');
if (!helperSupportsLogin(DATA)) console.log('\nThe RDP helper predates 0.9.1 and cannot send the login yet. Rebuild it: npm run build:rdp\n(until then the headset shows the xrdp login screen as before).');
