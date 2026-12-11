// Gateway host check-up: what is wrong with this installation, and the command that fixes it.
//
//   ./install.sh doctor            (or: npm run doctor)
//   ./install.sh doctor --offline  skip the SIEM queries
//
// Read-only. It prints names, counts and file modes, never a secret, an alert title or a user
// name. The SIEM check runs the same read-only alert query as the gateway and reports only counts.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Run a program; '' when it is missing or fails. */
function output(command, args, timeout = 5000) {
  try { return execFileSync(command, args, { encoding: 'utf8', timeout, stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return ''; }
}

const mode = (file) => statSync(file).mode & 0o777;
const octal = (value) => value.toString(8).padStart(3, '0');

function portFree(port, host) {
  return new Promise((resolve) => {
    const server = createServer();
    server.once('error', () => resolve(false));
    server.listen(port, host, () => server.close(() => resolve(true)));
  });
}

/**
 * @param {{ root?: string, env?: NodeJS.ProcessEnv, offline?: boolean, run?: typeof output }} options
 * @returns {Promise<{ level: 'ok'|'warn'|'fail', item: string, detail: string, fix?: string }[]>}
 */
export async function diagnose({ root = ROOT, env = process.env, offline = false, run = output } = {}) {
  const results = [];
  const add = (level, item, detail, fix) => results.push({ level, item, detail, ...(fix ? { fix } : {}) });

  // Node.js
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major > 22 || (major === 22 && minor >= 9)) add('ok', 'Node.js', process.versions.node);
  else add('fail', 'Node.js', `${process.versions.node} is too old`, 'Install Node.js 22.9 or later');

  // .env and data/
  const envFile = path.join(root, '.env');
  if (!existsSync(envFile)) add('fail', '.env', 'missing', './install.sh');
  else if (mode(envFile) & 0o077) add('fail', '.env', `mode ${octal(mode(envFile))}: other users can read it`, 'chmod 600 .env');
  else add('ok', '.env', 'owner-only');
  const dataDir = path.resolve(root, env.SIEMXR_DATA_DIR || 'data');
  if (!existsSync(dataDir)) add('warn', 'data/', 'not created yet', './install.sh');
  else if (mode(dataDir) & 0o077) add('fail', 'data/', `mode ${octal(mode(dataDir))}`, `chmod 700 ${path.relative(root, dataDir) || dataDir}`);
  else add('ok', 'data/', 'owner-only');

  // Configuration (the same checks the gateway makes at start)
  let config = null;
  try {
    const { loadConfig } = await import(pathToFileURL(path.join(ROOT, 'services/gateway/src/config.mjs')).href);
    config = loadConfig(env);
    add('ok', 'settings', `profile ${config.profile}, ${config.realDataOnly ? 'real data only' : 'synthetic data allowed'}`);
  } catch (error) {
    add('fail', 'settings', error.message, 'Fix that line in .env (see .env.example)');
  }

  if (config) {
    // Secrets still in plain text
    const plain = Object.entries(config.secrets?.sources || {}).filter(([, source]) => source === 'env').map(([name]) => name);
    if (plain.length) add('warn', 'secrets', `${plain.length} in plain text in .env: ${plain.join(', ')}`, 'npm run secrets -- migrate --all');
    else add('ok', 'secrets', 'none in plain text');
    for (const warning of config.secrets?.warnings || []) add('warn', 'secrets', warning);

    if (config.profileOff?.length) add('warn', 'profile', `v1 keeps ${config.profileOff.join(' and ')} off although keys are set`, 'Remove the keys, or set SIEMXR_PROFILE=lab to use those services');
    if (!config.maskUsers) add('warn', 'masking', 'SIEMXR_MASK_USERS=false: real user names reach the headset', 'Set SIEMXR_MASK_USERS=true before casting or lending the headset');
    else add('ok', 'masking', 'user names masked');
    if (config.shell?.enabled) add('warn', 'hunt shell', 'SIEMXR_SHELL is on: paired devices with --shell can run commands on this host', 'Remove SIEMXR_SHELL unless you need it');
    if (config.idleMinutes === 0) add('warn', 'idle sign-out', 'off (SIEMXR_IDLE_MINUTES=0)', 'Remove SIEMXR_IDLE_MINUTES to sign out after 30 minutes without the headset');

    // TLS for the private network
    if (config.tlsCert) {
      const expiry = run('openssl', ['x509', '-enddate', '-noout', '-in', config.tlsCert]).replace(/^notAfter=/, '');
      if (!existsSync(config.tlsCert) || !existsSync(config.tlsKey)) add('fail', 'TLS', 'certificate or key file missing', 'Check SIEMXR_TLS_CERT and SIEMXR_TLS_KEY');
      else if (mode(config.tlsKey) & 0o077) add('fail', 'TLS', `the key is readable by others (mode ${octal(mode(config.tlsKey))})`, `chmod 600 ${config.tlsKey}`);
      else if (expiry && Date.parse(expiry) < Date.now() + 14 * 86_400_000) add('warn', 'TLS', `certificate expires ${expiry}`, 'Renew it (docs/QUEST_SETUP.md, option B)');
      else add('ok', 'TLS', `on ${config.host}${expiry ? `, certificate valid until ${expiry}` : ''}`);
    } else add('ok', 'network', `loopback only (${config.host}); the headset connects over adb`);

    // Port and running gateway
    const free = await portFree(config.port, config.host);
    let running = '';
    if (!free) {
      try {
        const scheme = config.tlsCert ? 'https' : 'http';
        if (scheme === 'http') running = (await (await fetch(`http://${config.host}:${config.port}/api/health`, { signal: AbortSignal.timeout(2000) })).json()).version || '';
      } catch { /* something else holds the port */ }
      const installed = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
      if (running && running !== installed) add('warn', 'gateway', `version ${running} is running, ${installed} is installed`, './install.sh stop, then ./install.sh start');
      else if (running) add('ok', 'gateway', `running on port ${config.port}`);
      else if (!config.tlsCert) add('fail', 'gateway', `port ${config.port} is used by another program`, 'Stop it, or set SIEMXR_PORT');
      else add('ok', 'gateway', `port ${config.port} in use (HTTPS; ./install.sh status checks it)`);
    } else add('warn', 'gateway', 'not running', './install.sh start (or ./install.sh service to start it with the computer)');

    // SIEM sources: counts only
    if (!offline) {
      try {
        const { buildConnectors } = await import(pathToFileURL(path.join(ROOT, 'services/gateway/src/server.mjs')).href);
        for (const connector of buildConnectors(config)) {
          if (connector.name === 'examples') continue;
          try {
            const alerts = await connector.fetchAlerts({ lookbackMinutes: config.lookbackMinutes, limit: 500 });
            add('ok', `source ${connector.name}`, `${alerts.length} alert(s) in the last ${config.lookbackMinutes} min`);
          } catch (error) {
            add('fail', `source ${connector.name}`, String(error.message).slice(0, 200), 'docs/CONNECTORS.md; npm run check shows details');
          }
        }
      } catch (error) {
        add('fail', 'sources', error.message, 'docs/CONNECTORS.md');
      }
    }
  }

  // Headset link
  if (!run('adb', ['version'])) add('warn', 'adb', 'not found (needed for the USB cable path)', 'sudo apt install adb');
  else {
    const devices = run('adb', ['devices']).split('\n').slice(1).filter((line) => /\t(device|unauthorized)$/.test(line));
    if (!devices.length) add('warn', 'headset', 'none connected over adb', 'Connect the cable and run ./install.sh quest');
    else if (devices.some((line) => line.endsWith('unauthorized'))) add('warn', 'headset', 'connected but not authorised', 'Put the headset on and accept USB debugging');
    else {
      const forwarding = run('adb', ['reverse', '--list']);
      if (config && !forwarding.includes(`tcp:${config.port}`)) add('warn', 'headset', 'connected, port not forwarded', './install.sh quest');
      else add('ok', 'headset', `${devices.length} connected, port forwarded`);
    }
  }

  // Service
  const state = run('systemctl', ['--user', 'is-active', 'siem-xr']);
  if (state === 'active') add('ok', 'service', 'siem-xr user service active');
  else if (existsSync(path.join(env.HOME || '', '.config/systemd/user/siem-xr.service'))) add('warn', 'service', `installed but ${state || 'not active'}`, 'systemctl --user start siem-xr; journalctl --user -u siem-xr');

  return results;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const offline = process.argv.includes('--offline');
  // loadConfig(process.env) reads the credential store the way the gateway does.
  const results = await diagnose({ env: process.env, offline });
  const mark = { ok: '\x1b[32m✓\x1b[0m', warn: '\x1b[33m!\x1b[0m', fail: '\x1b[31m✗\x1b[0m' };
  for (const { level, item, detail, fix } of results) {
    console.log(`  ${mark[level]} ${item.padEnd(16)} ${detail}`);
    if (fix && level !== 'ok') console.log(`    ${' '.repeat(16)} → ${fix}`);
  }
  const problems = results.filter((result) => result.level === 'fail').length;
  const warnings = results.filter((result) => result.level === 'warn').length;
  console.log(`\n${problems} problem(s), ${warnings} warning(s).`);
  process.exitCode = problems ? 1 : 0;
}
