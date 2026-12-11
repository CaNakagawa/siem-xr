// Administration commands, run on the gateway host:
//   npm run token                      print a new random admin token for .env
//   npm run pair -- --name quest3 [--analyst <person>] [--lead] [--rdp] [--shell]
//                                      create a one-time pairing code (valid 10 minutes) for one
//                                      analyst; --rdp and --shell grant host access, separately
//   npm run qr -- [--analyst <person>] [--lead] [--rdp] [--shell] [--adb]
//                                      the same as a one-scan QR invite (no host access unless asked)
//   npm run devices                    list paired devices and source health
//   npm run revoke -- <device-id>      revoke a device and end its sessions

import { randomBytes } from 'node:crypto';
import { pairingOrigin, terminalQR } from './qr.mjs';
import { loadConfig, needsAdminListener } from './config.mjs';
import { request, loadCa } from '../../../packages/connectors/lib/http.mjs';

const [command, ...rest] = process.argv.slice(2);

function option(name) {
  const index = rest.indexOf(`--${name}`);
  return index >= 0 ? rest[index + 1] : undefined;
}

/** Who the code is for and what it grants, from the command line. */
function grantsFrom(name = option('name') || 'quest3') {
  return { analyst: option('analyst') || name, role: rest.includes('--lead') ? 'lead' : 'analyst', desktop: rest.includes('--rdp'), shell: rest.includes('--shell') };
}

async function call(method, pathname, body, publicOrigin = process.env.SIEMXR_PUBLIC_ORIGIN) {
  const config = loadConfig();
  // A gateway bound to one LAN address serves its admin API on a plain loopback listener
  // (server.mjs, needsAdminListener); otherwise talk to the main listener on loopback.
  const lanBound = needsAdminListener(config.host);
  const host = lanBound || ['0.0.0.0', '::', 'localhost'].includes(config.host) ? '127.0.0.1' : config.host;
  const tls = Boolean(config.tlsCert) && !lanBound;
  const payload = body ? JSON.stringify(body) : undefined;
  const response = await request(`${tls ? 'https' : 'http'}://${host.includes(':') ? `[${host}]` : host}:${config.port}${pathname}`, {
    method,
    ca: tls ? loadCa(process.env.SIEMXR_GATEWAY_CA) : undefined,
    servername: tls && publicOrigin ? new URL(publicOrigin).hostname : undefined,
    headers: {
      authorization: `Bearer ${config.adminToken}`,
      ...(payload ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } : {}),
    },
    body: payload,
  });
  return JSON.parse(response.body);
}

try {
  if (command === 'health') {
    if (!(await call('GET','/api/health')).ok) throw Error('Gateway unavailable');
  } else if (command === 'token') {
    console.log(randomBytes(32).toString('base64url'));
  } else if (command === 'qr') {
    const config = loadConfig();
    const adb = rest.includes('--adb');
    const origin = pairingOrigin(option('origin') || (!adb && process.env.SIEMXR_PUBLIC_ORIGIN),config.port,adb);
    if (!process.stdout.isTTY) throw Error('Show the QR in a local terminal. Redirected output could retain an active invite.');
    if (!adb) {
      const local = await call('GET','/api/health?qr=1',undefined,origin);
      const remote = await request(origin+'/api/health?qr=1',{ca:loadCa(process.env.SIEMXR_GATEWAY_CA),timeoutMs:5000});
      if (!local.qrInstance || JSON.parse(remote.body).qrInstance !== local.qrInstance)
        throw Error('That HTTPS origin does not lead to this SIEM XR gateway.');
    } else if (config.tlsCert) {
      throw Error('This gateway uses TLS. Use its trusted HTTPS origin instead of an HTTP adb link.');
    }
    const name = option('name') || 'quest3';
    // Host access is granted only when asked for (0.9.7): --rdp (remote desktop), --shell (shell).
    const grants = grantsFrom();
    const { invite, expiresAt } = await call('POST','/api/admin/pairings',{name,qr:true,...grants},origin);
    if (!invite) throw Error('Update and restart the gateway before generating QR invitations.');
    const picture = terminalQR(origin+'/#pair='+invite);
    console.log(`SIEM XR · ${grants.analyst} (${grants.role})${grants.desktop ? ' · remote desktop' : ''}${grants.shell ? ' · shell' : ''} · `+origin);
    console.log(adb ? 'Requires adb reverse to this gateway (USB or wireless ADB).' : 'Use the Quest scanner on the same network. The headset must trust this HTTPS site.');
    console.log('One scan, valid until '+new Date(expiresAt).toLocaleTimeString()+'.');
    console.log(picture);
  } else if (command === 'pair') {
    const name = option('name') || 'headset';
    const grants = grantsFrom(name);
    const { code, expiresAt } = await call('POST', '/api/admin/pairings', { name, ...grants });
    console.log(`Pairing code for "${name}" (${grants.analyst}, ${grants.role}${grants.desktop ? ', remote desktop' : ''}${grants.shell ? ', shell' : ''}): ${code.slice(0, 4)} ${code.slice(4)}`);
    console.log(`Enter it on the headset's pairing screen before ${new Date(expiresAt).toLocaleTimeString()}. It works once.`);
  } else if (command === 'devices') {
    const { devices, sources } = await call('GET', '/api/admin/devices');
    console.log('Devices:');
    for (const device of devices) console.log(`  ${device.id}  ${device.name.padEnd(16)} ${String(device.analyst || device.name).padEnd(20)} ${(device.role || 'analyst').padEnd(7)} ${device.desktop ? 'rdp ' : '    '}${device.shell ? 'shell ' : '      '}paired ${device.createdAt}${device.revokedAt ? `  REVOKED ${device.revokedAt}` : ''}`);
    if (devices.length === 0) console.log('  (none)');
    console.log('Sources:');
    for (const source of sources) console.log(`  ${source.name.padEnd(10)} ${source.ok ? 'ok' : source.ok === false ? 'ERROR' : 'not run'}  ${source.count} alerts  ${source.lastError || ''}${source.warning ? `  WARNING: ${source.warning}` : ''}`);
  } else if (command === 'revoke') {
    const id = rest[0];
    if (!id) throw new Error('usage: npm run revoke -- <device-id>');
    const { device } = await call('POST', `/api/admin/devices/${encodeURIComponent(id)}/revoke`);
    console.log(`Revoked ${device.name} (${device.id}).`);
  } else {
    console.log('usage: cli.mjs token | pair --name <name> [--analyst <person>] [--lead] [--rdp] [--shell] | qr [same options] [--adb] | devices | revoke <device-id>');
    process.exit(command ? 2 : 0);
  }
} catch (error) {
  console.error(`siem-xr: ${error.message}`);
  process.exit(1);
}
