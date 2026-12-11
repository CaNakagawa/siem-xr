#!/usr/bin/env node
// SIEM XR desktop control (docs/DESKTOP_CONTROL.md).
//
//   npm run control                 open the control page at http://127.0.0.1:8790/ (--open opens the browser)
//   npm run control -- status       gateway state (--json for the app)
//   npm run control -- start | stop | restart
//   npm run control -- sources      each source: state, count, newest alert time (--json)
//   npm run control -- test <splunk|elastic|wazuh|sentinel>   test a source with the saved settings
//   npm run control -- quest        adb, connected headsets and the gateway CA check (read-only)
//   npm run control -- network      private addresses, listeners on the gateway port, firewall (read-only)
//
// Never prints a secret, an alert title, a user name or a host from the alerts.

import { execFile } from 'node:child_process';
import { loadConfig, loadEnvironment } from '../gateway/src/config.mjs';
import { createLifecycle } from './lifecycle.mjs';
import { probe, PROBE_SOURCES } from './probe.mjs';
import { createControlServer } from './server.mjs';
import { checkCa, defaultCaPath } from './ca-check.mjs';
import { firewall, isLoopback, judgeListeners, listeners, privateAddresses } from './network.mjs';
import { createQuest } from './quest.mjs';

const [command = 'ui', ...rest] = process.argv.slice(2);
const asJson = rest.includes('--json');
const print = (value, text) => console.log(asJson ? JSON.stringify(value, null, 2) : text);

try {
  if (command === 'ui') {
    const control = createControlServer();
    // A fixed address to keep in the browser (bookmark): 8790, or a free port when it is taken.
    const wanted = Number(process.env.SIEMXR_CONTROL_PORT || 8790);
    let opened;
    try { opened = await control.listen(wanted); } catch (error) {
      if (error.code !== 'EADDRINUSE' || process.env.SIEMXR_CONTROL_PORT) throw error;
      opened = await control.listen(0);
    }
    const { url, port } = opened;
    console.log(`SIEM XR control is open on this computer only: http://127.0.0.1:${port}/`);
    console.log('Your account opens it directly. From another account, or if that fails, this link works once:');
    console.log(`  ${url}`);
    if (rest.includes('--open')) execFile(process.platform === 'darwin' ? 'open' : 'xdg-open', [url], () => {});
    console.log('Ctrl+C closes the control page (the gateway keeps running).');
    process.on('SIGINT', async () => { await control.close(); process.exit(0); });
  } else {
    const applied = loadEnvironment(process.env).env;
    const config = loadConfig({ ...applied });
    const lan = !isLoopback(String(config.host));
    const lifecycle = createLifecycle(config, { env: process.env });
    if (command === 'status') {
      const s = await lifecycle.status();
      print(s, `${s.running ? `running ${s.version}${s.outdated ? ` (installed ${s.installedVersion}: restart)` : ''}` : 'stopped'} · ${s.tls ? 'https' : 'http'}://${s.host}:${s.port}${s.lanBound ? ' (LAN; admin on 127.0.0.1)' : ''}${s.service ? ' · user service' : s.pid ? ` · process ${s.pid}` : ''}`);
    } else if (command === 'start' || command === 'restart') {
      if (command === 'restart' && (await lifecycle.status()).running) await lifecycle.stop();
      const r = await lifecycle.start();
      print(r, r.started ? `gateway started (process ${r.pid}) at ${r.status.address}` : `gateway ${r.reason}`);
    } else if (command === 'stop') {
      const r = await lifecycle.stop();
      print(r, r.stopped ? `gateway stopped (process ${r.pid})` : `nothing stopped: ${r.reason}`);
    } else if (command === 'sources') {
      const list = await lifecycle.sources();
      print(list, list.map((s) => `  ${s.name.padEnd(10)} ${s.state.padEnd(25)} ${String(s.count).padStart(4)} alerts  newest ${s.newestAt || '—'}${s.hint ? `  ${s.hint}` : ''}`).join('\n'));
    } else if (command === 'test') {
      const source = rest.find((arg) => !arg.startsWith('--'));
      if (!PROBE_SOURCES.includes(source)) throw new Error(`usage: npm run control -- test <${PROBE_SOURCES.join('|')}>`);
      const r = await probe({ source });
      print(r, `${source}: ${r.state}${r.count !== undefined ? `, ${r.count} alerts, newest ${r.newestAt || '—'}` : ''}${r.hint ? ` · ${r.hint}` : ''}${r.error ? ` (${r.error})` : ''}`);
      process.exitCode = r.state === 'error' ? 1 : 0;
    } else if (command === 'quest') {
      const quest = createQuest();
      const adb = await quest.available();
      const devices = adb.found ? await quest.devices() : [];
      const ca = await checkCa(defaultCaPath(applied), { address: lan ? config.host : undefined });
      print({ adb, devices, ca }, [
        adb.found ? `adb ${adb.version}` : adb.hint,
        ...(devices.length ? devices.map((d) => `  ${d.serial.padEnd(22)} ${d.state.padEnd(14)} ${d.model || ''}${d.hint && d.state !== 'device' ? `  ${d.hint}` : ''}`) : adb.found ? ['  no headset connected'] : []),
        `CA ${ca.file}: ${ca.ok ? 'ok' : 'not ready'}${ca.fingerprint ? `\n  SHA-256 ${ca.fingerprint}\n  limited to ${ca.permitted.join(', ') || '—'} · valid until ${ca.validTo}` : ''}`,
        ...ca.problems.map((p) => `  ! ${p}`),
      ].join('\n'));
    } else if (command === 'network') {
      const listening = await listeners(config.port);
      const problems = listening.checked ? judgeListeners(listening.addresses, lan ? [config.host] : []) : [];
      const wall = await firewall();
      const addresses = privateAddresses();
      print({ mode: lan ? 'lan' : 'loopback', host: config.host, port: config.port, addresses, listeners: { ...listening, problems }, firewall: wall }, [
        `mode ${lan ? `LAN ${config.host}` : 'loopback 127.0.0.1'}:${config.port}`,
        `private addresses: ${addresses.offered.map((a) => `${a.address} (${a.interface})`).join(', ') || 'none'}`,
        ...(addresses.hidden.length ? [`not offered: ${addresses.hidden.map((a) => `${a.address} (${a.interface})`).join(', ')}`] : []),
        `listening on ${config.port}: ${listening.checked ? listening.addresses.join(', ') || 'nothing' : listening.hint}`,
        ...problems.map((p) => `  ! ${p}`),
        `firewall: ${wall.tool || 'none found'} ${wall.state.replace(/_/g, ' ')}`,
      ].join('\n'));
      process.exitCode = problems.length ? 1 : 0;
    } else {
      console.log('usage: npm run control [-- status|start|stop|restart|sources|test <source>|quest|network] [--json]');
      process.exitCode = 2;
    }
  }
} catch (error) {
  console.error(`siem-xr control: ${error.message}`);
  process.exit(1);
}
