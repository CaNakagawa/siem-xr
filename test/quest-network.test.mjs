// Quest over adb, the CA check and the LAN checks of the desktop control app (P3/P4 without a headset).
// adb is a fake that records every call; certificates are made by scripts/gateway-cert.sh in a
// temporary folder; firewall and socket tools are fakes. Nothing touches a real device or this
// computer's network settings.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { CA_NAME, checkCa, covers, parseNameConstraints } from '../services/control/ca-check.mjs';
import { createQuest, DEVICE_CA_PATH, parseDevices, parseReverse, parseWifiAddress } from '../services/control/quest.mjs';
import { firewall, firewallRule, judgeListeners, parseListeners, privateAddresses } from '../services/control/network.mjs';
import { createControlServer } from '../services/control/server.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const LAN = '10.50.0.10';

async function makeTls(t, names = [LAN]) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-tls-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  execFileSync('bash', [path.join(ROOT, 'scripts/gateway-cert.sh'), ...names], { env: { ...process.env, SIEMXR_TLS_DIR: dir }, stdio: 'ignore' });
  return { dir, ca: path.join(dir, CA_NAME), cert: path.join(dir, 'gateway.crt'), key: path.join(dir, 'gateway.key') };
}

/** A fake adb: answers by the arguments, records every call. */
function fakeAdb({ devices = 'List of devices attached\n1WMHH0000000 device usb:1-1 product:eureka model:Quest_3 device:eureka transport_id:3\n', hash, size, am = 'Starting: Intent { act=android.settings.SECURITY_SETTINGS }', monkey = 'Events injected: 1\n' } = {}) {
  const calls = [];
  const files = new Map();
  const exec = async (file, args) => {
    calls.push([file, ...args]);
    assert.ok(Array.isArray(args));
    const a = args.join(' ');
    if (a === 'version') return 'Android Debug Bridge version 1.0.41\n';
    if (a === 'devices -l') return devices;
    const [, serial, verb, ...rest] = args;
    assert.equal(args[0], '-s', 'every device call names the device');
    if (verb === 'push') { files.set(rest[1], readFileSync(rest[0])); return '1 file pushed'; }
    if (verb === 'reverse' && rest[0] === '--list') return `${serial} tcp:8780 tcp:8780\n`;
    if (verb === 'reverse') return '';
    const cmd = rest.join(' ');
    if (cmd === 'getprop ro.product.model') return 'Quest 3\n';
    if (cmd === 'getprop ro.build.version.release') return '14\n';
    if (cmd === 'getprop ro.build.display.id') return 'UP1A.231005.007.A1\n';
    if (cmd.startsWith('ip -f inet addr show wlan0')) return '3: wlan0: <UP>\n    inet 10.50.0.20/24 brd 10.50.0.255 scope global wlan0\n';
    if (cmd.startsWith('stat -c %s')) return `${size ?? files.get(rest[3])?.length ?? 0}\n`;
    if (cmd.startsWith('sha256sum')) return `${hash ?? createHash('sha256').update(files.get(rest[1])).digest('hex')}  ${rest[1]}\n`;
    if (cmd.startsWith('rm -f')) { files.delete(rest[2]); return ''; }
    if (cmd.startsWith('am start')) return am;
    if (cmd.startsWith('monkey')) return monkey;
    throw new Error(`unexpected adb call: ${a}`);
  };
  return { exec, calls, files };
}

test('adb device list: states, Wi-Fi serials and hints', () => {
  const list = parseDevices([
    '* daemon not running; starting now at tcp:5037', '* daemon started successfully', 'List of devices attached',
    '1WMHH0000000           device usb:1-1 product:eureka model:Quest_3 device:eureka transport_id:3',
    '2G0YC0000000           unauthorized usb:1-2 transport_id:4',
    '10.50.0.20:5555     offline transport_id:5',
    'ABC123                 no permissions (missing udev rules?); see [http://developer.android.com/tools/device.html] usb:1-3',
    '',
  ].join('\n'));
  assert.deepEqual(list.map((d) => [d.serial, d.state, d.wifi]), [['1WMHH0000000', 'device', false], ['2G0YC0000000', 'unauthorized', false], ['10.50.0.20:5555', 'offline', true], ['ABC123', 'no permissions', false]]);
  assert.equal(list[0].model, 'Quest_3');
  assert.match(list[1].hint, /Allow USB debugging/);
  assert.equal(parseWifiAddress('inet 10.50.0.20/24 brd'), '10.50.0.20');
  assert.equal(parseWifiAddress('inet 999.1.1.1/24'), null);
  assert.deepEqual(parseReverse('1WMHH0000000 tcp:8780 tcp:8780\nUsbFfs tcp:9000 tcp:9001\n'), [{ serial: '1WMHH0000000', remote: 8780, local: 8780 }, { serial: 'UsbFfs', remote: 9000, local: 9001 }]);
});

test('adb calls: argument arrays with -s, only the read-only properties, no option-like serials', async () => {
  const adb = fakeAdb();
  const quest = createQuest({ adb: '/fake/adb', exec: adb.exec });
  assert.deepEqual(await quest.available(), { found: true, version: '1.0.41' });
  const info = await quest.info('1WMHH0000000');
  assert.deepEqual(info, { serial: '1WMHH0000000', model: 'Quest 3', android: '14', build: 'UP1A.231005.007.A1', wifi: '10.50.0.20' });
  const shellCalls = adb.calls.filter((c) => c[3] === 'shell').map((c) => c.slice(4).join(' '));
  assert.deepEqual(shellCalls.sort(), ['getprop ro.build.display.id', 'getprop ro.build.version.release', 'getprop ro.product.model', 'ip -f inet addr show wlan0'], 'nothing else is read');
  for (const bad of ['-s', '--help', 'a b', 'x;rm', '']) await assert.rejects(quest.info(bad), /unknown device/);
  await assert.rejects(quest.reverse('1WMHH0000000', 70000), /bad port/);
  const unauthorized = createQuest({ exec: fakeAdb({ devices: 'List of devices attached\nQ1 unauthorized usb:1\n' }).exec });
  await assert.rejects(unauthorized.info('Q1'), /Allow USB debugging/);
  await assert.rejects(unauthorized.info('Q2'), /no longer connected/);
  const missing = createQuest({ exec: async () => { throw Object.assign(new Error('spawn adb ENOENT'), { code: 'ENOENT' }); } });
  assert.match((await missing.available()).hint, /apt install adb/);
});

test('the CA check: one constrained CA certificate that covers the address, never a key', async (t) => {
  const tls = await makeTls(t);
  const good = await checkCa(tls.ca, { address: LAN });
  assert.equal(good.ok, true, good.problems.join(' '));
  assert.equal(good.covers, true);
  assert.deepEqual(good.permitted, [`IP:${LAN}/255.255.255.255`]);
  assert.match(good.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.equal(good.sha256, createHash('sha256').update(readFileSync(tls.ca)).digest('hex'));

  const other = await checkCa(tls.ca, { address: '10.50.0.11' });
  assert.equal(other.ok, false);
  assert.match(other.problems.join(' '), /does not cover 10\.50\.0\.11/);

  assert.match((await checkCa(tls.key)).problems[0], /only a file named gateway-ca\.crt/);
  assert.match((await checkCa(tls.cert)).problems[0], /only a file named gateway-ca\.crt/);

  const bad = path.join(tls.dir, 'bad');
  mkdirSync(bad);
  const withKey = path.join(bad, CA_NAME);
  copyFileSync(tls.ca, withKey);
  appendFileSync(withKey, readFileSync(tls.key));
  assert.match((await checkCa(withKey)).problems.join(' '), /private key/);

  writeFileSync(withKey, Buffer.concat([readFileSync(tls.ca), readFileSync(tls.cert)]));
  assert.match((await checkCa(withKey)).problems.join(' '), /exactly one PEM certificate/);

  writeFileSync(withKey, readFileSync(tls.cert)); // a server certificate renamed
  assert.match((await checkCa(withKey)).problems.join(' '), /not a CA certificate/);

  const plainKey = path.join(bad, 'plain.key');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=any', '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', plainKey, '-out', withKey], { stdio: 'ignore' });
  assert.match((await checkCa(withKey, { address: LAN })).problems.join(' '), /no name constraints/);

  assert.match((await checkCa(path.join(bad, 'none', CA_NAME))).problems[0], /gateway-cert\.sh/);
  assert.match((await checkCa(tls.ca, { now: new Date(Date.now() + 900 * 86400000) })).problems.join(' '), /expired/);
});

test('name constraints: parsing and coverage', () => {
  const parsed = parseNameConstraints('X509v3 Name Constraints: critical\n    Permitted:\n      IP:10.0.0.0/255.0.0.0\n      DNS:siemxr.lan\n');
  assert.equal(parsed.critical, true);
  assert.equal(covers(parsed, '10.7.7.8'), true);
  assert.equal(covers(parsed, '203.0.113.1'), false);
  assert.equal(covers(parsed, 'gw.siemxr.lan'), true);
  assert.equal(covers(parsed, 'siemxr.lan.evil.com'), false);
  assert.equal(covers(parsed, 'notsiemxr.lan'), false);
});

test('LAN checks: private addresses, listeners and a narrow firewall rule', async () => {
  const { offered, hidden } = privateAddresses({
    lo: [{ family: 'IPv4', address: '127.0.0.1', internal: true }],
    wlp2s0: [{ family: 'IPv4', address: '10.0.5.4', internal: false, cidr: '10.0.5.4/24' }, { family: 'IPv6', address: 'fe80::1', internal: false }],
    enp3s0: [{ family: 'IPv4', address: '203.0.113.9', internal: false }],
    docker0: [{ family: 'IPv4', address: '10.88.0.1', internal: false }],
    wg0: [{ family: 'IPv4', address: '10.8.0.2', internal: false }],
  });
  assert.deepEqual(offered.map((a) => a.address), ['10.0.5.4'], 'public and virtual addresses are not offered');
  assert.deepEqual(hidden.map((a) => a.interface), ['docker0', 'wg0']);

  const ss = [
    'LISTEN 0 511 10.0.5.4:8780 0.0.0.0:*', 'LISTEN 0 511 127.0.0.1:8780 0.0.0.0:*', 'LISTEN 0 4096 127.0.0.1:9200 0.0.0.0:*',
    'LISTEN 0 511 [::]:8780 [::]:*', 'LISTEN 0 511 *:8780 *:*', 'LISTEN 0 511 [::ffff:10.0.5.9]:8780 [::]:*',
  ].join('\n');
  const found = parseListeners(ss, 8780);
  assert.deepEqual(found, ['10.0.5.4', '127.0.0.1', '::', '*', '10.0.5.9']);
  assert.deepEqual(judgeListeners(['10.0.5.4', '127.0.0.1'], ['10.0.5.4']), []);
  const problems = judgeListeners(found, ['10.0.5.4']).join(' ');
  assert.match(problems, /every address \(::\)/);
  assert.match(problems, /every address \(\*\)/);
  assert.match(problems, /another private address \(10\.0\.5\.9\)/);
  assert.match(judgeListeners(['203.0.113.9']).join(), /public/);

  const rule = firewallRule({ tool: 'ufw', headset: '10.0.5.20', address: '10.0.5.4', port: 8780 });
  assert.equal(rule.add, "sudo ufw allow proto tcp from 10.0.5.20 to 10.0.5.4 port 8780 comment 'SIEM XR gateway'");
  assert.equal(rule.remove, 'sudo ufw delete allow proto tcp from 10.0.5.20 to 10.0.5.4 port 8780');
  assert.match(firewallRule({ tool: 'firewalld', headset: '10.0.5.20', address: '10.0.5.4', port: 8780 }).add, /source address="10\.0\.5\.20\/32"/);
  assert.equal(firewallRule({ tool: 'ufw', headset: "1.2.3.4'; reboot; '", address: '10.0.5.4', port: 8780 }), null, 'only plain addresses reach a command the user copies');
  assert.equal(firewallRule({ tool: 'ufw', headset: '10.0.5.20', address: '10.0.5.4', port: '8780 && x' }), null);

  const calls = [];
  const fake = (answers) => async (file, args) => { calls.push([file, ...args]); return answers[file] || { ok: false, code: 'ENOENT', stdout: '' }; };
  assert.deepEqual(await firewall(fake({ ufw: { ok: true, stdout: 'Status: active\n' } })), { tool: 'ufw', state: 'active' });
  const needsRoot = await firewall(fake({ ufw: { ok: false, code: 1, stdout: '', stderr: 'ERROR: You need to be root' }, systemctl: { ok: true, stdout: 'active\n' } }));
  assert.equal(needsRoot.state, 'probably_active');
  assert.deepEqual(await firewall(fake({ 'firewall-cmd': { ok: true, stdout: 'running\n' } })), { tool: 'firewalld', state: 'active' });
  assert.deepEqual(await firewall(fake({})), { tool: null, state: 'none_found' });
  assert.ok(calls.every(([file, ...args]) => !['sudo', 'pkexec'].includes(file) && !args.includes('enable') && !args.includes('disable')), 'only status questions');
});

// ---- the control page's Quest and network API ----

const freePort = () => new Promise((resolve) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); }); });

async function control(t, extra, adb) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-control-quest-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = {
    PATH: process.env.PATH, HOME: dir, SIEMXR_ADMIN_TOKEN: 'k'.repeat(40), SIEMXR_HOST: '127.0.0.1', SIEMXR_PORT: String(await freePort()),
    SIEMXR_DATA_DIR: path.join(dir, 'data'), SIEMXR_CREDENTIALS_DIR: path.join(dir, 'creds'), SIEMXR_SETTINGS_FILE: path.join(dir, 'conf', 'settings.env'), ...extra,
  };
  const exec = async (file) => (file === 'ss' ? { ok: true, stdout: `LISTEN 0 511 ${env.SIEMXR_HOST}:${env.SIEMXR_PORT} 0.0.0.0:*\n` } : { ok: false, code: 'ENOENT', stdout: '' });
  const server = createControlServer({ baseEnv: env, lifecycleOptions: { service: () => false }, questOptions: { exec: adb.exec }, networkOptions: { exec, interfaces: { wlan0: [{ family: 'IPv4', address: LAN, internal: false }] } } });
  const { port, url } = await server.listen(0);
  t.after(() => server.close());
  let cookie = '';
  const call = async (method, pathname, body) => {
    const response = await fetch(`http://127.0.0.1:${port}${pathname}`, { method, headers: { 'x-siemxr-control': '1', ...(cookie ? { cookie } : {}), ...(body ? { 'content-type': 'application/json' } : {}) }, body: body && JSON.stringify(body) });
    return { status: response.status, body: await response.json(), headers: response.headers };
  };
  const session = await call('POST', '/api/session', { launch: new URL(url).hash.split('=')[1] });
  cookie = session.headers.get('set-cookie').split(';')[0];
  return call;
}

test('control API: the CA goes to the headset only after confirmation, with the fingerprint shown', async (t) => {
  const tls = await makeTls(t);
  const adb = fakeAdb();
  const call = await control(t, { SIEMXR_GATEWAY_CA: tls.ca }, adb);
  const state = await call('GET', '/api/quest');
  assert.equal(state.status, 200);
  assert.equal(state.body.adb.found, true);
  assert.equal(state.body.devices[0].serial, '1WMHH0000000');
  assert.equal(state.body.ca.ok, true, 'loopback mode: no address to cover');
  assert.equal(state.body.mode, 'loopback');

  assert.equal((await call('POST', '/api/quest/1WMHH0000000/push', { fingerprint: state.body.ca.fingerprint })).body.error, 'confirm_required');
  assert.equal((await call('POST', '/api/quest/1WMHH0000000/push', { confirm: true, fingerprint: 'AA:BB' })).body.error, 'fingerprint_changed');
  assert.equal(adb.calls.filter((c) => c.includes('push')).length, 0, 'nothing pushed yet');
  const pushed = await call('POST', '/api/quest/1WMHH0000000/push', { confirm: true, fingerprint: state.body.ca.fingerprint });
  assert.equal(pushed.status, 200, JSON.stringify(pushed.body));
  assert.deepEqual(pushed.body, { pushed: true, path: DEVICE_CA_PATH, size: readFileSync(tls.ca).length, sha256Checked: true });
  const pushes = adb.calls.filter((c) => c.includes('push'));
  assert.deepEqual(pushes.map((c) => c.slice(1)), [['-s', '1WMHH0000000', 'push', tls.ca, DEVICE_CA_PATH]], 'only the CA file, to Download');
  assert.ok(!adb.calls.flat().some((arg) => /\.key$|gateway\.crt$/.test(arg)), 'no key or server certificate is ever named');

  const screen = await call('POST', '/api/quest/1WMHH0000000/install-screen', { confirm: true });
  assert.deepEqual(screen.body, { opened: true, how: 'security settings' });
  assert.ok(!adb.calls.flat().some((arg) => /^input$|keyevent|tap/.test(arg)), 'the app never taps or injects input');

  const reverse = await call('POST', '/api/quest/1WMHH0000000/reverse', { confirm: true });
  assert.equal(reverse.status, 200, JSON.stringify(reverse.body));
  const info = await call('GET', '/api/quest/1WMHH0000000');
  assert.equal(info.body.wifi, '10.50.0.20');
  assert.equal((await call('GET', '/api/quest/-rf')).status, 404);
  assert.equal((await call('GET', '/api/quest/a%20b')).body.error, 'bad_serial');
});

test('control API: a copy that does not match is removed; the settings app is the fallback screen', async (t) => {
  const tls = await makeTls(t);
  const adb = fakeAdb({ hash: '0'.repeat(64), am: 'Error: Activity not started, unable to resolve Intent' });
  const call = await control(t, { SIEMXR_GATEWAY_CA: tls.ca }, adb);
  const { body } = await call('GET', '/api/quest');
  const pushed = await call('POST', '/api/quest/1WMHH0000000/push', { confirm: true, fingerprint: body.ca.fingerprint });
  assert.equal(pushed.status, 502);
  assert.equal(pushed.body.error, 'copy_mismatch');
  assert.equal(adb.files.has(DEVICE_CA_PATH), false, 'the bad copy is removed');
  assert.deepEqual((await call('POST', '/api/quest/1WMHH0000000/install-screen', { confirm: true })).body, { opened: true, how: 'settings app' });
});

test('control API: a failed settings fallback is reported as not opened', async (t) => {
  const adb = fakeAdb({ am: 'Error: Activity not started, unable to resolve Intent', monkey: '** No activities found to run, monkey aborted.\n' });
  const call = await control(t, {}, adb);
  assert.deepEqual((await call('POST', '/api/quest/1WMHH0000000/install-screen', { confirm: true })).body, { opened: false, how: null });
});

test('control API in LAN mode: the CA must cover the address, adb reverse is refused, listeners and rule are shown', async (t) => {
  const tls = await makeTls(t);
  const adb = fakeAdb();
  const call = await control(t, { SIEMXR_HOST: LAN, SIEMXR_TLS_CERT: tls.cert, SIEMXR_TLS_KEY: tls.key, SIEMXR_GATEWAY_CA: tls.ca, SIEMXR_PUBLIC_ORIGIN: `https://${LAN}:8780` }, adb);
  const state = await call('GET', '/api/quest');
  assert.equal(state.body.mode, 'lan');
  assert.equal(state.body.ca.covers, true);
  assert.equal((await call('POST', '/api/quest/1WMHH0000000/reverse', { confirm: true })).body.error, 'lan_mode');
  const network = await call('GET', '/api/network?headset=10.50.0.20');
  assert.equal(network.status, 200);
  assert.deepEqual(network.body.addresses.offered.map((a) => a.address), [LAN]);
  assert.deepEqual(network.body.listeners.problems, []);
  assert.equal(network.body.firewall.state, 'none_found');
  assert.match(network.body.rule.add, /from 10\.50\.0\.20 to 10\.50\.0\.10 port \d+/);
  assert.equal((await call('GET', '/api/network?headset=1.2.3.4;x')).body.rule, null);

  const otherCa = await makeTls(t, ['10.50.0.99']);
  const call2 = await control(t, { SIEMXR_HOST: LAN, SIEMXR_TLS_CERT: tls.cert, SIEMXR_TLS_KEY: tls.key, SIEMXR_GATEWAY_CA: otherCa.ca }, adb);
  const wrong = await call2('GET', '/api/quest');
  assert.equal(wrong.body.ca.ok, false);
  assert.equal(wrong.body.suggestion, null, 'no standard CA in this temporary home');
  const refused = await call2('POST', '/api/quest/1WMHH0000000/push', { confirm: true, fingerprint: wrong.body.ca.fingerprint });
  assert.equal(refused.body.error, 'ca_not_ok');
});

// ---- the first view: summary and "needs attention" ----

import { attention, certSummary, summary } from '../services/control/overview.mjs';

const GW = { running: true, version: '0.9.7', installedVersion: '0.9.7', outdated: false, host: LAN, port: 8780, tls: true, publicOrigin: `https://${LAN}:8780`, service: false, pid: 42 };
const SS = { splunk: ['SPLUNK_TOKEN', 'SPLUNK_PASSWORD'], elastic: ['ELASTIC_API_KEY'], wazuh: ['WAZUH_PASSWORD'], sentinel: ['SENTINEL_CLIENT_SECRET'], reputation: ['SIEMXR_ABUSEIPDB_KEY'] };
const fresh = new Date().toISOString();

test('overview: a healthy setup needs no attention and sums up correctly', () => {
  const facts = {
    gateway: GW, configured: ['splunk', 'wazuh'], lan: true, profile: 'v1', reputation: [], restartNeeded: false,
    sources: [{ name: 'splunk', state: 'receiving', count: 5, newestAt: fresh }, { name: 'wazuh', state: 'receiving', count: 500, newestAt: fresh }],
    secrets: { SPLUNK_PASSWORD: 'store', SPLUNK_TOKEN: 'none', WAZUH_PASSWORD: 'store', ELASTIC_API_KEY: 'none' }, sourceSecrets: SS,
    cert: { validTo: new Date(Date.now() + 300 * 86400000).toISOString(), daysLeft: 300, coversHost: true }, ca: { ok: true, problems: [], validTo: new Date(Date.now() + 800 * 86400000).toISOString() },
  };
  assert.deepEqual(attention(facts), []);
  const s = summary(facts);
  assert.deepEqual([s.sources.configured, s.sources.receiving], [2, 2]);
  assert.equal(s.headset.mode, 'lan');
  assert.equal(s.headset.origin, `https://${LAN}:8780`);
  assert.deepEqual([s.security.stored, s.security.plain, s.security.ai], [2, 0, 'off']);
  assert.doesNotMatch(JSON.stringify(s), /PASSWORD|TOKEN|API_KEY/, 'the summary carries counts, not credential names');
});

test('overview: problems are listed most serious first, each pointing to the tab that fixes it', () => {
  const items = attention({
    gateway: { ...GW, outdated: true, version: '0.9.6' }, configured: ['splunk', 'elastic', 'wazuh'], lan: true, restartNeeded: true,
    sources: [{ name: 'splunk', state: 'error', hint: 'Wrong user or password.' }, { name: 'elastic', state: 'connected_no_recent_data' }],
    secrets: { SPLUNK_PASSWORD: 'plain', SPLUNK_TOKEN: 'none', ELASTIC_API_KEY: 'store', WAZUH_PASSWORD: 'none' }, sourceSecrets: SS,
    cert: { validTo: new Date(Date.now() + 86400000).toISOString(), daysLeft: 1, coversHost: false },
    ca: { ok: false, problems: ['test-ca.crt: only a file named gateway-ca.crt can go to the headset.'] },
  });
  const levels = items.map((i) => i.level);
  assert.deepEqual(levels, [...levels].sort((a, b) => (a === b ? 0 : a === 'bad' ? -1 : 1)), 'bad before warn');
  const text = items.map((i) => `${i.level}:${i.tab}:${i.text}`).join('\n');
  assert.match(text, /bad:sources:Splunk: Wrong user or password\./);
  assert.match(text, /bad:sources:Wazuh: its credential is not set\./);
  assert.match(attention({ gateway: GW, configured: ['wazuh'], lan: false, sources: [{ name: 'wazuh', state: 'error', hint: 'No answer.', error: 'connect ECONNREFUSED 127.0.0.1:9200' }], secrets: { WAZUH_PASSWORD: 'store' }, sourceSecrets: SS })[0].text, /Wazuh: No answer\. \(connect ECONNREFUSED/);
  assert.match(text, /bad:headset:The TLS certificate does not name 10\.50\.0\.10\./);
  assert.match(text, /bad:headset:The TLS certificate expires in 1 day/);
  assert.match(text, /warn:headset:Gateway CA: test-ca\.crt/);
  assert.match(text, /warn:sources:Elastic: connected, but no alert/);
  assert.match(text, /warn:sources:1 credential\(s\) are in plain text/);
  assert.match(text, /warn:overview:The gateway runs 0\.9\.6/);
  assert.match(text, /warn:overview:Settings or credentials changed/);

  const stopped = attention({ gateway: { ...GW, running: false }, configured: [], lan: false, sources: null, secrets: {}, sourceSecrets: SS });
  assert.deepEqual(stopped.map((i) => i.text), ['The gateway is stopped: the headset cannot connect.', 'No SIEM is configured: the room shows the built-in example alerts only.']);
  const expired = attention({ gateway: GW, configured: ['wazuh'], lan: true, sources: [], secrets: { WAZUH_PASSWORD: 'store' }, sourceSecrets: SS, cert: { validTo: '2026-01-01T00:00:00.000Z', daysLeft: -5, coversHost: true }, ca: null });
  assert.match(expired[0].text, /expired on 2026-01-01/);
  const usb = attention({ gateway: { ...GW, host: '127.0.0.1' }, configured: ['wazuh'], lan: false, sources: [], secrets: { WAZUH_PASSWORD: 'store' }, sourceSecrets: SS, cert: { daysLeft: -1 }, ca: { ok: false, problems: ['x'] } });
  assert.deepEqual(usb, [], 'certificate and CA matter only on Wi-Fi');
});

test('overview: the certificate summary reads expiry and the address from the public certificate', async (t) => {
  const tls = await makeTls(t);
  const cert = certSummary(tls.cert, LAN);
  assert.equal(cert.coversHost, true);
  assert.ok(cert.daysLeft > 390 && cert.daysLeft <= 397, String(cert.daysLeft));
  assert.equal(certSummary(tls.cert, '10.50.0.11').coversHost, false);
  assert.equal(certSummary(path.join(tls.dir, 'missing.crt'), LAN).error, 'file not found');
  assert.equal(certSummary('', LAN), null);
});

test('control API: the state carries the summary and the attention list', async (t) => {
  const tls = await makeTls(t);
  const call = await control(t, { SIEMXR_HOST: LAN, SIEMXR_TLS_CERT: tls.cert, SIEMXR_TLS_KEY: tls.key, SIEMXR_GATEWAY_CA: tls.ca }, fakeAdb());
  const { status, body } = await call('GET', '/api/state');
  assert.equal(status, 200);
  assert.equal(body.summary.headset.mode, 'lan');
  assert.equal(body.summary.headset.cert.coversHost, true);
  assert.equal(body.summary.headset.ca.ok, true);
  assert.deepEqual(body.attention.map((i) => i.text).slice(0, 1), ['The gateway is stopped: the headset cannot connect.']);
  assert.ok(body.attention.some((i) => /No SIEM is configured/.test(i.text)));
  assert.equal(body.inherited.SIEMXR_HOST, LAN, 'values in use from the environment are shown as hints');
  assert.equal(body.inherited.SIEMXR_ADMIN_TOKEN, undefined, 'never a secret');
  assert.ok(Object.keys(body.inherited).every((key) => !/TOKEN|PASSWORD|API_KEY|SECRET|_KEY$/.test(key) || key === 'SIEMXR_TLS_KEY'));
});

test('control API: when the configured CA fails, the standard gateway-cert.sh CA is suggested', async (t) => {
  const tls = await makeTls(t); // the standard one, in $SIEMXR_TLS_DIR
  const old = path.join(tls.dir, 'test');
  mkdirSync(old);
  copyFileSync(tls.ca, path.join(old, 'test-ca.crt'));
  const call = await control(t, { SIEMXR_HOST: LAN, SIEMXR_TLS_CERT: tls.cert, SIEMXR_TLS_KEY: tls.key, SIEMXR_TLS_DIR: tls.dir, SIEMXR_GATEWAY_CA: path.join(old, 'test-ca.crt') }, fakeAdb());
  const { body } = await call('GET', '/api/quest');
  assert.equal(body.ca.ok, false);
  assert.equal(body.suggestion.file, tls.ca);
});
