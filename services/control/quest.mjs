// Quest over adb for the desktop control app (docs/DESKTOP_CONTROL.md).
//
// Every call is execFile with an argument array (never a shell) and names the device with -s. Reads only
// the model, the Android and OS build, and the Wi-Fi address. The only file ever pushed is the checked
// gateway CA, and the app never taps, injects input or confirms anything on the headset.

import { execFile } from 'node:child_process';

export const DEVICE_CA_PATH = '/sdcard/Download/siemxr-gateway-ca.crt';
const SERIAL = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export const STATE_HINTS = {
  device: 'Ready.',
  unauthorized: 'Put the headset on and accept "Allow USB debugging".',
  offline: 'The headset is not answering. Unplug and plug the cable again, or wake the headset.',
  'no permissions': 'This computer\'s user may not use the USB device (udev rules).',
};

/** Parses `adb devices -l`. */
export function parseDevices(text) {
  const devices = [];
  for (const line of String(text).split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('*') || /^List of devices/.test(trimmed)) continue;
    const match = trimmed.match(/^(\S+)\s+(no permissions|device|unauthorized|offline|recovery|sideload|bootloader|authorizing|connecting)\b(.*)$/);
    if (!match) continue;
    const details = Object.fromEntries([...match[3].matchAll(/(\w+):(\S+)/g)].map((m) => [m[1], m[2]]));
    devices.push({
      serial: match[1], state: match[2], wifi: /:\d+$/.test(match[1]),
      model: details.model || null, product: details.product || null,
      hint: STATE_HINTS[match[2]] || null,
    });
  }
  return devices;
}

/** Parses `ip -f inet addr show wlan0`. */
export function parseWifiAddress(text) {
  const match = String(text).match(/inet (\d+\.\d+\.\d+\.\d+)\//);
  return match && IPV4.test(match[1]) ? match[1] : null;
}

/** Parses `adb reverse --list` lines such as "UsbFfs tcp:8780 tcp:8780". */
export function parseReverse(text) {
  return String(text).split('\n').map((line) => line.trim().match(/^(\S+)\s+tcp:(\d+)\s+tcp:(\d+)$/)).filter(Boolean)
    .map((m) => ({ serial: m[1], remote: Number(m[2]), local: Number(m[3]) }));
}

function checkSerial(serial) {
  if (typeof serial !== 'string' || !SERIAL.test(serial)) throw Object.assign(new Error('unknown device'), { status: 400, error: 'bad_serial' });
  return serial;
}
function checkPort(port) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw Object.assign(new Error('bad port'), { status: 400, error: 'bad_port' });
  return n;
}

const execAdb = (file, args, timeout) => new Promise((resolve, reject) => {
  execFile(file, args, { timeout, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
    if (error) return reject(Object.assign(new Error(String(stderr || error.message).trim().split('\n').pop().slice(0, 300)), { code: error.code }));
    resolve(String(stdout));
  });
});

export function createQuest({ adb = process.env.SIEMXR_ADB || 'adb', exec = execAdb, timeoutMs = 20000 } = {}) {
  const run = (args, timeout = timeoutMs) => exec(adb, args, timeout);
  const shell = (serial, ...args) => run(['-s', checkSerial(serial), 'shell', ...args]);

  /** Is adb there, and which version? */
  async function available() {
    try {
      const out = await run(['version'], 5000);
      return { found: true, version: out.match(/Android Debug Bridge version (\S+)/)?.[1] || null };
    } catch (error) {
      return { found: false, version: null, hint: error.code === 'ENOENT' ? 'adb is not installed. On Ubuntu: sudo apt install adb' : 'adb did not answer.' };
    }
  }

  async function devices() { return parseDevices(await run(['devices', '-l'])); }

  async function ready(serial) {
    const found = (await devices()).find((device) => device.serial === checkSerial(serial));
    if (!found) throw Object.assign(new Error('That headset is no longer connected.'), { status: 409, error: 'device_gone' });
    if (found.state !== 'device') throw Object.assign(new Error(found.hint || `The headset is ${found.state}.`), { status: 409, error: `device_${found.state.replace(/\s+/g, '_')}` });
    return found;
  }

  /** Model, Android version, OS build and Wi-Fi address; nothing else is read. */
  async function info(serial) {
    await ready(serial);
    const prop = async (name) => (await shell(serial, 'getprop', name)).trim() || null;
    let wifi = null;
    try { wifi = parseWifiAddress(await shell(serial, 'ip', '-f', 'inet', 'addr', 'show', 'wlan0')); } catch { /* no Wi-Fi */ }
    return { serial, model: await prop('ro.product.model'), android: await prop('ro.build.version.release'), build: await prop('ro.build.display.id'), wifi };
  }

  /** Copies the checked CA and compares size and SHA-256 on the headset. */
  async function pushCa(serial, ca) {
    if (!ca?.ok || !ca.file || !ca.sha256) throw Object.assign(new Error('The CA did not pass its checks.'), { status: 409, error: 'ca_not_ok' });
    await ready(serial);
    await run(['-s', serial, 'push', ca.file, DEVICE_CA_PATH], 60000);
    const size = Number((await shell(serial, 'stat', '-c', '%s', DEVICE_CA_PATH)).trim());
    let sha256 = null;
    try { sha256 = (await shell(serial, 'sha256sum', DEVICE_CA_PATH)).trim().split(/\s+/)[0] || null; } catch { /* older toybox */ }
    const sizeOk = size === ca.bytes;
    const hashOk = sha256 ? sha256.toLowerCase() === ca.sha256 : null;
    if (!sizeOk || hashOk === false) {
      await shell(serial, 'rm', '-f', DEVICE_CA_PATH).catch(() => {});
      throw Object.assign(new Error('The copy on the headset does not match; it was removed. Try again.'), { status: 502, error: 'copy_mismatch' });
    }
    return { pushed: true, path: DEVICE_CA_PATH, size, sha256Checked: hashOk === true };
  }

  /** Opens the security settings so the user can install the CA themself. */
  async function openInstallScreen(serial) {
    await ready(serial);
    const out = await shell(serial, 'am', 'start', '-a', 'android.settings.SECURITY_SETTINGS').catch((error) => `Error: ${error.message}`);
    if (!/Error|Exception|unable to resolve/i.test(out)) return { opened: true, how: 'security settings' };
    const fallback = await shell(serial, 'monkey', '-p', 'com.android.settings', '-c', 'android.intent.category.LAUNCHER', '1').catch((error) => `Error: ${error.message}`);
    if (/Error|Exception|aborted|No activities/i.test(fallback)) return { opened: false, how: null };
    return { opened: true, how: 'settings app' };
  }

  /** adb reverse: the headset's localhost:<port> reaches this computer's 127.0.0.1:<port>. */
  async function reverse(serial, port) {
    await ready(serial);
    const p = checkPort(port);
    await run(['-s', serial, 'reverse', `tcp:${p}`, `tcp:${p}`]);
    return { forwarding: (await reverseList(serial)).some((item) => item.remote === p && item.local === p), port: p };
  }

  async function reverseList(serial) {
    return parseReverse(await run(['-s', checkSerial(serial), 'reverse', '--list']));
  }

  return { available, devices, info, pushCa, openInstallScreen, reverse, reverseList };
}
