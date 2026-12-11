// One ephemeral RDP process for one paired browser session. The RDP host is fixed in the helper.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { deflateSync, crc32 } from 'node:zlib';
import { accessSync, constants, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const width = 1024, height = 640, row = width * 3;
const reject = (statusCode, message) => Object.assign(new Error(message), {statusCode, code:'desktop_error'});
function chunk(name, bytes) {
  const buf = Buffer.alloc(bytes.length + 12);
  buf.writeUInt32BE(bytes.length);
  buf.write(name, 4);
  bytes.copy(buf, 8);
  buf.writeUInt32BE(crc32(buf.subarray(4, -4)), buf.length - 4);
  return buf;
}
function png(rgb) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width); header.writeUInt32BE(height, 4);
  header[8] = 8; header[9] = 2;
  const scan = Buffer.alloc((row + 1) * height);
  for (let y = 0; y < height; y++) rgb.copy(scan, y * (row + 1) + 1, y * row, (y + 1) * row);
  return Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'), chunk('IHDR',header),
    chunk('IDAT',deflateSync(scan,{level:1})), chunk('IEND',Buffer.alloc(0))]);
}
export function inputMessage(body) {
  let kind, a, b = 0;
  if (body?.type === 'click' && Number.isInteger(body.x) && body.x >= 0 && body.x < width &&
      Number.isInteger(body.y) && body.y >= 0 && body.y < height) {
    kind = 1; a = body.x; b = body.y;
  } else if (body?.type === 'text' && typeof body.value === 'string' && body.value.length > 0 &&
             body.value.length <= 128 && !/[\x00-\x1f\x7f]/u.test(body.value)) {
    const out = Buffer.alloc(body.value.length * 5);
    for (let i = 0; i < body.value.length; i++) { out[i*5] = 2; out.writeUInt16BE(body.value.charCodeAt(i), i*5+1); }
    return out;
  } else if (body?.type === 'key' && Object.hasOwn({Tab:1,Enter:1,Backspace:1,Escape:1},body.key)) {
    kind = 3; a = {Tab:15,Enter:28,Backspace:14,Escape:1}[body.key];
  } else throw reject(400,'Unsupported desktop input.');
  const out = Buffer.alloc(5);
  out[0] = kind; out.writeUInt16BE(a,1); out.writeUInt16BE(b,3);
  return out;
}
/**
 * The Linux login the helper sends to xrdp so its login screen is skipped (0.9.1), or null.
 * Written on the gateway computer by `npm run rdp-login`; the file must be owner-only, else it is
 * ignored. The password never reaches the headset, the browser, argv, the environment or a log.
 */
export function readLogin(dataDir) {
  const file = join(dataDir, 'rdp-login');
  let info;
  try { info = statSync(file); } catch { return null; }
  if (!info.isFile() || (info.mode & 0o077) || (typeof process.getuid === 'function' && info.uid !== process.getuid())) return { error: 'data/rdp-login must be owner-only (chmod 600); ignored.' };
  try {
    const { username, password } = JSON.parse(readFileSync(file, 'utf8'));
    const valid = (value) => typeof value === 'string' && value.length > 0 && value.length < 256 && !value.includes('\0');
    return valid(username) && valid(password) ? { username, password } : { error: 'data/rdp-login is malformed; ignored.' };
  } catch { return { error: 'data/rdp-login is unreadable; ignored.' }; }
}

/** True when the built helper accepts `--login` (builds from 0.9.1 write data/rdp-client.features). */
export function helperSupportsLogin(dataDir) {
  try { return readFileSync(join(dataDir, 'rdp-client.features'), 'utf8').split(/\s+/).includes('login'); } catch { return false; }
}

export function createDesktop(config, store) {
  const helper = join(config.dataDir,'rdp-client');
  const cert = config.rdpCert;
  let current;
  function ready() {
    try { accessSync(helper,constants.X_OK); accessSync(cert,constants.R_OK); return true; }
    catch { return false; }
  }
  function stop() {
    if (!current) return;
    const old = current;
    current = null;
    old.process.kill('SIGKILL');
    old.image = null;
    old.buffer.fill(0);
  }
  const timer = setInterval(() => {
    if (current && (Date.now()-current.seen > 15000 || !store.deviceForSession(current.token) ||
        (!current.image && Date.now()-current.started > 15000))) stop();
  },1000);
  timer.unref();
  return {
    ready, stop,
    /** True when a valid stored login will sign in without xrdp's login screen. */
    autoLogin() { const login = readLogin(config.dataDir); return Boolean(login && !login.error) && helperSupportsLogin(config.dataDir); },
    close() { clearInterval(timer); stop(); },
    stopOwner(token) { if (current?.token === token) stop(); },
    stopDevice(id) { if (current?.device === id) stop(); },
    start(token,device) {
      if (!ready()) throw reject(503,'The gateway needs its local RDP client and xrdp certificate.');
      if (current) throw reject(409,'Another desktop session is already open.');
      const login = readLogin(config.dataDir);
      // An older helper would refuse `--login`: then xrdp's login screen is shown as before.
      const auto = Boolean(login && !login.error) && helperSupportsLogin(config.dataDir);
      const proc = spawn(helper,auto ? [cert,'--login'] : [cert],{stdio:['pipe','ignore','ignore','pipe',...(auto ? ['pipe'] : [])],env:{
        PATH:'/usr/bin:/bin',HOME:config.dataDir, WLOG_LEVEL:'OFF',
      }});
      if (auto) {
        // Once, over a private pipe; the helper closes it after reading.
        const secret = Buffer.from(`${login.username}\0${login.password}\0`, 'utf8');
        proc.stdio[4].on('error', () => {});
        proc.stdio[4].end(secret, () => secret.fill(0));
      }
      const session = {process:proc, token, device:device.id, id:randomUUID(), buffer:Buffer.alloc(row*height),
        used:0, image:null, revision:0, seen:Date.now(), started:Date.now(), autoLogin:auto};
      current = session;
      const ended = () => { if (current === session) stop(); };
      proc.on('error',ended); proc.on('exit',ended); proc.stdin.on('error',ended);
      proc.stdio[3].on('error',ended);
      proc.stdio[3].on('data',bytes => {
        if (current !== session) return;
        for (let offset=0; offset<bytes.length;) {
          const copied = bytes.copy(session.buffer,session.used,offset,offset+session.buffer.length-session.used);
          offset += copied; session.used += copied;
          if (session.used === session.buffer.length) {
            session.image = png(session.buffer); session.revision++; session.used = 0;
          }
        }
      });
      return {id:session.id, autoLogin:auto, loginWarning:login?.error || undefined};
    },
    get(token,id) {
      if (!current || current.id !== id || current.token !== token) throw reject(404,'Desktop session ended. Reconnect to try again.');
      current.seen = Date.now();
      return current;
    },
  };
}
