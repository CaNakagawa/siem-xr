// Preconfigured shell on the gateway host, for a paired device with host access (the same grant
// as the remote desktop: `npm run pair -- --rdp`). Off unless the owner sets SIEMXR_SHELL=1.
//
// The shell runs as the gateway's user inside a pseudo-terminal from util-linux `script` (no
// native modules). It starts with shell/siemxr.bashrc: a hunting prompt, SOC helper functions,
// and a banner. It gets a minimal environment: PATH, HOME, USER, LANG, TERM, and never the
// gateway's own variables (SIEM tokens, admin token). One shell per gateway; a 30-second lease
// (the panel polls), a 20-minute idle limit, and output kept in a 256 KB ring. Typed input is
// never written to the audit log, since it may contain passwords.

import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { accessSync, constants } from 'node:fs';
import path from 'node:path';

export const COLS = 96, ROWS = 28;
const RING = 256 * 1024;
const reject = (statusCode, message) => Object.assign(new Error(message), { statusCode, code: 'shell_error' });

/** Input from the panel: printable text and the control keys a terminal needs; no NUL. */
export function shellInput(body) {
  const data = body?.data;
  if (typeof data !== 'string' || data.length === 0 || data.length > 512 || data.includes('\0')) throw reject(400, 'Unsupported shell input.');
  return data;
}

export function createShell(config, store) {
  let current = null;
  const rcfile = path.join(config.root, 'shell', 'siemxr.bashrc');
  function ready() {
    if (!config.shell.enabled) return false;
    try { accessSync('/usr/bin/script', constants.X_OK); return true; } catch { return false; }
  }
  function stop(reason = 'closed') {
    if (!current) return;
    const old = current;
    current = null;
    old.process.kill('SIGHUP');
    setTimeout(() => old.process.kill('SIGKILL'), 2000).unref();
    store.audit('shell_closed', { deviceId: old.device, reason }).catch(() => {});
  }
  const timer = setInterval(() => {
    if (!current) return;
    if (Date.now() - current.seen > 30_000) stop('lease expired');
    else if (Date.now() - current.active > 20 * 60_000) stop('idle');
    else if (!store.deviceForSession(current.token)) stop('device revoked');
  }, 2000);
  timer.unref();

  return {
    ready,
    close() { clearInterval(timer); stop('gateway stopped'); },
    stopOwner(token) { if (current?.token === token) stop(); },
    stopDevice(id) { if (current?.device === id) stop('device revoked'); },
    start(token, device) {
      if (!ready()) throw reject(503, 'The shell is off. The gateway owner can enable it with SIEMXR_SHELL=1 in .env.');
      if (current) {
        if (current.token === token) return { id: current.id, cols: COLS, rows: ROWS };
        throw reject(409, 'Another shell is already open.');
      }
      const command = config.shell.command || `bash --rcfile ${JSON.stringify(rcfile)} -i`;
      const env = {
        PATH: '/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', HOME: process.env.HOME || '/', USER: process.env.USER || '',
        LANG: process.env.LANG || 'C.UTF-8', TERM: 'xterm', COLUMNS: String(COLS), LINES: String(ROWS), SIEMXR_SHELL: '1',
      };
      const proc = spawn('/usr/bin/script', ['-qfec', command, '/dev/null'], { cwd: env.HOME, env, stdio: ['pipe', 'pipe', 'pipe'] });
      const session = { process: proc, token, device: device.id, id: randomUUID(), chunks: [], start: 0, end: 0, seen: Date.now(), active: Date.now(), exited: false };
      current = session;
      const append = (bytes) => {
        if (current !== session) return;
        session.chunks.push(bytes);
        session.end += bytes.length;
        let size = session.end - session.start;
        while (size > RING && session.chunks.length > 1) { const dropped = session.chunks.shift(); session.start += dropped.length; size -= dropped.length; }
      };
      proc.stdout.on('data', append);
      proc.stderr.on('data', append);
      const ended = () => { session.exited = true; if (current === session) { current = null; store.audit('shell_closed', { deviceId: session.device, reason: 'exited' }).catch(() => {}); } };
      proc.on('exit', ended);
      proc.on('error', ended);
      proc.stdin.on('error', ended);
      return { id: session.id, cols: COLS, rows: ROWS };
    },
    /** Output after byte offset `after`: { text, next, exited }. */
    read(token, id, after) {
      const session = current;
      if (!session || session.id !== id || session.token !== token) throw reject(404, 'The shell has ended. Open a new one.');
      session.seen = Date.now();
      const from = Math.max(after, session.start);
      const all = Buffer.concat(session.chunks);
      return { text: all.subarray(from - session.start).toString('utf8'), next: session.end, gap: after < session.start };
    },
    write(token, id, data) {
      const session = current;
      if (!session || session.id !== id || session.token !== token) throw reject(404, 'The shell has ended. Open a new one.');
      if (session.process.stdin.writableLength > 8192) throw reject(429, 'The shell is busy.');
      session.active = session.seen = Date.now();
      session.process.stdin.write(data);
    },
  };
}
