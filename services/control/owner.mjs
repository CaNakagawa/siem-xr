// Opens the control page directly for the account that runs it (Linux): the kernel's socket table
// (/proc/net/tcp) names the user that owns the other end of a loopback connection, like a local
// identd. A browser running as the same user gets a session without a link or a code; another
// account on this computer does not. Web pages are kept out by the API guard (exact Host, same
// Origin, the X-SIEMXR-Control header that a cross-site request cannot send without a preflight).

import { readFileSync } from 'node:fs';

const hexPort = (port) => port.toString(16).toUpperCase().padStart(4, '0');
const LOOPBACK = '0100007F'; // 127.0.0.1, as /proc/net/tcp writes it

/** The user id owning the client end of a 127.0.0.1 connection, or null when unknown. */
export function peerUid(clientPort, serverPort, { read = () => readFileSync('/proc/net/tcp', 'utf8') } = {}) {
  let table;
  try { table = read(); } catch { return null; }
  const local = `${LOOPBACK}:${hexPort(clientPort)}`;
  const remote = `${LOOPBACK}:${hexPort(serverPort)}`;
  for (const line of table.split('\n').slice(1)) {
    const field = line.trim().split(/\s+/);
    // sl local_address rem_address st ... uid (8th field); 01 = established
    if (field[1] === local && field[2] === remote && field[3] === '01') {
      const uid = Number(field[7]);
      return Number.isInteger(uid) ? uid : null;
    }
  }
  return null;
}

/** True when the request comes from a process of the account running this control page. */
export function sameAccount(req, serverPort, { platform = process.platform, uid = process.getuid?.(), lookup = peerUid } = {}) {
  if (platform !== 'linux' || !Number.isInteger(uid)) return false;
  const address = req.socket?.remoteAddress;
  if (address !== '127.0.0.1' && address !== '::ffff:127.0.0.1') return false;
  const found = lookup(req.socket.remotePort, serverPort);
  return found !== null && found === uid;
}
