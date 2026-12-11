// LAN mode checks for the desktop control app (docs/DESKTOP_CONTROL.md).
// Everything here only reads: which private addresses this computer has, who listens on the gateway's
// port, and whether a firewall is active. Firewall rules are shown for the user to run; the app never
// runs a root command, never disables a firewall and never touches the router.

import { execFile } from 'node:child_process';
import os from 'node:os';

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const VIRTUAL = /^(docker|br-|virbr|veth|vnet|tun|tap|wg|tailscale|zt|lxc|lxd|cni|flannel|podman|vmnet|vboxnet)/;

export function isPrivateIPv4(address) {
  if (!IPV4.test(address)) return false;
  const [a, b] = address.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}
export const isLoopback = (address) => /^127\./.test(address) || address === '::1' || address === 'localhost';

/** Private IPv4 addresses on interfaces that are up; VPN and container bridges are listed apart. */
export function privateAddresses(interfaces = os.networkInterfaces()) {
  const offered = [];
  const hidden = [];
  for (const [name, list] of Object.entries(interfaces)) {
    for (const item of list || []) {
      if (item.family !== 'IPv4' && item.family !== 4) continue;
      if (item.internal || !isPrivateIPv4(item.address)) continue;
      const entry = { interface: name, address: item.address, cidr: item.cidr || null };
      if (VIRTUAL.test(name)) hidden.push({ ...entry, reason: 'VPN or container bridge' }); else offered.push(entry);
    }
  }
  return { offered, hidden };
}

/** Parses `ss -Hltn` lines into local addresses. */
export function parseListeners(text, port) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const local = cols[3];
    const match = local.match(/^(.*):(\d+)$/);
    if (!match || Number(match[2]) !== Number(port)) continue;
    let address = match[1].replace(/^\[|\]$/g, '').replace(/%\S+$/, '');
    if (address.startsWith('::ffff:')) address = address.slice(7);
    out.push(address);
  }
  return [...new Set(out)];
}

/** Wildcard and public listeners on the port are problems; loopback and the chosen private address are fine. */
export function judgeListeners(addresses, allowed = []) {
  const problems = [];
  for (const address of addresses) {
    if (address === '*' || address === '0.0.0.0' || address === '::') problems.push(`Something listens on every address (${address}) on this port.`);
    else if (isLoopback(address) || allowed.includes(address)) continue;
    else if (isPrivateIPv4(address)) problems.push(`Something listens on another private address (${address}) on this port.`);
    else problems.push(`Something listens on a public or unexpected address (${address}) on this port.`);
  }
  return problems;
}

const run = (file, args) => new Promise((resolve) => {
  execFile(file, args, { timeout: 5000, maxBuffer: 256 * 1024, env: { ...process.env, LC_ALL: 'C' } }, (error, stdout, stderr) => resolve({ ok: !error, code: error?.code, stdout: String(stdout || ''), stderr: String(stderr || '') }));
});

export async function listeners(port, exec = run) {
  const result = await exec('ss', ['-H', '-l', '-t', '-n']);
  if (!result.ok) return { checked: false, addresses: [], hint: 'Could not list listening sockets (ss).' };
  return { checked: true, addresses: parseListeners(result.stdout, port) };
}

/** Which firewall is active, as far as a normal user can tell. */
export async function firewall(exec = run) {
  const ufw = await exec('ufw', ['status']);
  if (ufw.ok && /Status: active/.test(ufw.stdout)) return { tool: 'ufw', state: 'active' };
  if (ufw.ok && /Status: inactive/.test(ufw.stdout)) return { tool: 'ufw', state: 'inactive' };
  if (ufw.code !== 'ENOENT') {
    const unit = await exec('systemctl', ['is-active', 'ufw']);
    const active = unit.stdout.trim() === 'active';
    return { tool: 'ufw', state: active ? 'probably_active' : 'unknown', hint: 'ufw status needs root, so the app cannot read the rules. If the headset cannot reach the gateway, add the rule below.' };
  }
  const firewalld = await exec('firewall-cmd', ['--state']);
  if (firewalld.code !== 'ENOENT') return { tool: 'firewalld', state: firewalld.stdout.trim() === 'running' ? 'active' : 'inactive' };
  return { tool: null, state: 'none_found' };
}

/** The narrow rule (only the headset's address, only the gateway port) and the rule that removes it. */
export function firewallRule({ tool, headset, address, port }) {
  if (!IPV4.test(headset || '') || !IPV4.test(address || '')) return null;
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
  if (tool === 'firewalld') {
    const rule = `rule family="ipv4" source address="${headset}/32" destination address="${address}/32" port port="${p}" protocol="tcp" accept`;
    return { add: `sudo firewall-cmd --add-rich-rule='${rule}'`, remove: `sudo firewall-cmd --remove-rich-rule='${rule}'`, note: 'Add --permanent to both to keep the rule after a reboot.' };
  }
  return {
    add: `sudo ufw allow proto tcp from ${headset} to ${address} port ${p} comment 'SIEM XR gateway'`,
    remove: `sudo ufw delete allow proto tcp from ${headset} to ${address} port ${p}`,
  };
}
