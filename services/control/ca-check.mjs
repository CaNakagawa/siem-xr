// Checks the gateway CA before it may go to the headset (docs/DESKTOP_CONTROL.md): one PEM certificate, CA:TRUE, critical name constraints that cover the gateway's address,
// and no private key anywhere in the file. Only a file named gateway-ca.crt is accepted, so a key or a
// server certificate can never be picked by mistake.

import { execFile } from 'node:child_process';
import { X509Certificate, createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';

export const CA_NAME = 'gateway-ca.crt';
const MAX_BYTES = 64 * 1024;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Where gateway-cert.sh writes the CA, unless SIEMXR_GATEWAY_CA says otherwise. */
export function defaultCaPath(env = process.env) {
  if (env.SIEMXR_GATEWAY_CA) return env.SIEMXR_GATEWAY_CA;
  const dir = env.SIEMXR_TLS_DIR || path.join(env.XDG_CONFIG_HOME || path.join(env.HOME || '', '.config'), 'siem-xr', 'tls');
  return path.join(dir, CA_NAME);
}

const ipNumber = (ip) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);

/** Parses `openssl x509 -ext nameConstraints` output into { critical, permitted: [{ type, value, mask? }] }. */
export function parseNameConstraints(text) {
  const out = { critical: false, permitted: [], excluded: [] };
  let list = null;
  for (const raw of String(text).split('\n')) {
    const line = raw.trim();
    if (/^X509v3 Name Constraints:/.test(line)) { out.critical = /critical/.test(line); continue; }
    if (/^Permitted:$/.test(line)) { list = out.permitted; continue; }
    if (/^Excluded:$/.test(line)) { list = out.excluded; continue; }
    if (!list) continue;
    const ip = line.match(/^IP:([\d.]+)\/([\d.]+)$/);
    if (ip) { list.push({ type: 'IP', value: ip[1], mask: ip[2] }); continue; }
    const dns = line.match(/^DNS:(\S+)$/);
    if (dns) list.push({ type: 'DNS', value: dns[1] });
  }
  return out;
}

/** Does a permitted subtree include this address (an IPv4 address or a DNS name)? */
export function covers(constraints, address) {
  if (!address) return false;
  if (IPV4.test(address)) {
    return constraints.permitted.some((item) => item.type === 'IP' && IPV4.test(item.value) && IPV4.test(item.mask)
      && ((ipNumber(address) & ipNumber(item.mask)) >>> 0) === ((ipNumber(item.value) & ipNumber(item.mask)) >>> 0));
  }
  const name = address.toLowerCase();
  return constraints.permitted.some((item) => item.type === 'DNS' && (name === item.value.toLowerCase() || name.endsWith(`.${item.value.toLowerCase()}`)));
}

const runOpenssl = (args) => new Promise((resolve, reject) => {
  execFile('openssl', args, { timeout: 10000, maxBuffer: 256 * 1024 }, (error, stdout) => (error ? reject(error) : resolve(stdout)));
});

/**
 * Checks a CA file. Returns { ok, problems, file, fingerprint, subject, validTo, permitted, covers }.
 * `address` is the gateway's LAN address (or DNS name); without it the coverage check is skipped.
 */
export async function checkCa(file, { address, now = new Date(), openssl = runOpenssl } = {}) {
  const problems = [];
  const result = { ok: false, file, problems };
  if (path.basename(file) !== CA_NAME) { problems.push(`${path.basename(file)}: only a file named ${CA_NAME} (made by scripts/gateway-cert.sh) can go to the headset.`); return result; }
  let text;
  try {
    if (statSync(file).size > MAX_BYTES) { problems.push('The file is too large to be one certificate.'); return result; }
    text = readFileSync(file, 'utf8');
  } catch (error) { problems.push(error.code === 'ENOENT' ? 'No CA yet. Create it with scripts/gateway-cert.sh <address>.' : `Cannot read the CA: ${error.code || error.message}`); return result; }
  if (/PRIVATE KEY/.test(text)) { problems.push('The file contains a private key. It must never go to the headset.'); return result; }
  const blocks = text.match(/-----BEGIN [A-Z0-9 ]+-----/g) || [];
  if (blocks.length !== 1 || blocks[0] !== '-----BEGIN CERTIFICATE-----') { problems.push('The file must hold exactly one PEM certificate.'); return result; }
  let cert;
  try { cert = new X509Certificate(text); } catch { problems.push('The certificate does not parse.'); return result; }
  result.fingerprint = cert.fingerprint256;
  result.sha256 = createHash('sha256').update(readFileSync(file)).digest('hex');
  result.bytes = Buffer.byteLength(text);
  result.subject = cert.subject.replace(/\n/g, ', ');
  result.validFrom = new Date(cert.validFrom).toISOString();
  result.validTo = new Date(cert.validTo).toISOString();
  if (!cert.ca) problems.push('This is not a CA certificate (CA:TRUE is missing).');
  if (new Date(cert.validTo) < now) problems.push(`The CA expired on ${result.validTo}. Create a new one and install it on the headset again.`);
  if (new Date(cert.validFrom) > now) problems.push('The CA is not valid yet (check this computer\'s clock).');
  let constraints = { critical: false, permitted: [], excluded: [] };
  try { constraints = parseNameConstraints(await openssl(['x509', '-in', file, '-noout', '-ext', 'nameConstraints'])); } catch { /* reported below */ }
  result.permitted = constraints.permitted.map((item) => (item.type === 'IP' ? `IP:${item.value}/${item.mask}` : `DNS:${item.value}`));
  if (!constraints.permitted.length) problems.push('The CA has no name constraints: it could vouch for any site. Create it with scripts/gateway-cert.sh.');
  else if (!constraints.critical) problems.push('The CA\'s name constraints are not marked critical.');
  if (address) {
    result.covers = covers(constraints, address);
    if (!result.covers) problems.push(`The CA does not cover ${address}. A new CA means installing it on the headset again.`);
  }
  result.ok = problems.length === 0;
  return result;
}
