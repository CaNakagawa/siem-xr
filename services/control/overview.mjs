// The control page's first view: a short health summary and the list of things to look at.
// Pure functions over what the server already knows (gateway status, source states, which secrets
// are set, the TLS certificate and the CA check). No secret, alert content or host name from alerts.

import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const SOURCE_NAMES = { splunk: 'Splunk', elastic: 'Elastic', wazuh: 'Wazuh', sentinel: 'Microsoft Sentinel' };
const DAY = 86400000;
const SOON_DAYS = 14;

/** The gateway's TLS certificate (public part only): expiry and whether it names the listen address. */
export function certSummary(file, host, now = new Date()) {
  if (!file) return null;
  try {
    const cert = new X509Certificate(readFileSync(file));
    const validTo = new Date(cert.validTo);
    const ip = /^[\d.]+$/.test(host || '');
    const names = ip ? Boolean(cert.checkIP(host)) : Boolean(host && cert.checkHost(host));
    return { file, validTo: validTo.toISOString(), daysLeft: Math.floor((validTo - now) / DAY), coversHost: names };
  } catch (error) {
    return { file, error: error.code === 'ENOENT' ? 'file not found' : 'cannot read the certificate' };
  }
}

/** Configured SIEM sources whose credential is not set anywhere. */
function missingSecrets(configured, secrets, sourceSecrets) {
  return configured.filter((source) => (sourceSecrets[source] || []).length && sourceSecrets[source].every((name) => (secrets[name] || 'none') === 'none'));
}

/**
 * Things to look at, most serious first: { level: 'bad' | 'warn', text, tab }.
 * tab says where the page can fix it: overview, sources, headset or settings.
 */
export function attention({ gateway, sources, sourcesError, configured, secrets, sourceSecrets, cert, ca, restartNeeded, lan, now = new Date() }) {
  const items = [];
  const add = (level, text, tab) => items.push({ level, text, tab });
  if (!gateway.running) add('bad', 'The gateway is stopped: the headset cannot connect.', 'overview');
  if (gateway.outdated) add('warn', `The gateway runs ${gateway.version}; ${gateway.installedVersion} is installed. Restart it.`, 'overview');
  if (restartNeeded) add('warn', 'Settings or credentials changed: restart the gateway to use them.', 'overview');
  if (sourcesError) add('warn', `Source states are unavailable: ${sourcesError}`, 'sources');
  for (const source of sources || []) {
    const name = SOURCE_NAMES[source.name] || source.name;
    if (source.state === 'error') add('bad', `${name}: ${source.hint || 'the last query failed.'}${source.error ? ` (${source.error})` : ''}`, 'sources');
    else if (source.state === 'connected_no_recent_data') add('warn', `${name}: connected, but no alert inside the time window.`, 'sources');
  }
  if (gateway.running && (sources || []).some((source) => source.state === 'connected') && !gateway.outdated) add('warn', 'This gateway cannot report data freshness: restart it.', 'overview');
  for (const source of missingSecrets(configured, secrets, sourceSecrets)) add('bad', `${SOURCE_NAMES[source]}: its credential is not set.`, 'sources');
  const plain = Object.values(secrets).filter((where) => where === 'plain').length;
  if (plain) add('warn', `${plain} credential(s) are in plain text in .env. Save them on the Sources tab to move them to the credential store.`, 'sources');
  if (!configured.length) add('warn', 'No SIEM is configured: the room shows the built-in example alerts only.', 'sources');
  if (lan) {
    if (cert?.error) add('bad', `TLS certificate: ${cert.error}.`, 'settings');
    else if (cert) {
      if (cert.daysLeft < 0) add('bad', `The TLS certificate expired on ${cert.validTo.slice(0, 10)}. The headset will refuse the gateway.`, 'headset');
      else if (cert.daysLeft <= SOON_DAYS) add(cert.daysLeft <= 1 ? 'bad' : 'warn', `The TLS certificate expires ${cert.daysLeft === 0 ? 'within a day' : `in ${cert.daysLeft} day(s)`} (${cert.validTo.slice(0, 10)}). Renew it with scripts/gateway-cert.sh.`, 'headset');
      if (!cert.coversHost) add('bad', `The TLS certificate does not name ${gateway.host}.`, 'headset');
    }
    if (ca && !ca.ok) add('warn', `Gateway CA: ${ca.problems[0]}`, 'headset');
    else if (ca?.validTo && (new Date(ca.validTo) - now) / DAY <= SOON_DAYS) add('warn', `The gateway CA expires on ${ca.validTo.slice(0, 10)}.`, 'headset');
  }
  const order = { bad: 0, warn: 1 };
  return items.sort((a, b) => order[a.level] - order[b.level]);
}

/** One line per area for the summary tiles. */
export function summary({ gateway, sources, configured, secrets, cert, ca, lan, profile, reputation }) {
  const live = new Map((sources || []).map((source) => [source.name, source]));
  const receiving = configured.filter((name) => live.get(name)?.state === 'receiving').length;
  const stored = Object.values(secrets).filter((where) => ['store', 'service', 'file'].includes(where)).length;
  return {
    gateway: { running: gateway.running, version: gateway.version || gateway.installedVersion, outdated: gateway.outdated, address: `${gateway.tls ? 'https' : 'http'}://${gateway.host}:${gateway.port}` },
    sources: {
      configured: configured.length, receiving,
      list: Object.keys(SOURCE_NAMES).map((name) => ({ name, label: SOURCE_NAMES[name], configured: configured.includes(name), state: live.get(name)?.state || (configured.includes(name) ? 'not_run' : 'not_configured'), count: live.get(name)?.count ?? null, newestAt: live.get(name)?.newestAt || null })),
      examples: live.has('examples'),
    },
    headset: {
      mode: lan ? 'lan' : 'usb',
      origin: lan ? (gateway.publicOrigin || `https://${gateway.host}:${gateway.port}`) : `http://localhost:${gateway.port}`,
      cert: cert && !cert.error ? { validTo: cert.validTo, daysLeft: cert.daysLeft, coversHost: cert.coversHost } : null,
      ca: ca ? { ok: ca.ok, validTo: ca.validTo || null, file: ca.file } : null,
    },
    security: {
      stored, plain: Object.values(secrets).filter((where) => where === 'plain').length,
      profile, reputation: reputation || [], ai: profile === 'lab' ? 'lab profile only' : 'off',
    },
  };
}
