// Test one source with candidate settings, in a child process (docs/DESKTOP_CONTROL.md).
//
// Input on stdin, JSON: { source, settings: {KEY: value}, secrets: {NAME: value} }. Candidate
// secrets arrive on stdin only, never on the command line. Output on stdout, JSON: the state,
// the error class and hint, the count and the newest alert time. Never alert titles, users or hosts.

import { pathToFileURL } from 'node:url';
import { loadConfig, loadEnvironment } from '../gateway/src/config.mjs';
import { buildConnectors } from '../gateway/src/server.mjs';
import { SETTINGS_GROUPS, SOURCE_SECRETS, checkSettings } from '../gateway/src/settings.mjs';
import { ERROR_HINTS, classifySourceError, cleanSourceError, newestAlertTime, sourceState } from '../gateway/src/source-status.mjs';

export const PROBE_SOURCES = ['splunk', 'elastic', 'wazuh', 'sentinel'];

/** Run the source's real connector once with the candidate settings. */
export async function probe({ source, settings = {}, secrets = {} }, { baseEnv = process.env } = {}) {
  if (!PROBE_SOURCES.includes(source)) throw new Error(`unknown source ${source}`);
  checkSettings(settings);
  for (const key of Object.keys(settings)) if (!SETTINGS_GROUPS[source].includes(key)) throw new Error(`${key} does not belong to ${source}`);
  for (const name of Object.keys(secrets)) if (!SOURCE_SECRETS[source].includes(name)) throw new Error(`${name} does not belong to ${source}`);
  const loaded = loadEnvironment(baseEnv).env;
  // Only this source: the examples and every other source are switched off for the test.
  const env = {
    ...Object.fromEntries(Object.entries(loaded).filter(([key]) => !/^(SPLUNK|ELASTIC|WAZUH|SENTINEL|EDR_LAB)_/.test(key) || key.startsWith(`${source.toUpperCase()}_`))),
    // An empty field keeps what is in use now (.env or the settings file), as Save does.
    ...Object.fromEntries(Object.entries(settings).filter(([, value]) => value !== '' && value !== undefined && value !== null)),
    ...Object.fromEntries(Object.entries(secrets).filter(([, value]) => value)),
    // The gateway's own rules (real data only, enterprise) stay as configured: they change what a source reads.
    SIEMXR_ADMIN_TOKEN: 'p'.repeat(32), SIEMXR_EXAMPLE_ALERTS: '0', SIEMXR_FIXTURES: 'false',
  };
  const started = Date.now();
  let config;
  try { config = loadConfig(env); } catch (error) {
    return { source, state: 'error', errorClass: 'config', hint: ERROR_HINTS.config, error: cleanSourceError(error.message), ms: 0 };
  }
  if (!config[source]) return { source, state: 'not_configured', errorClass: null, hint: 'Fill in the address first.', ms: 0 };
  let connector;
  try { connector = buildConnectors(config).find((item) => item.name === source); } catch (error) {
    return { source, state: 'error', errorClass: 'config', hint: ERROR_HINTS.config, error: cleanSourceError(error.message), ms: 0 };
  }
  if (!connector) return { source, state: 'not_configured', errorClass: null, hint: 'Fill in the address first.', ms: 0 };
  try {
    const alerts = await connector.fetchAlerts({ lookbackMinutes: config.lookbackMinutes, limit: 500 });
    const result = { ok: true, newestAt: newestAlertTime(alerts) };
    return { source, state: sourceState(result, { lookbackMinutes: config.lookbackMinutes }), count: alerts.length, newestAt: result.newestAt, lookbackMinutes: config.lookbackMinutes, errorClass: null, hint: null, ms: Date.now() - started };
  } catch (error) {
    const errorClass = classifySourceError(error);
    return { source, state: 'error', errorClass, hint: ERROR_HINTS[errorClass], error: cleanSourceError(error.message), ms: Date.now() - started };
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  let input = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) { input += chunk; if (input.length > 64 * 1024) { console.log(JSON.stringify({ state: 'error', error: 'input too large' })); process.exit(1); } }
  try {
    console.log(JSON.stringify(await probe(JSON.parse(input))));
  } catch (error) {
    console.log(JSON.stringify({ state: 'error', errorClass: 'config', error: cleanSourceError(error.message) }));
    process.exit(1);
  }
}
