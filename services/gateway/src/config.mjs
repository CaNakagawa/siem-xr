// Gateway configuration from environment variables (see .env.example).

import path from 'node:path';
import { oidcSettings } from './oidc.mjs';
import { resolveSecrets } from './secrets.mjs';
import { applySettings } from './settings.mjs';
import { fileURLToPath } from 'node:url';
import { DEFAULT_IGNORE_PROCESSES } from './hunt-backends.mjs';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

const bool = (value, fallback) => (value === undefined || value === '' ? fallback : /^(1|true|yes|on)$/i.test(value));
/** SIEMXR_HUNT_IGNORE_PROCESSES: unset keeps the default agent list, "none" turns it off. */
const ignoreList = (value) => {
  if (value === undefined) return [...DEFAULT_IGNORE_PROCESSES];
  if (/^\s*none\s*$/i.test(value)) return [];
  return value.split(',').map((one) => one.trim()).filter((one) => /^[\w.*-]{1,60}$/.test(one));
};
const int = (value, fallback, min, max, name) => {
  if (value === undefined || value === '') return fallback;
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return number;
};

// Defaults that point at the synthetic incident written by scripts/load-fixtures.mjs.
const SYNTHETIC_SPLUNK_SEARCH = /\bindex\s*=\s*"?(?:siemxr(?:[_-][a-z0-9-]*)?|tutorial)"?(?![\w-])/i;
const SYNTHETIC_ELASTIC_INDEX = 'siemxr-alerts';
export const REAL_ELASTIC_INDEX = '.alerts-security.alerts-default';

/** Real data only: refuse synthetic sources, and pick defaults that read real alerts. */
function applyRealDataOnly(config, env, realSource) {
  if (config.fixtures) throw new Error('SIEMXR_REAL_DATA_ONLY: synthetic fixtures must be off (remove SIEMXR_FIXTURES)');
  if (!realSource) throw new Error('SIEMXR_REAL_DATA_ONLY: configure a real source (SPLUNK_URL, ELASTIC_URL, WAZUH_URL, SENTINEL_WORKSPACE_ID or EDR_LAB_URL)');
  if (config.splunk) {
    const search = String(config.splunk.search || '').trim();
    // Prefer Splunk's fired-alert list even when an old SPLUNK_SEARCH is still in .env.
    // A custom search is used only when the owner explicitly selects alertSource=search.
    config.splunk.alertSource = config.splunk.alertSource || 'triggered';
    if (config.splunk.alertSource === 'search' && !search) throw new Error('SIEMXR_REAL_DATA_ONLY: SPLUNK_ALERT_SOURCE=search needs SPLUNK_SEARCH with your own alert search');
    if (config.splunk.alertSource === 'search' && SYNTHETIC_SPLUNK_SEARCH.test(search)) throw new Error('SIEMXR_REAL_DATA_ONLY: SPLUNK_SEARCH reads a known synthetic lab index');
  }
  if (config.elastic) {
    if (!config.elastic.index) config.elastic.index = REAL_ELASTIC_INDEX; // Elastic Security detection alerts
    if (config.elastic.index.split(',').some((name) => name.trim() === SYNTHETIC_ELASTIC_INDEX)) throw new Error(`SIEMXR_REAL_DATA_ONLY: ELASTIC_INDEX ${SYNTHETIC_ELASTIC_INDEX} is the synthetic fixture index`);
  }
}

/**
 * The gateway's environment: the settings file (settings.mjs, written by the desktop control app)
 * over .env and the process environment, then secrets from the credential store (secrets.mjs).
 * Reports names and sources only, never values.
 */
export function loadEnvironment(env = process.env) {
  const applied = applySettings(env);
  const resolved = resolveSecrets(applied.env);
  return { ...resolved, settings: applied.settings, settingsFile: applied.settingsFile };
}

export function loadConfig(env = process.env) {
  // The process environment gets its secrets from the local credential store (secrets.mjs);
  // an explicit object (tests, previews) is taken as it is.
  let secrets = { sources: {}, warnings: [] };
  if (env === process.env) ({ env, ...secrets } = loadEnvironment(process.env));
  const config = {
    host: env.SIEMXR_HOST || '127.0.0.1',
    port: int(env.SIEMXR_PORT, 8780, 0, 65535, 'SIEMXR_PORT'),
    tlsCert: env.SIEMXR_TLS_CERT || '',
    tlsKey: env.SIEMXR_TLS_KEY || '',
    adminToken: env.SIEMXR_ADMIN_TOKEN || '',
    dataDir: path.resolve(ROOT, env.SIEMXR_DATA_DIR || 'data'),
    rdpCert: env.SIEMXR_RDP_CERT || "/etc/xrdp/cert.pem",
    root: ROOT,
    // Preconfigured shell (shell.mjs): off unless the owner turns it on.
    shell: { enabled: bool(env.SIEMXR_SHELL, false), command: env.SIEMXR_SHELL_COMMAND || '' },
    staticDir: path.resolve(ROOT, 'apps/xr'),
    pollSeconds: int(env.SIEMXR_POLL_SECONDS, 30, 5, 3600, 'SIEMXR_POLL_SECONDS'),
    lookbackMinutes: int(env.SIEMXR_LOOKBACK_MINUTES, 1440, 5, 43200, 'SIEMXR_LOOKBACK_MINUTES'),
    maxAlerts: int(env.SIEMXR_MAX_ALERTS, 2000, 10, 100000, 'SIEMXR_MAX_ALERTS'),
    sessionHours: int(env.SIEMXR_SESSION_HOURS, 8, 1, 72, 'SIEMXR_SESSION_HOURS'),
    // Idle sign-out: a session whose headset sends nothing for this many minutes ends (0 turns it off).
    idleMinutes: int(env.SIEMXR_IDLE_MINUTES, 30, 0, 1440, 'SIEMXR_IDLE_MINUTES'),
    maskUsers: bool(env.SIEMXR_MASK_USERS, true),
    // Retention (0.9.7): closed cases, their reports, and old local alert statuses are removed
    // after this many days (0 keeps them). The audit log is kept; rotate it with the host's tools.
    retentionDays: int(env.SIEMXR_RETENTION_DAYS, 90, 0, 3650, 'SIEMXR_RETENTION_DAYS'),
    // Enterprise profile (0.9.7): refuses settings that are fine for a lab but not for real data.
    enterprise: bool(env.SIEMXR_ENTERPRISE, false),
    fixtures: undefined,
    fixtureFile: path.resolve(ROOT, env.SIEMXR_FIXTURE_FILE || 'fixtures/alerts.json'),
    // The headset keeps up to three clearly labeled examples beside live alerts. Set to 0
    // for a live-only view. This connector is read-only and never writes to a SIEM.
    exampleAlerts: int(env.SIEMXR_EXAMPLE_ALERTS, 3, 0, 3, 'SIEMXR_EXAMPLE_ALERTS'),
    splunk: env.SPLUNK_URL ? { url: env.SPLUNK_URL, token: env.SPLUNK_TOKEN, username: env.SPLUNK_USERNAME, password: env.SPLUNK_PASSWORD, caFile: env.SPLUNK_CA_FILE, tlsServername: env.SPLUNK_TLS_SERVERNAME, search: env.SPLUNK_SEARCH, alertSource: env.SPLUNK_ALERT_SOURCE } : null,
    elastic: env.ELASTIC_URL ? { url: env.ELASTIC_URL, apiKey: env.ELASTIC_API_KEY, caFile: env.ELASTIC_CA_FILE, index: env.ELASTIC_INDEX } : null,
    edrLab: env.EDR_LAB_URL ? { url: env.EDR_LAB_URL, token: env.EDR_LAB_TOKEN, caFile: env.EDR_LAB_CA_FILE } : null,
    // Microsoft Sentinel (sentinel.mjs): on when the workspace id is set.
    sentinel: env.SENTINEL_WORKSPACE_ID ? { tenantId: env.SENTINEL_TENANT_ID, clientId: env.SENTINEL_CLIENT_ID, clientSecret: env.SENTINEL_CLIENT_SECRET, workspaceId: env.SENTINEL_WORKSPACE_ID, minSeverity: env.SENTINEL_MIN_SEVERITY, loginUrl: env.SENTINEL_LOGIN_URL, apiUrl: env.SENTINEL_API_URL } : null,
    wazuh: env.WAZUH_URL ? { url: env.WAZUH_URL, username: env.WAZUH_USERNAME, password: env.WAZUH_PASSWORD, caFile: env.WAZUH_CA_FILE, tlsServername: env.WAZUH_TLS_SERVERNAME, index: env.WAZUH_INDEX, minLevel: env.WAZUH_MIN_LEVEL } : null,
  };
  const realSource = Boolean(config.splunk || config.elastic || config.edrLab || config.wazuh || config.sentinel);
  // Evidence on alerts (command line, parent, target file, registry key, destination port, URL):
  // a few raw values that explain the rule, masked like the rest. Off in the enterprise profile
  // unless turned on; off, no command line or path is copied into an alert.
  config.alertEvidence = bool(env.SIEMXR_ALERT_EVIDENCE, !config.enterprise);
  for (const source of [config.splunk, config.elastic, config.wazuh]) if (source) source.evidence = config.alertEvidence;
  // Real data only: no bulk synthetic feed, synthetic hunt telemetry, or default searches that
  // read lab indexes. Up to three separately labeled local examples remain visible by default.
  config.realDataOnly = bool(env.SIEMXR_REAL_DATA_ONLY, realSource || config.enterprise);
  // Fixtures are on by default only when no real source is configured.
  config.fixtures = bool(env.SIEMXR_FIXTURES, !realSource && !config.realDataOnly);
  if (config.realDataOnly) applyRealDataOnly(config, env, realSource);
  // Hunting (hunt.mjs): fixed read-only searches. Base searches and index are owner settings.
  // Splunk base searches have no default: a hunt that needs one stays off until it is set.
  const huntBase = (value) => value ?? '';
  config.hunt = {
    fixtures: bool(env.SIEMXR_HUNT_FIXTURES, config.fixtures),
    telemetryFile: path.resolve(ROOT, env.SIEMXR_TELEMETRY_FILE || 'fixtures/telemetry.json'),
    // Hunt files (hunt-files.mjs): built-in ones ship in hunts/, the content repository copy
    // (content.mjs, only with SIEMXR_CONTENT_HUNTS_PATH) replaces them, the owner's
    // SIEMXR_HUNTS_DIR wins over both.
    builtinDir: path.resolve(ROOT, 'hunts'),
    cacheDir: path.join(config.dataDir, 'content', 'hunts'),
    dir: path.resolve(ROOT, env.SIEMXR_HUNTS_DIR || path.join(config.dataDir, 'hunts')),
    hours: int(env.SIEMXR_HUNT_HOURS, 24, 1, 8760, 'SIEMXR_HUNT_HOURS'),
    limit: int(env.SIEMXR_HUNT_LIMIT, 2000, 10, 10000, 'SIEMXR_HUNT_LIMIT'),
    // A hunt started from an alert searches this many minutes before and after the alert's time.
    aroundMinutes: int(env.SIEMXR_HUNT_AROUND_MINUTES, 30, 5, 1440, 'SIEMXR_HUNT_AROUND_MINUTES'),
    // Monitoring agents' own processes, hidden from process hunts when the parent is one too.
    ignoreProcesses: ignoreList(env.SIEMXR_HUNT_IGNORE_PROCESSES),
    splunk: {
      processes: huntBase(env.SIEMXR_HUNT_SPLUNK_PROCESSES),
      logons: huntBase(env.SIEMXR_HUNT_SPLUNK_LOGONS),
      connections: huntBase(env.SIEMXR_HUNT_SPLUNK_CONNECTIONS),
    },
    elasticIndex: env.SIEMXR_HUNT_ELASTIC_INDEX || 'logs-*',
    // Wazuh: what matched a rule; add wazuh-archives-* when the manager archives every event.
    wazuhIndex: env.SIEMXR_HUNT_WAZUH_INDEX || 'wazuh-alerts-*',
    // External reputation services: off unless the owner sets a key. They receive the indicator.
    abuseipdbKey: env.SIEMXR_ABUSEIPDB_KEY || '',
    virustotalKey: env.SIEMXR_VIRUSTOTAL_KEY || '',
  };

  // Playbooks (playbooks.mjs): examples ship in playbooks/; the content repository copy
  // (content.mjs) replaces them; the owner's folder (SIEMXR_PLAYBOOKS_DIR) wins over both.
  config.playbooks = {
    builtinDir: path.resolve(ROOT, 'playbooks'),
    cacheDir: path.join(config.dataDir, 'content', 'playbooks'),
    dir: path.resolve(ROOT, env.SIEMXR_PLAYBOOKS_DIR || path.join(config.dataDir, 'playbooks')),
  };
  // Content repository (content.mjs): off unless the owner names one. The gateway (never the
  // headset) reads playbooks, and hunts when SIEMXR_CONTENT_HUNTS_PATH is set, from one commit;
  // it only reads, and sends nothing.
  config.content = env.SIEMXR_CONTENT_REPO ? {
    repo: env.SIEMXR_CONTENT_REPO, ref: env.SIEMXR_CONTENT_REF || '', path: env.SIEMXR_CONTENT_PATH || 'playbooks',
    huntsPath: env.SIEMXR_CONTENT_HUNTS_PATH || '', token: env.SIEMXR_CONTENT_TOKEN || '', caFile: env.SIEMXR_CONTENT_CA_FILE || '',
  } : null;

  // Single sign-on (oidc.mjs, 0.9.7). Pairing codes stay available unless turned off; the
  // enterprise profile turns them off (people sign in at the identity provider instead).
  config.oidc = oidcSettings(env);
  config.codePairing = bool(env.SIEMXR_CODE_PAIRING, !config.enterprise);
  // Started in a terminal, the gateway prints a pairing code at once (never into a log file).
  config.startPairing = config.codePairing && bool(env.SIEMXR_START_PAIRING, true);
  if (config.realDataOnly && config.hunt.fixtures) throw new Error('SIEMXR_REAL_DATA_ONLY: synthetic hunt telemetry must be off (remove SIEMXR_HUNT_FIXTURES)');
  if (config.enterprise) {
    if (config.fixtures || config.hunt.fixtures) throw new Error('SIEMXR_ENTERPRISE=true: synthetic fixtures must be off (SIEMXR_FIXTURES=false, SIEMXR_HUNT_FIXTURES=false)');
    if (!config.maskUsers) throw new Error('SIEMXR_ENTERPRISE=true: user masking must stay on (SIEMXR_MASK_USERS=true)');
    if (config.splunk && /^SplunkServerDefaultCert$/i.test(config.splunk.tlsServername || '')) throw new Error("SIEMXR_ENTERPRISE=true: Splunk's default certificate is not accepted; give Splunk a certificate from your own CA");
    if (!config.oidc) throw new Error('SIEMXR_ENTERPRISE=true: single sign-on is required (set SIEMXR_OIDC_ISSUER, SIEMXR_OIDC_CLIENT_ID, SIEMXR_OIDC_REDIRECT)');
    if (config.codePairing) throw new Error('SIEMXR_ENTERPRISE=true: pairing codes must stay off (remove SIEMXR_CODE_PAIRING); analysts sign in with SSO');
  }
  if (config.adminToken.length < 32) throw new Error('SIEMXR_ADMIN_TOKEN must be set to at least 32 characters (npm run token generates one)');
  if (Boolean(config.tlsCert) !== Boolean(config.tlsKey)) throw new Error('Set both SIEMXR_TLS_CERT and SIEMXR_TLS_KEY, or neither');
  // Without TLS the session cookie and the alerts would cross the network in clear text.
  if (!config.tlsCert && !LOOPBACK_HOSTS.has(config.host)) {
    throw new Error('Listening on a non-loopback address requires SIEMXR_TLS_CERT and SIEMXR_TLS_KEY (or use adb reverse, see docs/QUEST_SETUP.md)');
  }
  // AI assistant (ai.mjs, 0.9.2): only the provider settings, kept apart from the rest of the environment.
  config.ai = Object.fromEntries(Object.entries(env).filter(([key]) => /^(ANTHROPIC_API_KEY|OPENAI_API_KEY|DEEPSEEK_API_KEY|SIEMXR_AI_[A-Z_]+)$/.test(key)));
  // Profile: v1 (default) is the local-first first release (docs/SECURITY.md): the
  // gateway talks only to the configured SIEMs. No AI provider, no external reputation service,
  // and no voice control on the headset (the browser sends the audio to its vendor). `lab` keeps
  // every feature, for development and for owners who opt in to those services.
  config.profile = String(env.SIEMXR_PROFILE || 'v1').toLowerCase();
  if (!['v1', 'lab'].includes(config.profile)) throw new Error('SIEMXR_PROFILE must be v1 or lab');
  config.profileOff = [];
  // External reputation, per provider (SIEMXR_REPUTATION=abuseipdb,virustotal): each one named here
  // and given its key is used even in profile v1. The provider receives the indicator looked up.
  config.reputation = String(env.SIEMXR_REPUTATION || '').split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);
  for (const provider of config.reputation) {
    if (!['abuseipdb', 'virustotal'].includes(provider)) throw new Error('SIEMXR_REPUTATION lists abuseipdb and/or virustotal, separated by commas');
  }
  if (config.profile === 'v1') {
    if (Object.keys(config.ai).some((key) => /_KEY$/.test(key) || key === 'SIEMXR_AI_CUSTOM_URL')) config.profileOff.push('AI assistant');
    const optedIn = (provider) => config.reputation.includes(provider);
    if ((config.hunt.abuseipdbKey && !optedIn('abuseipdb')) || (config.hunt.virustotalKey && !optedIn('virustotal'))) config.profileOff.push('external reputation');
    config.ai = {};
    // Providers with a key that this profile leaves off: the headset says how to turn them on.
    config.hunt.reputationOff = ['abuseipdb', 'virustotal'].filter((provider) => config.hunt[`${provider}Key`] && !optedIn(provider));
    if (!optedIn('abuseipdb')) config.hunt.abuseipdbKey = '';
    if (!optedIn('virustotal')) config.hunt.virustotalKey = '';
  }
  config.secrets = secrets; // names and sources only, never values
  return config;
}

/** A specific non-loopback address (not 0.0.0.0 or ::, which include loopback) needs the admin listener. */
export function needsAdminListener(host) {
  return !['127.0.0.1', '::1', 'localhost', '0.0.0.0', '::', ''].includes(String(host || ''));
}
