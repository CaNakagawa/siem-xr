// Microsoft Sentinel connector. Sentinel keeps its alerts in the SecurityAlert table of a Log
// Analytics workspace, so the connector signs in to Microsoft Entra ID as an app registration
// (client credentials) and runs one read-only KQL query against the Azure Monitor Logs query API.
// The app needs only a reader role on the workspace (Microsoft Sentinel Reader or Log Analytics
// Reader). The same token serves the Sentinel hunt files (hunts/sentinel/*.kql).
//
// Only the mapped columns are requested (project): ExtendedProperties and the rest of the raw
// alert never leave the workspace.

import { makeAlert } from '../schema/index.mjs';
import { checkBaseUrl, request } from './lib/http.mjs';

export const DEFAULT_LOGIN_URL = 'https://login.microsoftonline.com';
export const DEFAULT_API_URL = 'https://api.loganalytics.io';
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const COLUMNS = ['SystemAlertId', 'TimeGenerated', 'AlertName', 'DisplayName', 'Description', 'AlertSeverity', 'Status',
  'ProviderName', 'ProductName', 'Tactics', 'Techniques', 'CompromisedEntity', 'Entities'];

/** KQL for the alerts of the last `lookbackMinutes`: the latest state of each alert, newest first. */
export function sentinelAlertQuery({ minSeverity = 'Low', limit = 500 } = {}) {
  const levels = ['Informational', 'Low', 'Medium', 'High'];
  const from = Math.max(0, levels.findIndex((level) => level.toLowerCase() === String(minSeverity).toLowerCase()));
  const wanted = levels.slice(from).map((level) => `"${level}"`).join(', ');
  return [
    'SecurityAlert',
    `| where AlertSeverity in (${wanted})`,
    '| summarize arg_max(TimeGenerated, *) by SystemAlertId',
    `| project ${COLUMNS.join(', ')}`,
    '| order by TimeGenerated desc',
    `| take ${Math.min(Math.max(Number(limit) || 500, 1), 1000)}`,
  ].join('\n');
}

/** Sentinel severities (High, Medium, Low, Informational) onto the four levels. */
export function sentinelSeverity(value) {
  const text = String(value || '').toLowerCase();
  if (text === 'high') return 'high';
  if (text === 'medium') return 'medium';
  return 'low';
}

/** Sentinel alert status (New, InProgress, Resolved, Dismissed) onto the triage statuses. */
export function sentinelStatus(value) {
  const text = String(value || '').toLowerCase();
  if (text === 'inprogress') return 'acknowledged';
  if (text === 'resolved' || text === 'dismissed') return 'closed';
  return 'open';
}

const parseJson = (value, fallback) => {
  if (Array.isArray(value) || (value && typeof value === 'object')) return value;
  try { return JSON.parse(value); } catch { return fallback; }
};
const list = (value) => (Array.isArray(value) ? value : String(value || '').split(',')).map((one) => String(one).trim()).filter(Boolean);

/**
 * The Entities column (a JSON array of typed objects) as SIEM XR entities. Sentinel writes each
 * object once with a "$id" and points to it elsewhere with {"$ref": id}: a process's ImageFile is
 * often a reference, and an entity first written inside another one shows up in the array as a
 * bare reference. Both are resolved before mapping.
 */
export function sentinelEntities(raw) {
  const out = [];
  const seen = new Set();
  const add = (type, value) => {
    const key = `${type}\u0000${value}`;
    if (value && !seen.has(key)) { seen.add(key); out.push({ type, value: String(value) }); }
  };
  const top = [].concat(parseJson(raw, []) || []);
  const ids = new Map();
  const index = (node, depth = 0) => {
    if (!node || typeof node !== 'object' || depth > 8) return;
    if (Array.isArray(node)) { node.forEach((one) => index(one, depth + 1)); return; }
    if (node.$id !== undefined && !ids.has(String(node.$id))) ids.set(String(node.$id), node);
    for (const value of Object.values(node)) index(value, depth + 1);
  };
  index(top);
  const resolve = (node) => (node && typeof node === 'object' && node.$ref !== undefined ? ids.get(String(node.$ref)) : node);
  for (const item of top) {
    const entity = resolve(item);
    if (!entity || typeof entity !== 'object') continue;
    switch (String(entity.Type || '').toLowerCase()) {
      case 'account': add('user', entity.NTDomain && entity.Name ? `${entity.NTDomain}\\${entity.Name}` : entity.UPNSuffix && entity.Name ? `${entity.Name}@${entity.UPNSuffix}` : entity.Name || entity.AadUserId); break;
      case 'host': add('host', entity.HostName || entity.NetBiosName || entity.DnsDomain); break;
      case 'ip': add('ip', entity.Address); break;
      case 'process': add('process', resolve(entity.ImageFile)?.Name || entity.CommandLine); break;
      case 'file': add('file', entity.Directory && entity.Name ? `${entity.Directory.replace(/[\\/]$/, '')}\\${entity.Name}` : entity.Name); break;
      case 'filehash': add('hash', entity.Value); break;
      case 'dns': add('domain', entity.DomainName); break;
      case 'url': try { add('domain', new URL(entity.Url).hostname); } catch { /* not a URL */ } break;
      default: break;
    }
  }
  return out;
}

/** One row of the query (column name -> value) as an Alert. */
export function mapSentinelRow(row) {
  const techniques = list(parseJson(row.Techniques, row.Techniques)).filter((one) => /^T\d{4}(\.\d{3})?$/.test(one));
  const tactics = list(row.Tactics);
  const product = row.ProductName || row.ProviderName;
  const entities = sentinelEntities(row.Entities);
  if (row.CompromisedEntity && !entities.some((entity) => entity.type === 'host' || entity.type === 'user')) entities.push({ type: 'host', value: String(row.CompromisedEntity) });
  return makeAlert({
    source: 'sentinel',
    sourceRef: row.SystemAlertId,
    title: row.DisplayName || row.AlertName,
    severity: sentinelSeverity(row.AlertSeverity),
    riskScore: null,
    status: sentinelStatus(row.Status),
    time: row.TimeGenerated,
    rule: row.AlertName && product ? `${product}: ${row.AlertName}` : row.AlertName || null,
    techniques,
    description: [row.Description ? String(row.Description).slice(0, 600) : null, tactics.length ? `tactics: ${tactics.join(', ')}` : null].filter(Boolean).join('; ') || null,
    entities,
  });
}

/**
 * A query response ({ tables: [{ columns, rows }] }) as one object per row. The API sends
 * "dynamic" columns (make_set, arrays, bags) as JSON text; they come back as arrays and objects.
 */
export function tableRows(parsed) {
  const table = parsed?.tables?.[0];
  if (!table) return [];
  const columns = table.columns || [];
  const cell = (value, column) => (column.type === 'dynamic' && typeof value === 'string' && /^[[{]/.test(value) ? parseJson(value, value) : value);
  return (table.rows || []).map((row) => Object.fromEntries(columns.map((column, i) => [column.name, cell(row[i], column)])));
}

/** Checks the settings and returns the normalized ones; throws with the variable to fix. */
export function sentinelSettings(config) {
  for (const [key, name] of [['tenantId', 'SENTINEL_TENANT_ID'], ['clientId', 'SENTINEL_CLIENT_ID'], ['workspaceId', 'SENTINEL_WORKSPACE_ID']]) {
    if (!GUID.test(String(config[key] || ''))) throw new Error(`${name} must be the GUID shown in the Azure portal`);
  }
  if (!config.clientSecret) throw new Error('SENTINEL_CLIENT_SECRET (the app registration secret) is required');
  const minSeverity = config.minSeverity || 'Low';
  if (!/^(informational|low|medium|high)$/i.test(minSeverity)) throw new Error('SENTINEL_MIN_SEVERITY must be Informational, Low, Medium or High');
  return {
    ...config,
    minSeverity,
    loginUrl: checkBaseUrl(config.loginUrl || DEFAULT_LOGIN_URL, 'SENTINEL_LOGIN_URL'),
    apiUrl: checkBaseUrl(config.apiUrl || DEFAULT_API_URL, 'SENTINEL_API_URL'),
  };
}

/**
 * A token source and a query function for one workspace. The token is cached until a minute
 * before it expires; errors never include the secret (request() leaves the body out).
 */
export function sentinelClient(config, { send = request } = {}) {
  const settings = sentinelSettings(config);
  let cached = null;
  async function token() {
    if (cached && cached.expires > Date.now() + 60_000) return cached.value;
    const form = new URLSearchParams({ grant_type: 'client_credentials', client_id: settings.clientId, client_secret: settings.clientSecret, scope: `${settings.apiUrl}/.default` }).toString();
    let response;
    try {
      response = await send(`${settings.loginUrl}/${settings.tenantId}/oauth2/v2.0/token`, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(form) }, body: form, timeoutMs: settings.timeoutMs || 15000,
      });
    } catch (error) {
      // Entra ID answers with an AADSTS code that says what is wrong; keep only that.
      const code = String(error.message).match(/AADSTS\d+/)?.[0];
      throw new Error(`Sentinel sign-in failed${error.status ? ` (HTTP ${error.status})` : ''}${code ? `: ${code}` : ''}. Check SENTINEL_TENANT_ID, SENTINEL_CLIENT_ID and SENTINEL_CLIENT_SECRET`);
    }
    const parsed = JSON.parse(response.body);
    if (!parsed.access_token) throw new Error('Sentinel sign-in returned no token');
    cached = { value: parsed.access_token, expires: Date.now() + Number(parsed.expires_in || 3600) * 1000 };
    return cached.value;
  }
  async function query(kql, { minutes, from, to, timeoutMs } = {}) {
    // A fixed span (an alert's time) is an ISO 8601 interval; otherwise the last `minutes`.
    const timespan = Number.isFinite(from) && Number.isFinite(to) ? `${new Date(from).toISOString()}/${new Date(to).toISOString()}` : minutes ? `PT${Math.round(minutes)}M` : null;
    const body = JSON.stringify({ query: kql, ...(timespan ? { timespan } : {}) });
    const response = await send(`${settings.apiUrl}/v1/workspaces/${settings.workspaceId}/query`, {
      method: 'POST',
      headers: { authorization: `Bearer ${await token()}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      body,
      timeoutMs: timeoutMs || settings.timeoutMs || 30000,
    });
    return tableRows(JSON.parse(response.body));
  }
  return { settings, token, query };
}

export function createSentinelConnector(config, options) {
  const client = sentinelClient(config, options);
  const { workspaceId, minSeverity, apiUrl } = client.settings;
  return {
    name: 'sentinel',
    describe: () => ({ name: 'sentinel', url: apiUrl, workspace: `…${workspaceId.slice(-4)}`, minSeverity }),
    async fetchAlerts({ lookbackMinutes, limit = 500 }) {
      const rows = await client.query(sentinelAlertQuery({ minSeverity, limit }), { minutes: lookbackMinutes });
      return rows.map(mapSentinelRow);
    },
  };
}
