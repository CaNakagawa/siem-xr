// What the desktop app and `devices` show for each source: whether the query worked, why not
// (errorClass), and whether recent data arrives (newestAt), which is not the same as "connected".

/** Classes of failure, each with a hint the app can show next to the source. */
export const ERROR_HINTS = {
  config: 'A setting is missing or invalid.',
  unreachable: 'The server did not answer: check the address, the port and the network.',
  tls: 'The certificate was not accepted: check the CA file and the server name.',
  auth: 'Sign-in failed: check the user, password, token or key.',
  permission: 'Signed in, but the account may not read this data: check its role.',
  timeout: 'The server took too long to answer.',
  query: 'The query failed on the server.',
};

const UNREACHABLE = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EHOSTUNREACH', 'ENETUNREACH', 'EAI_AGAIN', 'ECONNRESET', 'EPIPE']);
const TLS = /^(CERT_|ERR_TLS_|ERR_SSL_|UNABLE_TO_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|HOSTNAME_MISMATCH|ERR_X509)/;

/** Sort an error from a connector into one of ERROR_HINTS. */
export function classifySourceError(error) {
  const code = String(error?.code || '');
  const message = String(error?.message || '');
  const status = Number(error?.status || error?.statusCode || 0);
  if (status === 401) return 'auth';
  if (status === 403) return 'permission';
  if (UNREACHABLE.has(code)) return 'unreachable';
  if (TLS.test(code) || /certificate|self[- ]signed|altnames|Hostname\/IP does not match/i.test(message)) return 'tls';
  if (code === 'ETIMEDOUT' || /no answer within|timed? ?out/i.test(message)) return 'timeout';
  if (/sign-in failed|authentication|unauthori[sz]ed|invalid (credentials|token|api key)/i.test(message)) return 'auth';
  if (/ is required|must be |not a valid URL|unexpected characters|unsupported scheme|plain HTTP is only allowed|credentials in the token settings/i.test(message)) return 'config';
  return 'query';
}

/** The error text without query strings, which can carry search terms or tokens. */
export function cleanSourceError(message) {
  return String(message || '').replace(/\?[^\s'"]*/g, '?…').replace(/(authorization|token|password|api[_-]?key)\s*[:=]\s*\S+/gi, '$1=…').slice(0, 300);
}

/** The newest alert time (ISO) in a list, or null. */
export function newestAlertTime(alerts) {
  let newest = null;
  for (const alert of alerts) {
    const time = Date.parse(alert?.time);
    if (Number.isFinite(time) && (newest === null || time > newest)) newest = time;
  }
  return newest === null ? null : new Date(newest).toISOString();
}

/**
 * One state per source, for the app:
 *   not_run | error | connected_no_recent_data | receiving
 * "Recent" is inside the lookback window the gateway queries.
 */
export function sourceState(source, { lookbackMinutes = 60, now = Date.now() } = {}) {
  if (!source || source.ok === null || source.ok === undefined) return 'not_run';
  if (source.ok === false) return 'error';
  const newest = Date.parse(source.newestAt || '');
  return Number.isFinite(newest) && now - newest <= lookbackMinutes * 60_000 ? 'receiving' : 'connected_no_recent_data';
}
