// Gateway client. The session is an HttpOnly cookie, so scripts never see the token.

async function call(method, path, body) {
  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body !== undefined || method !== 'GET'
      ? { 'content-type': 'application/json', 'x-siemxr-request': '1' }
      : {},
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || data.error || `HTTP ${response.status}`);
    error.status = response.status;
    error.code = data.error;
    if (data.error === 'status_conflict') error.alert = data.alert;
    throw error;
  }
  return data;
}

export const api = {
  desktop: () => call('GET','/api/desktop'),
  connectDesktop: () => call('POST','/api/desktop',{}),
  desktopInput: (id, body) => call('POST',`/api/desktop/${id}/input`,body),
  closeDesktop: id => call('POST',`/api/desktop/${id}/close`,{}),
  me: () => call('GET', '/api/me'),
  health: () => call('GET', '/api/health'),
  pairInvite: invite => call('POST','/api/pair',{invite}),
  pair: (code) => call('POST', '/api/pair', { code }),
  logout: () => call('POST', '/api/logout', {}),
  sources: () => call('GET', '/api/sources'),
  ai: () => call('GET', '/api/ai'),
  layout: () => call('GET', '/api/layout'),
  saveLayout: (layout) => call('PUT', '/api/layout', { layout }),
  clearLayout: () => call('DELETE', '/api/layout'),
  askAi: (body) => call('POST', '/api/ai', body),
  alerts: (params = {}) => call('GET', `/api/alerts?${new URLSearchParams({ limit: 200, ...params })}`),
  graph: (params = {}) => call('GET', `/api/graph?${new URLSearchParams({ limit: 200, ...params })}`),
  huntInfo: () => call('GET', '/api/hunt'),
  huntPivots: (type, value) => call('GET', `/api/hunt/pivots?${new URLSearchParams({ type, value })}`),
  triage: (body) => call('POST', '/api/triage', body),
  // `at`: the time of the alert the hunt started from; the gateway searches around it.
  hunt: (id, type, value, caseId, training = false, at = null) => call('POST', '/api/hunt', { id, type, value, ...(caseId ? { caseId } : {}), ...(training ? { training: true } : {}), ...(at ? { at } : {}) }),
  presence: (body) => call('POST', '/api/presence', body),
  cases: () => call('GET', '/api/cases'),
  caseGet: (id) => call('GET', `/api/cases/${id}`),
  caseCreate: (body) => call('POST', '/api/cases', body),
  caseUpdate: (id, body) => call('PATCH', `/api/cases/${id}`, body),
  caseNote: (id, text) => call('POST', `/api/cases/${id}/notes`, { text }),
  caseIndicator: (id, entity) => call('POST', `/api/cases/${id}/indicators`, entity),
  caseAlert: (id, alertId) => call('POST', `/api/cases/${id}/alerts`, { alertId }),
  caseReport: (id) => call('POST', `/api/cases/${id}/report`, {}),
  playbooks: () => call('GET', '/api/playbooks'),
  playbook: (id) => call('GET', `/api/playbooks/${encodeURIComponent(id)}`),
  playbookSuggest: (alertId) => call('GET', `/api/playbooks/suggest?${new URLSearchParams({ alertId })}`),
  playbookSync: () => call('POST', '/api/playbooks/sync', {}),
  playbookStart: (caseId, playbookId) => call('POST', `/api/cases/${caseId}/playbooks`, { playbookId }),
  playbookStep: (caseId, runId, body) => call('POST', `/api/cases/${caseId}/playbooks/${runId}`, body),
  shellInfo: () => call('GET', '/api/shell'),
  openShell: () => call('POST', '/api/shell', {}),
  shellOutput: (id, after) => call('GET', `/api/shell/${id}/output?after=${after}`),
  shellInput: (id, data) => call('POST', `/api/shell/${id}/input`, { data }),
  closeShell: (id) => call('POST', `/api/shell/${id}/close`, {}),
  // details: { verdict, reason, note, via } (triage-reasons.js); via says headset or browser for the triage log.
  setStatus: (id, status, expected, caseId, details = {}) => call('POST', `/api/alerts/${encodeURIComponent(id)}/status`, { status, expected, ...(caseId ? { caseId } : {}), ...details }),
  triageLog: (limit = 300) => call('GET', `/api/triage-log?limit=${limit}`),
  editTriage: (id, changes) => call('PATCH', `/api/triage-log/${id}`, changes),
};

/** Subscribe to live updates. EventSource reconnects on its own after network drops. */
export function subscribe(handlers) {
  const source = new EventSource('/api/stream');
  for (const [event, handler] of Object.entries(handlers)) {
    if (event === 'error' || event === 'open') source.addEventListener(event, handler);
    else source.addEventListener(event, (message) => handler(JSON.parse(message.data)));
  }
  return source;
}
