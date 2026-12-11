// SIEM XR control page. Builds the DOM with textContent only (no HTML from data). Secret inputs are
// write-only: the value is sent once, the field is cleared, and the page never receives one back.
// Nothing is kept in browser storage; the open tab lives in the address fragment (#sources, ...).

const SOURCES = { splunk: 'Splunk', elastic: 'Elastic', wazuh: 'Wazuh', sentinel: 'Microsoft Sentinel' };
const LABELS = {
  SPLUNK_URL: 'Address (https://host:8089)', SPLUNK_USERNAME: 'User (with password)', SPLUNK_CA_FILE: 'CA file', SPLUNK_TLS_SERVERNAME: 'Certificate name', SPLUNK_SEARCH: 'Alert search', SPLUNK_ALERT_SOURCE: 'Alert source (search or triggered)',
  ELASTIC_URL: 'Address (https://host:9200)', ELASTIC_CA_FILE: 'CA file', ELASTIC_INDEX: 'Index',
  WAZUH_URL: 'Indexer address (https://host:9200)', WAZUH_USERNAME: 'User', WAZUH_CA_FILE: 'CA file', WAZUH_TLS_SERVERNAME: 'Certificate name', WAZUH_INDEX: 'Index', WAZUH_MIN_LEVEL: 'Minimum level (0-15)',
  SENTINEL_TENANT_ID: 'Tenant ID', SENTINEL_CLIENT_ID: 'Client ID', SENTINEL_WORKSPACE_ID: 'Workspace ID', SENTINEL_MIN_SEVERITY: 'Minimum severity',
  SPLUNK_TOKEN: 'Token', SPLUNK_PASSWORD: 'Password', ELASTIC_API_KEY: 'API key', WAZUH_PASSWORD: 'Password', SENTINEL_CLIENT_SECRET: 'Client secret',
  SIEMXR_ABUSEIPDB_KEY: 'AbuseIPDB key', SIEMXR_VIRUSTOTAL_KEY: 'VirusTotal key',
  SIEMXR_HOST: 'Listen address', SIEMXR_PORT: 'Port', SIEMXR_TLS_CERT: 'TLS certificate file', SIEMXR_TLS_KEY: 'TLS key file', SIEMXR_PUBLIC_ORIGIN: 'Public origin (https://address:port)', SIEMXR_GATEWAY_CA: 'Gateway CA file (public)', SIEMXR_LOOKBACK_MINUTES: 'Time window (minutes)',
};
Object.assign(LABELS, {
  SIEMXR_HUNTS_DIR: 'Your hunts folder (absolute path)', SIEMXR_PLAYBOOKS_DIR: 'Your playbooks folder (absolute path)',
  SIEMXR_CONTENT_REPO: 'Repository (https://host/owner/repo)', SIEMXR_CONTENT_REF: 'Tag, branch or commit', SIEMXR_CONTENT_PATH: 'Playbooks folder in the repository',
  SIEMXR_CONTENT_HUNTS_PATH: 'Hunts folder in the repository (empty: no hunts)', SIEMXR_CONTENT_CA_FILE: 'Repository CA file', SIEMXR_CONTENT_TOKEN: 'Repository token (private repository)',
  SIEMXR_HUNT_SPLUNK_PROCESSES: 'Splunk processes base search', SIEMXR_HUNT_SPLUNK_LOGONS: 'Splunk sign-ins base search', SIEMXR_HUNT_SPLUNK_CONNECTIONS: 'Splunk connections base search',
  SIEMXR_HUNT_ELASTIC_INDEX: 'Elastic hunt index', SIEMXR_HUNT_WAZUH_INDEX: 'Wazuh hunt index',
});
const STATE_TEXT = { receiving: 'Receiving', connected: 'Connected', connected_no_recent_data: 'No recent data', error: 'Error', not_run: 'Not checked', not_configured: 'Not set up' };
const SECRET_TEXT = { store: 'stored', service: 'from the service', file: 'from a file', plain: 'plain text in .env: save to move it', none: 'not set' };
const TABS = ['overview', 'sources', 'headset', 'settings'];

let state = null;
const open = new Set(); // source forms the user opened

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, '');
    else if (value !== false && value !== undefined && value !== null) node.setAttribute(key, String(value));
  }
  for (const child of children) if (child !== null && child !== undefined && child !== false) node.append(child);
  return node;
}

async function api(method, path, body) {
  const response = await fetch(path, { method, credentials: 'same-origin', headers: { 'x-siemxr-control': '1', ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(data.message || data.error || `HTTP ${response.status}`), { code: data.error });
  return data;
}

// The page's own confirmation: some embedded browsers answer window.confirm() with "Cancel",
// which made Restart, Stop and Remove do nothing there.
function ask(question, yes = 'OK') {
  const dialog = document.getElementById('ask');
  document.getElementById('ask-text').textContent = question;
  const ok = document.getElementById('ask-yes');
  const no = document.getElementById('ask-no');
  ok.textContent = yes;
  return new Promise((resolve) => {
    const done = (answer) => { ok.onclick = null; no.onclick = null; dialog.oncancel = null; if (dialog.open) dialog.close(); resolve(answer); };
    ok.onclick = () => done(true);
    no.onclick = () => done(false);
    dialog.oncancel = () => done(false); // Escape
    dialog.showModal();
    no.focus(); // the safe answer has the focus
  });
}

function notice(text, bad = false) {
  const node = document.getElementById('notice');
  node.textContent = text || '';
  node.hidden = !text;
  node.className = bad ? 'notice bad' : 'notice';
  if (text && !bad) setTimeout(() => { if (node.textContent === text) node.hidden = true; }, 6000);
}

const when = (iso) => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '—');
const day = (iso) => (iso ? new Date(iso).toLocaleDateString() : '—');
function ago(iso) {
  if (!iso) return 'never';
  const minutes = Math.round((Date.now() - new Date(iso)) / 60000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
}
const dot = (level) => el('span', { class: `dot ${level}`, 'aria-hidden': 'true' });
const LEVEL = { receiving: 'ok', connected: 'ok', connected_no_recent_data: 'warn', error: 'bad', not_run: 'warn', not_configured: 'off' };
const kv = (label, value, level) => el('div', { class: 'kv' }, el('span', { class: 'k', text: label }), el('span', { class: `v ${level || ''}` }, value));

// ---- tabs ----

function showTab(name) {
  const tab = TABS.includes(name) ? name : 'overview';
  for (const id of TABS) {
    document.getElementById(`tab-${id}`).hidden = id !== tab;
    const button = document.querySelector(`[data-tab=${id}]`);
    button.setAttribute('aria-selected', String(id === tab));
    button.classList.toggle('active', id === tab);
  }
  if (location.hash.slice(1) !== tab) history.replaceState(null, '', `#${tab}`);
}

// ---- header and overview ----

function renderHeader() {
  const g = state.gateway;
  const pill = document.getElementById('gateway-pill');
  pill.className = `pill ${g.running ? (g.outdated ? 'warn' : 'ok') : 'bad'}`;
  pill.textContent = g.running ? `Gateway running · ${g.version}${g.outdated ? ' (restart)' : ''}` : 'Gateway stopped';
  document.getElementById('start').disabled = g.running && !g.outdated;
  document.getElementById('stop').disabled = !g.running;
  document.getElementById('restart').disabled = !g.running;
  const count = state.attention.length;
  document.querySelector('[data-tab=overview]').textContent = count ? `Overview (${count})` : 'Overview';
}

function renderOverview() {
  const items = state.attention;
  document.getElementById('attention').replaceChildren(items.length
    ? el('div', { class: 'card attention' }, el('h2', { text: 'Needs attention' }),
      el('ul', { class: 'issues' }, ...items.map((item) => el('li', {}, dot(item.level), el('span', { text: item.text }),
        item.tab !== 'overview' ? el('button', { type: 'button', class: 'link', text: 'Open', onclick: () => showTab(item.tab) }) : null))))
    : el('div', { class: 'card all-good' }, dot('ok'), el('span', { text: 'Everything looks fine.' })));

  const s = state.summary;
  const g = state.gateway;
  const gateway = el('div', { class: 'tile' }, el('h2', { text: 'Gateway' }),
    el('p', { class: `big ${g.running ? 'ok' : 'bad'}`, text: g.running ? 'Running' : 'Stopped' }),
    kv('Version', `${s.gateway.version}${g.outdated ? ` (installed ${g.installedVersion})` : ''}`, g.outdated ? 'warn' : ''),
    kv('Address', s.gateway.address),
    kv('Started by', g.service ? 'user service' : g.pid ? `process ${g.pid}` : '—'));

  const list = s.sources.list.filter((item) => item.configured);
  const sources = el('div', { class: 'tile' }, el('h2', { text: 'SIEM sources' }),
    el('p', { class: `big ${!s.sources.configured ? 'warn' : s.sources.receiving === s.sources.configured ? 'ok' : 'warn'}`, text: s.sources.configured ? `${s.sources.receiving} of ${s.sources.configured} receiving` : 'None set up' }),
    ...(list.length ? list.map((item) => el('div', { class: 'kv' }, el('span', { class: 'k' }, dot(LEVEL[item.state] || 'off'), ` ${item.label}`),
      el('span', { class: 'v', text: item.state === 'receiving' || item.state === 'connected_no_recent_data' ? `${item.count} · newest ${ago(item.newestAt)}` : STATE_TEXT[item.state] || item.state })))
      : [el('p', { class: 'muted small', text: s.sources.examples ? 'The room shows the built-in example alerts.' : 'Set one up on the Sources tab.' })]),
    el('button', { type: 'button', class: 'link', text: 'Manage sources', onclick: () => showTab('sources') }));

  const h = s.headset;
  const certLevel = !h.cert ? '' : h.cert.daysLeft <= 1 || !h.cert.coversHost ? 'bad' : h.cert.daysLeft <= 14 ? 'warn' : 'ok';
  const headset = el('div', { class: 'tile' }, el('h2', { text: 'Headset connection' }),
    el('p', { class: 'big', text: h.mode === 'lan' ? 'Wi-Fi (HTTPS)' : 'USB cable' }),
    kv('Opens', h.origin),
    ...(h.mode === 'lan' ? [
      kv('Certificate', h.cert ? `until ${day(h.cert.validTo)} (${h.cert.daysLeft < 0 ? 'expired' : h.cert.daysLeft === 0 ? 'under a day' : `${h.cert.daysLeft} days`})` : 'not readable', certLevel || 'bad'),
      kv('Gateway CA', h.ca ? (h.ca.ok ? `ok, until ${day(h.ca.validTo)}` : 'not ready') : '—', h.ca?.ok ? 'ok' : 'warn'),
    ] : [kv('Needs', 'adb reverse on the cable')]),
    el('button', { type: 'button', class: 'link', text: 'Headset & network', onclick: () => showTab('headset') }));

  const sec = s.security;
  const security = el('div', { class: 'tile' }, el('h2', { text: 'Security' }),
    el('p', { class: `big ${sec.plain ? 'warn' : 'ok'}`, text: sec.plain ? `${sec.plain} in plain text` : 'Credentials protected' }),
    kv('Credentials stored', String(sec.stored)),
    kv('Reputation lookups', sec.reputation.length ? sec.reputation.join(', ') : 'off'),
    kv('AI assistant', sec.ai),
    kv('Profile', sec.profile));

  document.getElementById('tiles').replaceChildren(gateway, sources, headset, security);
}

// ---- sources ----

function field(key, value) {
  const inherited = state.inherited?.[key];
  return el('label', {}, LABELS[key] || key, el('input', { type: 'text', name: key, value: value ?? '', placeholder: inherited ? `now ${inherited} (from .env)` : '', title: inherited ? `In use now, from .env: ${inherited}. Leave empty to keep it.` : null, autocomplete: 'off', spellcheck: 'false' }));
}
function secretField(name) {
  const where = state.secrets[name] || 'none';
  return el('label', {}, el('span', {}, `${LABELS[name] || name} `, el('em', { class: where === 'plain' ? 'warn' : where === 'none' ? 'muted' : 'ok', text: SECRET_TEXT[where] })),
    el('input', { type: 'password', name, placeholder: where === 'none' ? 'enter to set' : 'enter to replace', autocomplete: 'new-password', 'data-secret': '1' }));
}

function readForm(form) {
  const settings = {};
  const secrets = {};
  for (const input of form.querySelectorAll('input[name]')) {
    if (input.dataset.secret) { if (input.value) secrets[input.name] = input.value; } else if (input.type === 'text') settings[input.name] = input.value.trim();
  }
  return { settings, secrets };
}

async function saveForm(form, extra = {}) {
  const { settings, secrets } = readForm(form);
  if (Object.keys(settings).length) await api('PUT', '/api/settings', { values: settings, ...extra });
  for (const [name, value] of Object.entries(secrets)) await api('PUT', `/api/secrets/${name}`, { value });
  for (const input of form.querySelectorAll('input[data-secret]')) input.value = '';
}

function sourceLine(key) {
  const live = (state.sources || []).find((source) => source.name === key);
  if (!live) return state.summary.sources.list.find((item) => item.name === key).configured ? 'Saved; the gateway has not queried it yet.' : 'Not set up.';
  if (live.state === 'error') return `${live.hint || 'The last query failed.'}${live.error ? ` (${live.error})` : ''}`;
  if (live.state === 'connected') return `${live.count} alert(s) · ${live.hint}`;
  return `${live.count} alert(s) · newest ${when(live.newestAt)} · checked ${ago(live.lastSuccessAt)}`;
}

function sourceCard(key) {
  const item = state.summary.sources.list.find((entry) => entry.name === key);
  const result = el('p', { class: 'result small', 'aria-live': 'polite' });
  const form = el('form', { onsubmit: (event) => event.preventDefault() },
    el('div', { class: 'grid' }, ...Object.entries(state.settings[key]).map(([name, value]) => field(name, value)), ...state.sourceSecrets[key].map(secretField)));
  const test = async () => {
    result.textContent = 'Testing…';
    try {
      const outcome = await api('POST', `/api/test/${key}`, readForm(form));
      result.className = `result small ${LEVEL[outcome.state] || ''}`;
      result.textContent = `Test: ${STATE_TEXT[outcome.state] || outcome.state}${outcome.count !== undefined ? ` · ${outcome.count} alert(s), newest ${when(outcome.newestAt)}` : ''}${outcome.hint ? ` · ${outcome.hint}` : ''}${outcome.error ? ` (${outcome.error})` : ''}`;
    } catch (error) { result.textContent = `Test failed: ${error.message}`; }
  };
  const save = async () => {
    try { await saveForm(form); notice(`${SOURCES[key]} saved. Restart the gateway to use it.`); await refresh(); } catch (error) { notice(error.message, true); }
  };
  const removeButtons = state.sourceSecrets[key].filter((name) => state.secrets[name] === 'store').map((name) => el('button', { type: 'button', class: 'quiet', text: `Remove ${LABELS[name] || name}`, onclick: async () => {
    if (!(await ask(`Remove the stored ${LABELS[name] || name} for ${SOURCES[key]}?`, 'Remove'))) return;
    try { await api('DELETE', `/api/secrets/${name}`); await refresh(); } catch (error) { notice(error.message, true); }
  } }));
  const details = el('details', { open: open.has(key), ontoggle: () => { if (details.open) open.add(key); else open.delete(key); } },
    el('summary', { text: item.configured ? 'Settings and credentials' : 'Set up' }),
    form,
    el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: save }), el('button', { type: 'button', text: 'Test', onclick: test }), ...removeButtons));
  return el('div', { class: `card source ${item.configured ? '' : 'unset'}` },
    el('div', { class: 'card-head' },
      el('h3', {}, dot(LEVEL[item.state] || 'off'), ` ${SOURCES[key]}`),
      el('span', { id: `badge-${key}`, class: `badge ${item.state}`, text: STATE_TEXT[item.state] })),
    el('p', { id: `line-${key}`, class: 'muted small line', text: sourceLine(key) }),
    result, details);
}

function renderSources() {
  const keys = Object.keys(SOURCES).sort((a, b) => Number(state.summary.sources.list.find((i) => i.name === b).configured) - Number(state.summary.sources.list.find((i) => i.name === a).configured));
  const nodes = keys.map(sourceCard);
  const others = (state.sources || []).filter((source) => !SOURCES[source.name]);
  if (others.length) nodes.unshift(el('p', { class: 'muted small' }, ...others.map((source) => `${source.name === 'examples' ? 'Built-in example alerts' : source.name}: ${source.count} alert(s). `)));
  if (state.sourcesError) nodes.unshift(el('p', { class: 'warn small', text: `Live source state unavailable: ${state.sourcesError}` }));
  document.getElementById('sources').replaceChildren(...nodes);
}

/** Automatic refresh: update badges and status lines without touching the forms. */
function updateSourceBadges() {
  for (const key of Object.keys(SOURCES)) {
    const item = state.summary.sources.list.find((entry) => entry.name === key);
    const badge = document.getElementById(`badge-${key}`);
    if (badge) { badge.className = `badge ${item.state}`; badge.textContent = STATE_TEXT[item.state]; }
    const line = document.getElementById(`line-${key}`);
    if (line) line.textContent = sourceLine(key);
  }
}

// ---- hunts and playbooks (content repository) ----

const shortSha = (sha) => (sha ? sha.slice(0, 12) : '');
const names = (items) => el('ul', { class: 'plain small' }, ...items.slice(0, 40).map((item) => el('li', { text: item })), ...(items.length > 40 ? [el('li', { class: 'muted', text: `and ${items.length - 40} more` })] : []));

function contentStatus(repo) {
  if (!repo?.configured) return [el('p', { class: 'muted small', text: 'No repository set: hunts and playbooks come from SIEM XR and your folders.' })];
  const active = repo.active;
  return [
    kv('Repository', `${repo.repo || '?'} · ${repo.ref || '?'}${repo.private ? ' · private' : ''}`),
    kv('Active', active ? `${active.sha ? shortSha(active.sha) : 'commit not pinned yet (check and activate)'} · ${active.playbooks} playbook(s), ${active.hunts} hunt(s) · ${when(active.at)}` : 'nothing yet', active?.sha ? 'ok' : ''),
    ...(repo.stale ? [kv('Note', repo.stale, 'warn')] : []),
    ...(repo.error ? [kv('Last check', repo.error, 'bad')] : []),
  ];
}

function showCheck(box, result, reload) {
  const active = result.status?.active;
  const parts = contentStatus(result.status);
  if (!result.sha) { box.replaceChildren(...parts); return; }
  const same = active?.sha === result.sha;
  parts.push(kv('Checked', `${shortSha(result.sha)} (what ${result.status.ref} names now)${same ? ' · already active' : ''}`, result.ok ? 'ok' : 'bad'));
  if (result.problems.length) parts.push(el('p', { class: 'warn small', text: `${result.problems.length} problem(s): this commit cannot be activated.` }), names(result.problems.map((p) => `${p.file}: ${p.error}`)));
  for (const note of result.notes || []) parts.push(el('p', { class: 'muted small', text: `${note.file}: ${note.error}` }));
  for (const [category, change] of Object.entries(result.preview || {})) {
    const count = change.added.length + change.changed.length + change.removed.length;
    parts.push(el('p', { class: 'small', text: `${category === 'hunts' ? 'Hunts' : 'Playbooks'}: ${count ? `${change.added.length} new, ${change.changed.length} changed, ${change.removed.length} removed` : 'no change'}` }));
    for (const [label, list] of [['New', change.added], ['Changed', change.changed], ['Removed', change.removed]]) if (list.length) parts.push(el('p', { class: 'muted small', text: label }), names(list));
  }
  // The query text of new and changed hunts: they run with the gateway's SIEM credentials.
  for (const [name, text] of Object.entries(result.huntText || {})) parts.push(el('details', {}, el('summary', { class: 'small', text: `Query: ${name}` }), el('pre', { class: 'code', text })));
  if (result.ok && !same) {
    parts.push(el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: `Activate ${shortSha(result.sha)}`, onclick: async () => {
      const hunts = result.preview.hunts.added.length + result.preview.hunts.changed.length;
      if (!(await ask(`Activate commit ${shortSha(result.sha)}?${hunts ? `\n\n${hunts} new or changed hunt(s) will run with the gateway's SIEM credentials. Read their queries above first.` : ''}`, 'Activate'))) return;
      try {
        const done = await api('POST', '/api/content/activate', { sha: result.sha });
        notice(`Activated ${shortSha(done.repository.active.sha)}: ${done.repository.active.playbooks} playbook(s), ${done.repository.active.hunts} hunt(s). The headsets reload them now.`);
        reload();
      } catch (error) { notice(error.message, true); }
    } })));
  }
  box.replaceChildren(...parts);
}

function contentCards() {
  const box = el('div', { 'aria-live': 'polite' });
  const reload = () => {
    if (!state.gateway.running) { box.replaceChildren(...contentStatus(null), el('p', { class: 'muted small', text: 'Start the gateway to see and check the repository.' })); return; }
    api('GET', '/api/content').then((data) => box.replaceChildren(...contentStatus(data.repository))).catch((error) => box.replaceChildren(el('p', { class: 'warn small', text: error.message })));
  };
  const form = el('form', { onsubmit: (event) => event.preventDefault() },
    el('div', { class: 'grid' }, ...Object.entries(state.settings.content).map(([name, value]) => field(name, value)), ...state.sourceSecrets.content.map(secretField)));
  const save = async () => { try { await saveForm(form); notice('Content settings saved. Restart the gateway, then check the repository.'); await refresh(); } catch (error) { notice(error.message, true); } };
  const check = async () => {
    box.replaceChildren(el('p', { class: 'muted small', text: 'Downloading and checking the commit…' }));
    try { showCheck(box, await api('POST', '/api/content/check'), reload); } catch (error) { box.replaceChildren(el('p', { class: 'warn small', text: error.message })); }
  };
  const hunts = el('form', { onsubmit: (event) => event.preventDefault() }, el('div', { class: 'grid' }, ...Object.entries(state.settings.hunts).map(([name, value]) => field(name, value))));
  const saveHunts = async () => { try { await saveForm(hunts); notice('Hunt settings saved. Restart the gateway to use them.'); await refresh(); } catch (error) { notice(error.message, true); } };
  reload();
  return [
    el('div', { class: 'card' }, el('h2', { text: 'Hunts and playbooks' }),
      el('p', { class: 'muted small', text: 'Order: SIEM XR\'s own, then the repository, then your folders (yours win on the same id). The gateway reads the repository at one commit; a new commit is used only after you check it and activate it here. Headsets never contact the repository.' }),
      form,
      el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: save }), el('button', { type: 'button', text: 'Check repository', onclick: check })),
      box),
    el('div', { class: 'card' }, el('h2', { text: 'Hunt searches for this environment' }),
      el('p', { class: 'muted small', text: 'What the hunts read here: the Splunk base searches behind $base:processes$, $base:logons$ and $base:connections$, and the Elastic and Wazuh indexes. These stay on this computer; shared hunts never set them.' }),
      hunts, el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: saveHunts }))),
  ];
}

// ---- settings ----

function renderSettings() {
  const net = el('form', { onsubmit: (event) => event.preventDefault() }, el('div', { class: 'grid' }, ...Object.entries(state.settings.gateway).map(([name, value]) => field(name, value))));
  const saveNet = async () => { try { await saveForm(net); notice('Gateway settings saved. Restart the gateway to use them.'); await refresh(); } catch (error) { notice(error.message, true); } };

  const on = state.settings.reputation.SIEMXR_REPUTATION.split(',').map((item) => item.trim()).filter(Boolean);
  const rep = el('form', { onsubmit: (event) => event.preventDefault() },
    ...Object.entries(state.reputationNotice).map(([provider, text]) => el('label', { class: 'check' },
      el('input', { type: 'checkbox', name: `rep-${provider}`, checked: on.includes(provider) }), el('span', {}, el('strong', { text: provider === 'abuseipdb' ? 'AbuseIPDB' : 'VirusTotal' }), ` · ${text}`))),
    el('div', { class: 'grid' }, ...state.sourceSecrets.reputation.map(secretField)));
  const saveRep = async () => {
    const chosen = Object.keys(state.reputationNotice).filter((provider) => rep.querySelector(`[name=rep-${provider}]`).checked);
    const added = chosen.filter((provider) => !on.includes(provider));
    if (added.length && !(await ask(`${added.map((provider) => state.reputationNotice[provider]).join('\n')}\n\nTurn these lookups on?`, 'Turn on'))) return;
    try {
      await api('PUT', '/api/settings', { values: { SIEMXR_REPUTATION: chosen.join(',') }, acknowledgeReputation: added.length > 0 });
      const { secrets } = readForm(rep);
      for (const [name, value] of Object.entries(secrets)) await api('PUT', `/api/secrets/${name}`, { value });
      notice('Reputation settings saved. Restart the gateway to use them.');
      await refresh();
    } catch (error) { notice(error.message, true); }
  };

  document.getElementById('settings').replaceChildren(
    el('div', { class: 'card' }, el('h2', { text: 'Gateway network' }),
      el('p', { class: 'muted small', text: 'Leave the listen address as 127.0.0.1 for the USB cable (adb reverse). A private LAN address needs the TLS certificate and key from scripts/gateway-cert.sh.' }),
      net, el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: saveNet }))),
    el('div', { class: 'card' }, el('h2', { text: 'Reputation lookups (optional)' }),
      el('p', { class: 'muted small', text: 'Off by default. The indicator you look up leaves your network for that provider; internal addresses and names are never sent.' }),
      rep, el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Save', onclick: saveRep }))),
    ...contentCards(),
    el('div', { class: 'card' }, el('h2', { text: 'Files' }),
      kv('Settings file', state.settingsFile),
      kv('Installed version', state.gateway.installedVersion),
      kv('Admin API', state.gateway.address)));
}

// ---- headset and network (loaded on request, never by the automatic refresh) ----

let headsetWifi = '';
const list = (items) => el('ul', { class: 'plain small' }, ...items.map((item) => el('li', { text: item })));

async function checkNetwork() {
  const box = document.getElementById('network-check');
  box.replaceChildren(el('p', { class: 'muted small', text: 'Checking…' }));
  try {
    const net = await api('GET', `/api/network${headsetWifi ? `?headset=${encodeURIComponent(headsetWifi)}` : ''}`);
    const lp = net.listeners;
    const parts = [
      kv('Mode', net.mode === 'lan' ? `Wi-Fi, ${net.host}:${net.port}` : `USB cable, 127.0.0.1:${net.port}`),
      kv('Private addresses', net.addresses.offered.map((a) => `${a.address} (${a.interface})`).join(', ') || 'none'),
      ...(net.addresses.hidden.length ? [kv('Not offered', net.addresses.hidden.map((a) => `${a.address} (${a.interface})`).join(', '))] : []),
      kv('On the port', lp.checked ? (lp.addresses.join(', ') || 'nothing (gateway stopped?)') : lp.hint, lp.problems.length ? 'bad' : lp.addresses?.length ? 'ok' : ''),
      kv('Firewall', `${net.firewall.tool || 'none found'}: ${net.firewall.state.replace(/_/g, ' ')}`),
    ];
    if (lp.problems.length) parts.push(list(lp.problems));
    if (net.firewall.hint) parts.push(el('p', { class: 'muted small', text: net.firewall.hint }));
    if (net.mode === 'lan') {
      const input = el('input', { type: 'text', value: headsetWifi, placeholder: 'headset Wi-Fi address', autocomplete: 'off', spellcheck: 'false' });
      parts.push(el('div', { class: 'row' }, input, el('button', { type: 'button', text: 'Firewall rule', onclick: () => { headsetWifi = input.value.trim(); checkNetwork(); } })));
      if (net.rule) {
        parts.push(el('p', { class: 'small', text: 'Run it yourself if the headset cannot connect (only the headset, only this port):' }), el('code', { text: net.rule.add }),
          el('p', { class: 'small', text: 'Remove it later with:' }), el('code', { text: net.rule.remove }));
        if (net.rule.note) parts.push(el('p', { class: 'muted small', text: net.rule.note }));
      }
    }
    box.replaceChildren(...parts);
  } catch (error) { box.replaceChildren(el('p', { class: 'warn small', text: error.message })); }
}

function caBlock(quest) {
  const ca = quest.ca;
  return el('div', { class: 'subcard' },
    el('div', { class: 'card-head' }, el('h3', { text: 'Gateway CA' }), el('span', { class: `badge ${ca.ok ? 'receiving' : 'error'}`, text: ca.ok ? 'Ready to copy' : 'Not ready' })),
    ...(ca.fingerprint ? [kv('Name', ca.subject), kv('Valid until', day(ca.validTo)), kv('Limited to', (ca.permitted || []).join(', ') || '—'), kv('SHA-256', el('code', { text: ca.fingerprint }))] : [kv('File', ca.file)]),
    ca.ok ? null : list(ca.problems),
    quest.suggestion ? el('p', { class: 'small' }, 'A CA that passes exists at ', el('strong', { text: quest.suggestion.file }), ` (valid until ${day(quest.suggestion.validTo)}). To use it, set it as the Gateway CA on the Settings tab, with the TLS certificate and key from the same folder, and restart. The headset then needs this CA installed.`) : null,
    el('details', {}, el('summary', { text: 'How to install it on the headset' }),
      el('ol', { class: 'steps small' },
        el('li', { text: 'Copy the CA, then Open the install screen.' }),
        el('li', { text: 'There: Encryption & credentials (or Security) → Install a certificate → CA certificate. Names differ between headset versions.' }),
        el('li', { text: `Pick Download → ${quest.deviceCaPath.split('/').pop()}; check the fingerprint matches.` }),
        el('li', { text: 'Then open the gateway address in the headset browser: no warning means it is trusted.' })),
      el('p', { class: 'muted small', text: 'Remove it later in Settings → Security → User credentials, and whenever the CA is replaced.' })));
}

async function questAct(serial, action, question, extra = {}) {
  if (!(await ask(question, 'Continue'))) return null;
  try { return await api('POST', `/api/quest/${encodeURIComponent(serial)}/${action}`, { confirm: true, ...extra }); } catch (error) { notice(error.message, true); return null; }
}

function deviceCard(device, quest) {
  const out = el('p', { class: 'result small', 'aria-live': 'polite' });
  const buttons = [];
  if (device.state === 'device') {
    buttons.push(el('button', { type: 'button', text: 'Details', onclick: async () => {
      try {
        const info = await api('GET', `/api/quest/${encodeURIComponent(device.serial)}`);
        headsetWifi = info.wifi || headsetWifi;
        out.textContent = `${info.model || 'unknown model'} · Android ${info.android || '?'} · build ${info.build || '?'} · Wi-Fi ${info.wifi || 'off'}${info.reverse.length ? ` · forwarding ${info.reverse.map((r) => `tcp:${r.remote}`).join(', ')}` : ''}`;
      } catch (error) { out.textContent = error.message; }
    } }));
    if (quest.ca.ok) buttons.push(el('button', { type: 'button', class: 'primary', text: 'Copy the CA', onclick: async () => {
      const result = await questAct(device.serial, 'push', `Copy only the public gateway CA to ${quest.deviceCaPath} on this headset?\n\nSHA-256 fingerprint:\n${quest.ca.fingerprint}\n\nNo key or password goes to the headset.`, { fingerprint: quest.ca.fingerprint });
      if (result) out.textContent = `Copied to ${result.path} (${result.size} bytes${result.sha256Checked ? ', SHA-256 matches' : ', size matches'}).`;
    } }));
    buttons.push(el('button', { type: 'button', text: 'Open the install screen', onclick: async () => {
      const result = await questAct(device.serial, 'install-screen', 'Open the security settings on the headset? You install the certificate there yourself.');
      if (result) out.textContent = result.opened ? `Opened the ${result.how} on the headset.` : 'The headset did not open its settings. Open Settings > Security on the headset yourself.';
    } }));
    if (quest.mode === 'loopback') buttons.push(el('button', { type: 'button', text: `adb reverse ${quest.port}`, onclick: async () => {
      const result = await questAct(device.serial, 'reverse', `Let the headset reach this computer's 127.0.0.1:${quest.port} over the cable (adb reverse)?`);
      if (result) out.textContent = result.forwarding ? `The headset's localhost:${result.port} now reaches the gateway until the cable is unplugged or the headset restarts.` : 'adb did not confirm the forwarding.';
    } }));
  }
  return el('div', { class: 'subcard' },
    el('div', { class: 'card-head' }, el('h3', { text: `${device.model ? device.model.replace(/_/g, ' ') : 'Headset'}${device.wifi ? ' (Wi-Fi adb)' : ''}` }), el('span', { class: `badge ${device.state.replace(/\s+/g, '_')}`, text: device.state })),
    el('p', { class: 'muted small', text: device.serial }),
    device.hint && device.state !== 'device' ? el('p', { class: 'warn small', text: device.hint }) : null,
    buttons.length ? el('div', { class: 'row' }, ...buttons) : null, out);
}

async function checkQuest() {
  const box = document.getElementById('quest');
  box.replaceChildren(el('p', { class: 'muted small', text: 'Looking…' }));
  try {
    const quest = await api('GET', '/api/quest');
    const parts = [kv('adb', quest.adb.found ? `found (${quest.adb.version || 'version unknown'})` : quest.adb.hint, quest.adb.found ? 'ok' : 'bad')];
    if (quest.devicesError) parts.push(el('p', { class: 'warn small', text: quest.devicesError }));
    if (quest.adb.found && !quest.devices.length) parts.push(kv('Headset', 'none connected: plug the cable in and wake the headset', 'warn'));
    parts.push(...quest.devices.map((device) => deviceCard(device, quest)), caBlock(quest));
    box.replaceChildren(...parts);
  } catch (error) { box.replaceChildren(el('p', { class: 'warn small', text: error.message })); }
}

// ---- refresh and boot ----

function render() {
  renderHeader();
  renderOverview();
  renderSources();
  renderSettings();
}

async function refresh({ automatic = false } = {}) {
  state = await api('GET', '/api/state');
  // The automatic refresh never rebuilds the forms: typed values and test results stay.
  if (automatic) { renderHeader(); renderOverview(); updateSourceBadges(); } else render();
}

async function gatewayAction(action) {
  if (action !== 'start' && !(await ask(`${action === 'stop' ? 'Stop' : 'Restart'} the gateway? Headsets lose the connection${action === 'restart' ? ' for a few seconds' : ''}.`, action === 'stop' ? 'Stop' : 'Restart'))) return;
  const busy = document.getElementById('gateway-busy');
  busy.textContent = `${action}…`;
  try { const result = await api('POST', `/api/gateway/${action}`); notice(result.reason ? `Gateway: ${result.reason}.` : `Gateway ${action === 'stop' ? 'stopped' : 'started'}.`); } catch (error) { notice(error.message, true); }
  busy.textContent = '';
  await refresh().catch(() => {});
}

// The control server opens a session for the account that runs it (or for a one-time launch link).
let polling = null;
async function signIn(launch) {
  await api('POST', '/api/session', launch ? { launch } : {});
}
async function signedIn() {
  showTab(location.hash.slice(1) || 'overview');
  await refresh();
  polling ??= setInterval(() => {
    if (document.hidden) return;
    refresh({ automatic: true }).catch(async (error) => {
      if (error.code !== 'no_session') return;
      try { await signIn(); await refresh(); } catch (again) { notice(again.message, true); }
    });
  }, 10000);
}

async function makePairingCode() {
  const out = document.getElementById('pair-result');
  const shown = document.getElementById('pair-code');
  const button = document.getElementById('pair-make');
  button.disabled = true;
  out.textContent = '';
  try {
    const name = document.getElementById('pair-name').value.trim() || 'quest3';
    const analyst = document.getElementById('pair-analyst').value.trim();
    const result = await api('POST', '/api/pairing', { name, analyst });
    shown.textContent = `${result.code.slice(0, 4)} ${result.code.slice(4)}`;
    shown.hidden = false;
    out.textContent = `For "${result.name}" (analyst ${result.analyst}). Type it on the headset's pairing screen before ${new Date(result.expiresAt).toLocaleTimeString([], { timeStyle: 'short' })}. It works once; a new code does not cancel this one.`;
    clearTimeout(makePairingCode.timer);
    makePairingCode.timer = setTimeout(() => { shown.hidden = true; shown.textContent = ''; out.textContent = 'The code expired. Generate a new one if the headset is not paired yet.'; }, Math.max(0, new Date(result.expiresAt) - Date.now()));
  } catch (error) { shown.hidden = true; out.textContent = error.message; }
  button.disabled = false;
}

async function boot() {
  const launch = new URLSearchParams(location.hash.slice(1)).get('launch');
  const initial = launch ? 'overview' : location.hash.slice(1);
  history.replaceState(null, '', '/'); // drop the one-time token from the address bar and history
  let signInError = null;
  try { await signIn(launch); } catch (error) { signInError = error; }
  // A new launch link opened in this tab only changes the fragment: load the page again to use it.
  window.addEventListener('hashchange', () => { if (/(^|[#&])launch=/.test(location.hash)) location.reload(); });
  for (const action of ['start', 'stop', 'restart']) document.getElementById(action).addEventListener('click', () => gatewayAction(action));
  for (const button of document.querySelectorAll('[data-tab]')) button.addEventListener('click', () => showTab(button.dataset.tab));
  document.getElementById('check-network').addEventListener('click', checkNetwork);
  document.getElementById('check-quest').addEventListener('click', checkQuest);
  document.getElementById('pair-make').addEventListener('click', makePairingCode);
  document.getElementById('pair-top').addEventListener('click', () => { showTab('headset'); document.getElementById('pairing').scrollIntoView({ block: 'start' }); makePairingCode(); });
  if (initial) history.replaceState(null, '', `#${initial}`);
  try { await signedIn(); } catch (error) { notice((error.code === 'no_session' && signInError?.message) || error.message, true); }
}

boot();
