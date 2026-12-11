// Triage: the context of the device, user and indicators under investigation, collected in one
// tap instead of one hunt at a time. For each indicator the gateway runs the read-only context
// hunts that can run here (a device's profile, sign-ins, processes and connections; a user's
// sign-ins and hosts; where an address, hash or domain was seen) and condenses the rows into a
// few facts: addresses, OS, users, hosts, last seen, counts per hunt.
//
// It never calls external reputation services (those stay a separate, explicit pivot), and it
// says which source and search every fact came from.

/** The context hunts per indicator type, in the order they are shown. */
export const TRIAGE_PLAN = {
  host: ['host.device', 'host.sessions', 'host.logons', 'host.processes', 'host.connections', 'alerts'],
  user: ['user.logons', 'user.hosts', 'user.processes', 'alerts'],
  ip: ['ip.devices', 'ip.logons', 'ip.connections', 'alerts'],
  hash: ['hash.hosts', 'alerts'],
  process: ['process.hosts', 'process.connections', 'alerts'],
  domain: ['domain.connections', 'alerts'],
  file: ['alerts'],
};

export const TRIAGE_LIMITS = { indicators: 6, values: 5 };

/** The most hunts triage() can run for these indicators: their plans in full (a host runs 6). */
export function triageHuntCount(indicators) {
  return indicators.slice(0, TRIAGE_LIMITS.indicators).reduce((total, { type }) => total + (TRIAGE_PLAN[type]?.length || 0), 0);
}

/**
 * The leading indicators (the device and the user come first) whose triage fits in `limit` hunts,
 * so an alert with many hosts is triaged within one minute's hunts instead of never.
 */
export function fitTriage(indicators, limit) {
  const kept = [];
  let total = 0;
  for (const one of indicators.slice(0, TRIAGE_LIMITS.indicators)) {
    const hunts = TRIAGE_PLAN[one.type]?.length || 0;
    if (total + hunts > limit) break;
    kept.push(one);
    total += hunts;
  }
  return kept;
}

/** Which kinds of value a fact collects, by column type or label, with its title. */
const FACTS = [
  { key: 'ip', title: 'Addresses', match: (column) => column.type === 'ip' },
  { key: 'os', title: 'OS', match: (column) => /^os$/i.test(column.label) },
  { key: 'user', title: 'Users', match: (column) => column.type === 'user' },
  { key: 'host', title: 'Hosts', match: (column) => column.type === 'host' },
  { key: 'process', title: 'Processes', match: (column) => column.type === 'process' },
  { key: 'domain', title: 'Domains', match: (column) => column.type === 'domain' },
];
const TIME = /^(time|last seen|last|first)$/i;
// Loopback and unspecified addresses say nothing about a device.
const NOISE_IP = /^((::ffff:)?127\.|0\.0\.0\.0$|::1?$|-$)/i;

/** Condense hunt results about one indicator into facts (most frequent values first). */
export function condense(subject, sections) {
  const counts = new Map(FACTS.map((fact) => [fact.key, new Map()]));
  let last = '';
  for (const section of sections) {
    const columns = section.result?.columns || [];
    for (const row of section.result?.rows || []) {
      columns.forEach((column, index) => {
        const cell = String(row.cells?.[index] ?? '').trim();
        if (!cell) return;
        if (TIME.test(column.label) && cell > last) last = cell;
        for (const fact of FACTS) {
          if (!fact.match(column)) continue;
          for (const value of cell.split(', ')) {
            // The indicator itself is not news about itself.
            if (!value || (fact.key === subject.type && value.toLowerCase() === subject.value.toLowerCase())) continue;
            if (fact.key === 'ip' && NOISE_IP.test(value)) continue;
            const seen = counts.get(fact.key);
            seen.set(value, (seen.get(value) || 0) + 1);
          }
        }
      });
    }
  }
  const facts = FACTS.map((fact) => ({
    key: fact.key, title: fact.title,
    values: [...counts.get(fact.key).entries()].sort((a, b) => b[1] - a[1]).slice(0, TRIAGE_LIMITS.values).map(([value]) => value),
  })).filter((fact) => fact.values.length);
  return { facts, ...(last ? { lastSeen: last } : {}) };
}

// ---- Highlights: the few answers an analyst asks first ----------------------------------------
// A device: its address and who is signed in now. A user: the last sign-ins, how many devices,
// failed attempts. Read from the context hunts' rows by column label and type, so they work for
// every platform's hunt file.

const CLOSED = /clos|logoff|logged.?(off|out)|log_?off|sign.?out|disconnect|\b(4634|4647)\b/i;
const FAILED = /fail|denied|invalid|incorrect|refused|\b4625\b/i;

/** The rows of one hunt as objects keyed by lower-case column label, plus the values of each column type. */
function table(section) {
  const columns = section?.result?.columns || [];
  return (section?.result?.rows || []).map((row) => {
    const out = { byType: {} };
    columns.forEach((column, index) => {
      const cell = String(row.cells?.[index] ?? '').trim();
      out[column.label.toLowerCase()] ??= cell;
      if (column.type && cell) (out.byType[column.type] ||= []).push(...cell.split(', ').filter(Boolean));
    });
    return out;
  });
}
/** A time as ISO text (Splunk aggregations may return epoch seconds). */
const iso = (value) => {
  const text = String(value || '');
  if (/^\d{9,10}(\.\d+)?$/.test(text)) return new Date(Number(text) * 1000).toISOString();
  return text;
};
/** "12-09 14:05" from an ISO time. */
export const shortTime = (value) => iso(value).replace('T', ' ').slice(5, 16);
const unique = (values) => [...new Set(values.filter(Boolean))];
const byTimeDesc = (a, b) => iso(b.time).localeCompare(iso(a.time));
/** " from 10.0.0.5", or " (local)" for a loopback source, or nothing. */
const fromText = (source) => (!source ? '' : NOISE_IP.test(source) ? ' (local)' : ` from ${source}`);

/**
 * Who is signed in on a device: per user, the session is open when the user's last sign-in or
 * sign-out event in the window is a sign-in. Without any sign-out event in the SIEM, that is said.
 */
export function openSessions(rows) {
  const events = rows.filter((row) => row.user && row.time).map((row) => ({ ...row, closed: CLOSED.test(row.event || row.result || '') }))
    .filter((row) => row.closed || !FAILED.test(row.event || row.result || ''))
    // Same second: the sign-out comes after the sign-in.
    .sort((a, b) => iso(a.time).localeCompare(iso(b.time)) || Number(a.closed) - Number(b.closed));
  const last = new Map();
  for (const row of events) last.set(row.user.toLowerCase(), row);
  const open = [...last.values()].filter((row) => !row.closed).sort(byTimeDesc);
  return { open, events: events.length, signOuts: events.some((row) => row.closed) };
}

function hostHighlights(sections) {
  const out = [];
  const find = (id) => sections.find((section) => section.id === id && section.result);
  // The device's own address: the inventory first, else the source of its own connections.
  let ips = unique(table(find('host.device')).flatMap((row) => row.byType.ip || [])).filter((ip) => !NOISE_IP.test(ip));
  let from = '';
  if (!ips.length) {
    const counts = new Map();
    for (const row of table(find('host.connections'))) if (row.source && !NOISE_IP.test(row.source)) counts.set(row.source, (counts.get(row.source) || 0) + 1);
    ips = [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([ip]) => ip);
    if (ips.length) from = ' (source of its connections)';
  }
  if (ips.length) out.push({ key: 'address', title: 'Device IP', values: [`${ips.slice(0, 3).join(', ')}${from}`] });
  const sessions = find('host.sessions');
  if (sessions) {
    const { open, events, signOuts } = openSessions(table(sessions));
    const values = open.slice(0, 4).map((row) => `${row.user} since ${shortTime(row.time)}${fromText(row.source)}`);
    if (open.length > 4) values.push(`+${open.length - 4} more`);
    if (!open.length) values.push(events ? 'none open: every sign-in has a sign-out' : 'no sign-in in the window');
    else if (!signOuts) values.push('no sign-out events in the SIEM: some may have ended');
    out.push({ key: 'sessions', title: open.length ? `Open sessions (${open.length})` : 'Open sessions', values });
  }
  return out;
}

function userHighlights(sections, { alertHosts = [] } = {}) {
  const out = [];
  const find = (id) => sections.find((section) => section.id === id && section.result);
  const logons = table(find('user.logons'));
  const failed = logons.filter((row) => FAILED.test(row.result || ''));
  const success = logons.filter((row) => !FAILED.test(row.result || '') && !CLOSED.test(row.result || '')).sort(byTimeDesc);
  if (success.length) {
    out.push({ key: 'signins', title: 'Last sign-ins', values: success.slice(0, 3).map((row) => `${shortTime(row.time)}${row.host ? ` on ${row.host}` : ''}${fromText(row.source)}`) });
  }
  const hosts = unique([...table(find('user.hosts')).map((row) => row.host), ...logons.map((row) => row.host)]);
  if (hosts.length) {
    const here = new Set(alertHosts.map((host) => host.toLowerCase()));
    const others = here.size ? hosts.filter((host) => !here.has(host.toLowerCase())) : [];
    const head = here.size ? `${others.length} other device${others.length === 1 ? '' : 's'}` : `${hosts.length} device${hosts.length === 1 ? '' : 's'}`;
    const list = (here.size ? others : hosts).slice(0, 4);
    out.push({ key: 'devices', title: 'Devices', values: [`${head}${list.length ? `: ${list.join(', ')}` : ''}${(here.size ? others : hosts).length > 4 ? ', …' : ''}`] });
  }
  if (failed.length) {
    const sources = unique(failed.flatMap((row) => row.byType.ip || []));
    out.push({ key: 'failures', title: 'Failed sign-ins', values: [`${failed.length}${sources.length ? ` from ${sources.length} address${sources.length === 1 ? '' : 'es'}` : ''}, last ${shortTime(failed.sort(byTimeDesc)[0].time)}`] });
  }
  const addresses = unique(success.flatMap((row) => row.byType.ip || [])).filter((ip) => !NOISE_IP.test(ip));
  if (addresses.length) out.push({ key: 'addresses', title: 'Sign-in addresses', values: [`${addresses.length}: ${addresses.slice(0, 3).join(', ')}${addresses.length > 3 ? ', …' : ''}`] });
  return out;
}

/** The highlights of one indicator from its context hunts (devices and users only). */
export function highlights(type, sections, context = {}) {
  if (type === 'host') return hostHighlights(sections);
  if (type === 'user') return userHighlights(sections, context);
  return [];
}

const VERDICT_WORD = { false_positive: 'false positive', benign: 'benign', true_positive: 'true positive' };
/**
 * Earlier decisions on this host or user, from the triage log: the last decision per alert in
 * the past `days`, for the same rule first. "This rule here: 3 false positive in 30 days" is what
 * ends most triage early. Returns a highlight, or null when there is no history.
 */
export function historyHighlight(entries, type, value, { rule = null, days = 30, now = Date.now(), skipAlert = null } = {}) {
  if (!['host', 'user'].includes(type) || !Array.isArray(entries)) return null;
  const since = now - days * 86_400_000;
  const wanted = String(value).toLowerCase();
  const latest = new Map();
  for (const entry of entries) {
    if (!entry?.alert || entry.alertId === skipAlert || Date.parse(entry.at) < since) continue;
    if (String(entry.alert[type] || '').toLowerCase() !== wanted) continue;
    const seen = latest.get(entry.alertId);
    if (!seen || entry.at > seen.at) latest.set(entry.alertId, entry);
  }
  const decided = [...latest.values()].filter((entry) => entry.status === 'closed' || entry.status === 'escalated');
  if (!decided.length) return null;
  const sum = (list) => {
    const counts = new Map();
    for (const entry of list) {
      const word = entry.status === 'escalated' ? 'escalated' : VERDICT_WORD[entry.verdict] || 'closed, no verdict';
      counts.set(word, (counts.get(word) || 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1]).map(([word, count]) => `${count} ${word}`).join(', ');
  };
  const values = [];
  const sameRule = rule ? decided.filter((entry) => entry.alert.rule === rule) : [];
  if (sameRule.length) values.push(`this rule: ${sum(sameRule)}`);
  values.push(`${sameRule.length ? 'all alerts' : 'alerts'}: ${sum(decided)} (${days} d)`);
  const reasons = [...new Set(sameRule.map((entry) => entry.reason).filter(Boolean))].slice(0, 2);
  if (reasons.length) values.push(`reasons: ${reasons.join('; ')}`);
  return { key: 'history', title: 'Earlier verdicts', values };
}

/**
 * Triage some indicators with the gateway's hunting engine. `hunting` is createHunting();
 * returns { indicators: [{ subject, highlights, facts, lastSeen, hunts: [{ id, label, count, ok, failed, empty, error }] }], provenance, ran }.
 */
export async function triage(hunting, indicators, { training = false, at = null, history = null, rule = null, alertId = null } = {}) {
  const out = [];
  const provenance = new Map();
  let ran = 0;
  let window = null; // the window the context hunts searched (around the alert when anchored)
  // A user's other devices are counted beside the devices of the alert being triaged.
  const alertHosts = indicators.filter((one) => one.type === 'host').map((one) => one.value);
  for (const { type, value } of indicators.slice(0, TRIAGE_LIMITS.indicators)) {
    const plan = TRIAGE_PLAN[type] || [];
    let available = [];
    try { available = hunting.catalog(type, value).pivots.filter((pivot) => pivot.available && !pivot.external); } catch (error) {
      out.push({ subject: { type, value }, facts: [], hunts: [], error: String(error.message).slice(0, 160) });
      continue;
    }
    const sections = await Promise.all(plan.filter((id) => available.some((pivot) => pivot.id === id)).map(async (id) => {
      ran++;
      try {
        const result = await hunting.run(id, type, value, { training, at });
        for (const entry of result.provenance || []) provenance.set(`${entry.source}: ${entry.search}`, entry);
        if (result.window && (!window || result.window.from)) window = result.window;
        return { id, label: result.title, result };
      } catch (error) {
        return { id, label: available.find((pivot) => pivot.id === id)?.label || id, error: String(error.message).slice(0, 160) };
      }
    }));
    const subject = sections.find((section) => section.result?.subject)?.result.subject || { type, value };
    out.push({
      subject,
      highlights: [historyHighlight(history, type, subject.value, { rule, skipAlert: alertId }), ...highlights(type, sections, { alertHosts })].filter(Boolean),
      ...condense({ type, value }, sections),
      hunts: sections.map(({ id, label, result, error }) => {
        const sources = result?.sources || [];
        const failed = sources.filter((source) => !source.ok);
        const ok = !error && sources.some((source) => source.ok);
        return {
          id, label,
          count: result?.rows?.length ?? 0,
          ok,
          // A source that did not answer (Wazuh down) is named; the hunt failed only when none answered.
          ...(failed.length ? { failed: failed.map((source) => source.name) } : {}),
          ...(result?.empty ? { empty: result.empty } : {}),
          ...(!ok ? { error: error || failed[0]?.error || 'no source answered' } : {}),
        };
      }),
      ...(sections.length ? {} : { note: 'No context hunt can run for this indicator with the configured sources.' }),
    });
  }
  return { indicators: out, provenance: [...provenance.values()], ran, ...(window ? { window } : {}) };
}
