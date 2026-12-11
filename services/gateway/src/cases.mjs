// Investigation cases: a named investigation that keeps its alerts, hunts (with their rows),
// indicators, the hunt graph, and the analyst's notes, so it can be reopened later. Stored in
// data/cases.json (owner-only); every change is audited. The timeline and the Markdown report
// are derived from the case, never stored.
//
// Access (0.9.7): a case belongs to the analyst who opened it. Its owner, the analysts the owner
// adds as members, and leads can read it and add to it; only its owner or a lead can rename,
// close, share or delete it. Other analysts do not see it at all (404, never 403, so its
// existence does not leak). Cases from before 0.9.7 belong to the device name that created them.
//
// Retention (0.9.7): closed cases untouched for SIEMXR_RETENTION_DAYS are removed with their
// saved reports; deleting a case removes its reports too.
//
// Journal (2026-12): every action taken in the case (alerts and indicators added, triage of its
// alerts, title, status and member changes, playbook steps) is written by the gateway as it
// happens, so the report can list the investigation step by step. Hunts keep the query that ran.
//
// What goes in comes from the gateway itself (alert views and hunt results it produced), except
// titles, notes, indicators and the graph layout, which the headset sends and which are checked
// and bounded here.

import { VERDICT_LABEL } from '../../../apps/xr/src/triage-reasons.js';
import { mkdir, readdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

export const CASE_LIMITS = { cases: 200, notes: 200, journal: 500, playbooks: 10, hunts: 60, rowsPerHunt: 80, alerts: 100, indicators: 300, nodes: 200, edges: 400, text: 2000, title: 120, cell: 300 };
const TYPES = new Set(['user', 'host', 'ip', 'process', 'file', 'hash', 'domain']);
const STATUSES = new Set(['open', 'closed']);
export const ANALYST_PATTERN = /^[\w .@-]{1,64}$/;

const analystOf = (device) => device?.analyst || device?.name || '';
const ownerOf = (item) => item.owner || item.createdBy;
/** 'manage' (owner, lead), 'write' (members), or null (no access). */
export function caseAccess(item, device) {
  const who = analystOf(device);
  if (device?.role === 'lead' || ownerOf(item) === who) return 'manage';
  if ((item.members || []).includes(who)) return 'write';
  return null;
}

const clip = (value, max) => String(value ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').slice(0, max);
const httpError = (statusCode, code, message) => Object.assign(new Error(message), { statusCode, code });

function cleanEntity(entity) {
  if (!entity || !TYPES.has(entity.type)) return null;
  const value = clip(entity.value, CASE_LIMITS.cell).trim();
  return value ? { type: entity.type, value } : null;
}

function cleanGraph(graph) {
  const nodes = (Array.isArray(graph?.nodes) ? graph.nodes : []).slice(0, CASE_LIMITS.nodes).map((node) => {
    const entity = cleanEntity(node);
    if (!entity) return null;
    return { id: `${entity.type}:${entity.value}`, ...entity, alerts: (Array.isArray(node.alerts) ? node.alerts : []).slice(0, 20).map((tag) => clip(tag, 80)), maxSeverity: node.maxSeverity === 'high' ? 'high' : 'medium' };
  }).filter(Boolean);
  const ids = new Set(nodes.map((node) => node.id));
  const edges = (Array.isArray(graph?.edges) ? graph.edges : []).slice(0, CASE_LIMITS.edges)
    .filter((edge) => ids.has(edge?.from) && ids.has(edge?.to) && edge.from !== edge.to)
    .map((edge) => ({ from: edge.from, to: edge.to }));
  return { nodes, edges, runs: Math.max(0, Math.min(10_000, Number(graph?.runs) || 0)) };
}

/** Keep what the case needs from a hunt result: title, subject, columns, and bounded rows. */
export function huntRecord(result, at = new Date().toISOString()) {
  const columns = (result.columns || []).slice(0, 8).map((column) => ({ label: clip(column.label, 40), ...(TYPES.has(column.type) ? { type: column.type } : {}) }));
  const rows = (result.rows || []).slice(0, CASE_LIMITS.rowsPerHunt).map((row) => ({
    cells: (row.cells || []).slice(0, 8).map((cell) => clip(cell, CASE_LIMITS.cell)),
    entities: (row.entities || []).map(cleanEntity).filter(Boolean).slice(0, 8),
    ...(row.alertId ? { alertId: clip(row.alertId, 200) } : {}),
  }));
  return {
    at, hunt: clip(result.hunt, 60), title: clip(result.title, CASE_LIMITS.title),
    subject: result.subject ? cleanEntity(result.subject) : null,
    sources: (result.sources || []).map((source) => clip(source.name, 40)),
    columns, rows, total: (result.rows || []).length,
    queries: (result.queries || []).slice(0, 6).map((query) => clip(query, 4000)),
    ...(result.queriesHidden ? { queriesHidden: true } : {}),
  };
}

/** Alert fields a case keeps (from the gateway's own, already masked, alert view). */
export function alertRecord(alert) {
  return {
    id: clip(alert.id, 200), title: clip(alert.title, 200), severity: clip(alert.severity, 20), status: clip(alert.status, 20),
    time: clip(alert.time, 40), source: clip(alert.source, 40), techniques: (alert.techniques || []).slice(0, 10).map((t) => clip(t, 20)),
    entities: (alert.entities || []).map(cleanEntity).filter(Boolean).slice(0, 20),
  };
}

const validTime = (value) => (value && !Number.isNaN(Date.parse(value)) ? new Date(value).toISOString() : null);

/**
 * Everything in the case in time order: alerts (their own time), rows of hunts that carry a time
 * column, notes, and the hunts themselves (when they ran). Each event: { time, kind, title, detail, entities, alertId? }.
 */
export function caseTimeline(item, limit = 400) {
  const events = [];
  for (const alert of item.alerts) {
    const time = validTime(alert.time);
    if (time) events.push({ time, kind: 'alert', title: alert.title, detail: `${alert.severity} · ${alert.source}`, severity: alert.severity, entities: alert.entities, alertId: alert.id });
  }
  for (const hunt of item.hunts) {
    events.push({ time: hunt.at, kind: 'hunt', title: hunt.title, detail: `${hunt.total} row(s)${hunt.subject ? ` · ${hunt.subject.value}` : ''}`, entities: hunt.subject ? [hunt.subject] : [] });
    const timeColumn = hunt.columns.findIndex((column) => /^time$/i.test(column.label));
    if (timeColumn < 0) continue;
    for (const row of hunt.rows) {
      const time = validTime(row.cells[timeColumn]);
      if (!time) continue;
      const label = row.cells.filter((_, index) => index !== timeColumn).slice(0, 3).join(' · ');
      events.push({ time, kind: 'event', title: label, detail: hunt.title, entities: row.entities });
    }
  }
  for (const note of item.notes) events.push({ time: note.at, kind: 'note', title: note.text.slice(0, 140), detail: note.by, entities: [] });
  for (const entry of (item.journal || []).filter((one) => one.kind !== 'hunt')) events.push({ time: entry.at, kind: entry.kind === 'playbook' ? 'playbook' : 'action', title: entry.text, detail: entry.by, entities: entry.entity ? [entry.entity] : [] });
  const seen = new Set();
  return events
    .filter((event) => { const key = `${event.kind}|${event.time}|${event.title}`; if (seen.has(key)) return false; seen.add(key); return true; })
    .sort((a, b) => a.time.localeCompare(b.time))
    .slice(-limit);
}

export const huntStep = (hunt) => `Ran hunt "${hunt.title}"${hunt.subject ? ` for ${hunt.subject.type} ${hunt.subject.value}` : ''} on ${hunt.sources.join(', ') || 'no source'}: ${hunt.total} row(s)`;

/**
 * What the analysts did, in order: journal entries (hunts included, even those whose rows were
 * dropped past the limit) and notes. Cases from before the journal list their kept hunts instead.
 * Each step: { at, by, kind, text }. Used for the report's "Investigation steps".
 */
export function investigationSteps(item) {
  const steps = [];
  const journal = item.journal || [];
  for (const entry of journal) steps.push({ at: entry.at, by: entry.by, kind: entry.kind, text: entry.text });
  if (!journal.some((entry) => entry.kind === 'hunt')) for (const hunt of item.hunts) steps.push({ at: hunt.at, by: hunt.by || '', kind: 'hunt', text: huntStep(hunt) });
  for (const note of item.notes) steps.push({ at: note.at, by: note.by, kind: 'note', text: `Note: ${note.text}` });
  return steps.sort((a, b) => a.at.localeCompare(b.at));
}

const md = (value) => String(value ?? '').replace(/([\\`*_[\]|<>#])/g, '\\$1').replace(/\r?\n/g, ' ');

/**
 * The case as a Markdown report: outcome (verdicts and scope) first, then summary, steps,
 * indicators, alerts, timeline, hunts, notes. `statuses` is the gateway's status record per alert
 * id ({ status, verdict, reason, by }), so the report says how each alert ended.
 */
export function caseReport(item, { version = '', generatedAt = new Date().toISOString(), statuses = {} } = {}) {
  const lines = [];
  lines.push(`# ${/^case\b/i.test(item.title) ? md(item.title) : `Case: ${md(item.title)}`}`, ''); // default titles already start with "Case"
  lines.push(`| Field | Value |`, `|---|---|`);
  lines.push(`| Status | ${item.status} |`, `| Opened | ${item.createdAt} by ${md(item.createdBy)} |`, `| Last change | ${item.updatedAt} |`);
  lines.push(`| Alerts | ${item.alerts.length} |`, `| Hunts | ${item.hunts.length} |`, `| Indicators | ${indicatorsOf(item).length} |`, `| Notes | ${item.notes.length} |`);
  lines.push(`| Generated | ${generatedAt} by SIEM XR ${version} |`, '');
  lines.push('User names may be partially masked, as shown on the headset. The gateway can unmask them for an authorised analyst.', '');

  // Outcome first (step 7): how the alerts ended and how far it went, before the details.
  lines.push('## Outcome', '');
  const ended = item.alerts.map((alert) => statuses[alert.id] || { status: alert.status });
  const verdicts = new Map();
  for (const record of ended.filter((one) => one.status === 'closed')) {
    const label = VERDICT_LABEL[record.verdict] || 'closed, verdict pending';
    verdicts.set(label, (verdicts.get(label) || 0) + 1);
  }
  const notClosed = ended.filter((one) => one.status !== 'closed').length;
  const verdictText = [...[...verdicts].map(([label, n]) => `${label} (${n})`), ...(notClosed ? [`not closed (${notClosed})`] : [])].join(', ');
  lines.push(`- Verdict: ${verdictText || 'no alert linked'}`);
  const indicators = indicatorsOf(item);
  const named = (type) => indicators.filter((entity) => entity.type === type).map((entity) => md(entity.value));
  const hosts = named('host'), users = named('user');
  const others = indicators.length - hosts.length - users.length;
  lines.push(`- Scope: ${hosts.length} host(s)${hosts.length ? ` (${hosts.slice(0, 10).join(', ')}${hosts.length > 10 ? ', …' : ''})` : ''}, ${users.length} user(s)${users.length ? ` (${users.slice(0, 10).join(', ')}${users.length > 10 ? ', …' : ''})` : ''}, ${others} other indicator(s)`);
  lines.push('');

  const conclusions = item.notes.filter((note) => /^(conclusion|verdict|finding)s?\s*:/i.test(note.text));
  if (conclusions.length) {
    lines.push('## Conclusions', '');
    for (const note of conclusions) lines.push(`- ${md(note.text)} (${note.at}, ${md(note.by)})`);
    lines.push('');
  }

  const steps = investigationSteps(item);
  lines.push('## Investigation steps', '');
  if (steps.length) steps.forEach((step, index) => lines.push(`${index + 1}. ${step.at} · ${md(step.by) || 'gateway'} · ${md(step.text)}`));
  else lines.push('No steps recorded.');
  lines.push('');

  for (const run of item.playbooks || []) {
    lines.push(`## Playbook: ${md(run.title)} (${md(run.id)}${run.version ? ` v${md(run.version)}` : ''})`, '');
    lines.push(`Started ${run.startedAt} by ${md(run.by)}; ${run.done ? `finished ${run.done}` : 'not finished'}.`, '');
    if (run.path.length) {
      lines.push('| Time | Step | Outcome | By |', '|---|---|---|---|');
      for (const step of run.path) lines.push(`| ${step.at} | ${md(step.title)} | ${md(step.outcome)} | ${md(step.by)} |`);
    } else lines.push('No step completed yet.');
    lines.push('');
  }

  lines.push('## Indicators', '');
  if (indicators.length) {
    lines.push('| Type | Value |', '|---|---|');
    for (const entity of indicators) lines.push(`| ${entity.type} | \`${String(entity.value).replace(/`/g, "'")}\` |`);
  } else lines.push('None yet.');
  lines.push('');

  lines.push('## Alerts', '');
  if (item.alerts.length) {
    lines.push('| Time | Severity | Title | Source | Techniques | Status |', '|---|---|---|---|---|---|');
    for (const alert of item.alerts) {
      const record = statuses[alert.id];
      const ending = record ? [record.status, VERDICT_LABEL[record.verdict], record.reason && md(record.reason), record.by && `by ${md(record.by)}`].filter(Boolean).join(' · ') : alert.status;
      lines.push(`| ${alert.time} | ${alert.severity} | ${md(alert.title)} | ${md(alert.source)} | ${alert.techniques.join(', ')} | ${ending} |`);
    }
  } else lines.push('None linked.');
  lines.push('');

  lines.push('## Timeline', '');
  const timeline = caseTimeline(item, 200);
  if (timeline.length) {
    lines.push('| Time | Kind | What | Detail |', '|---|---|---|---|');
    for (const event of timeline) lines.push(`| ${event.time} | ${event.kind} | ${md(event.title)} | ${md(event.detail)} |`);
  } else lines.push('No events.');
  lines.push('');

  lines.push('## Hunts', '');
  if (!item.hunts.length) lines.push('No hunts run in this case.', '');
  for (const hunt of item.hunts) {
    lines.push(`### ${md(hunt.title)}${hunt.subject ? ` · ${hunt.subject.type} ${md(hunt.subject.value)}` : ''}`, '');
    lines.push(`Ran ${hunt.at} on ${hunt.sources.join(', ') || 'no source'}; ${hunt.total} row(s)${hunt.total > hunt.rows.length ? `, first ${hunt.rows.length} kept` : ''}.`, '');
    if (hunt.rows.length && hunt.columns.length) {
      lines.push(`| ${hunt.columns.map((column) => md(column.label)).join(' | ')} |`, `|${hunt.columns.map(() => '---').join('|')}|`);
      for (const row of hunt.rows.slice(0, 30)) lines.push(`| ${hunt.columns.map((_, index) => md(row.cells[index])).join(' | ')} |`);
      lines.push('');
    }
    if (hunt.queries?.length) {
      lines.push('Query that ran:', '');
      for (const query of hunt.queries) lines.push('```', query.replace(/```/g, "'''"), '```', '');
    } else if (hunt.queriesHidden) lines.push('Query hidden (it names a user and user masking is on).', '');
  }

  lines.push('## Notes', '');
  if (item.notes.length) for (const note of item.notes) lines.push(`- ${note.at} · ${md(note.by)}: ${md(note.text)}`);
  else lines.push('No notes.');
  lines.push('');
  return `${lines.join('\n')}\n`;
}

/** Indicators in the case: added by hand, in its graph, and in its alerts (unique). */
export function indicatorsOf(item) {
  const all = new Map();
  for (const entity of [...item.indicators, ...item.graph.nodes, ...item.alerts.flatMap((alert) => alert.entities)]) {
    const key = `${entity.type}:${entity.value}`;
    if (!all.has(key)) all.set(key, { type: entity.type, value: entity.value });
  }
  return [...all.values()];
}

const summary = (item) => ({
  id: item.id, title: item.title, status: item.status, createdAt: item.createdAt, updatedAt: item.updatedAt, revision: item.revision,
  owner: ownerOf(item), members: item.members || [],
  counts: { alerts: item.alerts.length, hunts: item.hunts.length, notes: item.notes.length, indicators: indicatorsOf(item).length },
  // What a device needs to find this case again for an alert (after a reload, on another headset).
  alertIds: item.alerts.map((alert) => alert.id),
  openPlaybooks: [...new Set((item.playbooks || []).filter((run) => !run.done).map((run) => run.id))],
});

export async function openCases(dataDir, audit) {
  const file = path.join(dataDir, 'cases.json');
  const reportsDir = path.join(dataDir, 'reports');
  let cases = [];
  try { cases = JSON.parse(await readFile(file, 'utf8')).cases || []; } catch (error) { if (error.code !== 'ENOENT') throw new Error(`${file}: ${error.message}`); }
  let writing = Promise.resolve();
  const persist = () => {
    writing = writing.then(async () => {
      const temp = `${file}.${process.pid}.tmp`;
      await writeFile(temp, `${JSON.stringify({ version: 1, cases }, null, 1)}\n`, { mode: 0o600 });
      await rename(temp, file);
    });
    return writing;
  };
  const who = (device) => ({ deviceId: device.id, analyst: analystOf(device) });
  /** The case if `device` may use it at `level` ('read' | 'write' | 'manage'). */
  const find = (id, device, level = 'read') => {
    const item = cases.find((entry) => entry.id === id);
    const access = item ? caseAccess(item, device) : null;
    if (!access) throw httpError(404, 'not_found', 'No such case.');
    if (level === 'manage' && access !== 'manage') throw httpError(403, 'case_owner_only', 'Only the case owner or a lead can do this.');
    return item;
  };
  /** One line in the case's journal (oldest dropped past the limit). */
  const journal = (item, device, kind, text, entity) => {
    item.journal ||= [];
    item.journal.push({ at: new Date().toISOString(), by: device ? analystOf(device) : '', kind, text: clip(text, 400), ...(entity ? { entity } : {}) });
    if (item.journal.length > CASE_LIMITS.journal) item.journal.splice(0, item.journal.length - CASE_LIMITS.journal);
  };
  const touch = async (item, device, action, details = {}) => {
    item.updatedAt = new Date().toISOString();
    item.revision += 1;
    await persist();
    await audit(action, { caseId: item.id, ...who(device), ...details });
    return item;
  };
  /** Saved reports of one case (full id; reports from before 0.9.7 carry only its first 8 characters). */
  async function reportsOf(id) {
    let names = [];
    try { names = await readdir(reportsDir); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const short = `case-${id.slice(0, 8)}-`;
    const sharedPrefix = cases.some((entry) => entry.id !== id && entry.id.startsWith(id.slice(0, 8)));
    return names.filter((name) => name.endsWith('.md') && (name.startsWith(`case-${id}-`) || (!sharedPrefix && name.startsWith(short) && !/^case-[0-9a-f-]{36}-/.test(name))));
  }
  async function dropReports(id) {
    const names = await reportsOf(id);
    for (const name of names) await unlink(path.join(reportsDir, name)).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    return names.length;
  }

  return {
    /** Summaries of the cases this device's analyst may see. */
    list: (device) => cases.filter((item) => caseAccess(item, device)).map(summary).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)),
    get: (id, device, level = 'read') => find(id, device, level),
    canRead: (id, device) => { const item = cases.find((entry) => entry.id === id); return Boolean(item && caseAccess(item, device)); },
    access: (item, device) => caseAccess(item, device),
    summary,

    async create({ title, alert }, device) {
      if (cases.length >= CASE_LIMITS.cases) throw httpError(409, 'too_many_cases', `At most ${CASE_LIMITS.cases} cases. Close and remove old ones.`);
      const name = clip(title, CASE_LIMITS.title).trim() || (alert ? `Case: ${clip(alert.title, 100)}` : `Case ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`);
      const now = new Date().toISOString();
      const item = { id: randomUUID(), title: name, status: 'open', createdAt: now, createdBy: analystOf(device), owner: analystOf(device), members: [], updatedAt: now, revision: 0, alerts: alert ? [alertRecord(alert)] : [], hunts: [], notes: [], indicators: [], journal: [], playbooks: [], graph: { nodes: [], edges: [], runs: 0 } };
      journal(item, device, 'case', alert ? `Opened the case from alert "${clip(alert.title, 120)}" (${clip(alert.severity, 20)}, ${clip(alert.source, 40)})` : 'Opened the case');
      cases.push(item);
      await persist();
      await audit('case_created', { caseId: item.id, ...who(device), ...(alert ? { alertId: alert.id } : {}) });
      return item;
    },

    /** Title and status (owner or lead) and graph (anyone with access). `revision` must match when given (409 otherwise). */
    async update(id, body, device) {
      const item = find(id, device, body.title !== undefined || body.status !== undefined ? 'manage' : 'write');
      if (body.revision !== undefined && body.revision !== item.revision) throw Object.assign(httpError(409, 'case_conflict', 'The case changed on another device. Reload it.'), { current: summary(item) });
      const changed = [];
      if (body.title !== undefined) { const title = clip(body.title, CASE_LIMITS.title).trim(); if (title && title !== item.title) { item.title = title; changed.push('title'); journal(item, device, 'case', `Renamed the case to "${title}"`); } }
      if (body.status !== undefined) {
        if (!STATUSES.has(body.status)) throw httpError(400, 'invalid_status', 'Status is open or closed.');
        if (body.status !== item.status) journal(item, device, 'case', body.status === 'closed' ? 'Closed the case' : 'Reopened the case');
        item.status = body.status; changed.push('status');
      }
      if (body.graph !== undefined) { item.graph = cleanGraph(body.graph); changed.push('graph'); }
      if (!changed.length) return item;
      // Graph saves are frequent (every hunt); audit them without flooding: one line per save is still kept.
      return touch(item, device, 'case_updated', { fields: changed });
    },

    /** Share the case with another analyst, or stop sharing it (owner or lead). */
    async setMember(id, analyst, add, device) {
      const item = find(id, device, 'manage');
      const name = String(analyst ?? '').trim();
      if (!ANALYST_PATTERN.test(name)) throw httpError(400, 'invalid_analyst', 'Use the analyst name given at pairing (1-64 letters, digits, spaces, dots, dashes, @).');
      const members = new Set(item.members || []);
      if (add) { if (name === ownerOf(item)) return item; if (members.size >= 20) throw httpError(409, 'too_many_members', 'At most 20 members per case.'); members.add(name); } else members.delete(name);
      const before = (item.members || []).includes(name);
      item.members = [...members];
      if (before !== add) journal(item, device, 'case', add ? `Shared the case with ${name}` : `Stopped sharing the case with ${name}`);
      return touch(item, device, add ? 'case_member_added' : 'case_member_removed', { member: name });
    },

    async addNote(id, text, device) {
      const item = find(id, device, 'write');
      const value = clip(text, CASE_LIMITS.text).trim();
      if (!value) throw httpError(400, 'empty_note', 'The note is empty.');
      if (item.notes.length >= CASE_LIMITS.notes) throw httpError(409, 'too_many_notes', `At most ${CASE_LIMITS.notes} notes per case.`);
      item.notes.push({ at: new Date().toISOString(), by: analystOf(device), text: value });
      return touch(item, device, 'case_note_added', { length: value.length });
    },

    async addAlert(id, alert, device) {
      const item = find(id, device, 'write');
      if (item.alerts.some((entry) => entry.id === alert.id)) return item;
      if (item.alerts.length >= CASE_LIMITS.alerts) throw httpError(409, 'too_many_alerts', `At most ${CASE_LIMITS.alerts} alerts per case.`);
      item.alerts.push(alertRecord(alert));
      journal(item, device, 'alert', `Linked alert "${clip(alert.title, 120)}" (${clip(alert.severity, 20)}, ${clip(alert.source, 40)})`);
      return touch(item, device, 'case_alert_added', { alertId: alert.id });
    },

    async addIndicator(id, entity, device) {
      const item = find(id, device, 'write');
      const clean = cleanEntity(entity);
      if (!clean) throw httpError(400, 'invalid_indicator', 'Unknown indicator type or empty value.');
      if (item.indicators.some((entry) => entry.type === clean.type && entry.value === clean.value)) return item;
      if (item.indicators.length >= CASE_LIMITS.indicators) throw httpError(409, 'too_many_indicators', `At most ${CASE_LIMITS.indicators} indicators per case.`);
      item.indicators.push(clean);
      journal(item, device, 'indicator', `Added indicator ${clean.type} ${clean.value}`, clean);
      return touch(item, device, 'case_indicator_added', { type: clean.type });
    },

    /** A hunt result the gateway just produced, kept in the case (oldest dropped past the limit). */
    async addHunt(id, result, device) {
      const item = find(id, device, 'write');
      const record = { ...huntRecord(result), by: analystOf(device) };
      item.hunts.push(record);
      journal(item, device, 'hunt', huntStep(record), record.subject || undefined);
      if (item.hunts.length > CASE_LIMITS.hunts) item.hunts.splice(0, item.hunts.length - CASE_LIMITS.hunts);
      return touch(item, device, 'case_hunt_added', { hunt: clip(result.hunt, 60) });
    },

    /**
     * Triage of an alert that is linked to the case, recorded in its journal. Returns the case,
     * or null when the alert is not in it (nothing recorded).
     */
    /** Triage context collected for the case's indicators (triage.mjs): one journal line per indicator. */
    async addContext(id, lines, device) {
      const item = find(id, device, 'write');
      for (const line of lines.slice(0, 6)) journal(item, device, 'context', clip(line, 400));
      return touch(item, device, 'case_context_added', { indicators: Math.min(lines.length, 6) });
    },

    async recordTriage(id, alert, status, device) {
      const item = find(id, device, 'write');
      if (!item.alerts.some((entry) => entry.id === alert.id)) return null;
      journal(item, device, 'triage', `Set alert "${clip(alert.title, 120)}" to ${clip(status, 20)}`);
      return touch(item, device, 'case_triage_recorded', { alertId: alert.id, status });
    },

    /**
     * Start a playbook in the case (playbooks.mjs). An unfinished run of the same playbook is
     * returned instead of a second one. The run keeps the playbook's sha256: if the file changes
     * while it runs, the next step is refused and the analyst starts it again.
     */
    async startPlaybook(id, playbook, device) {
      const item = find(id, device, 'write');
      item.playbooks ||= [];
      const open = item.playbooks.find((run) => run.id === playbook.id && !run.done);
      if (open && open.sha256 === playbook.sha256) return item;
      if (open) { open.done = new Date().toISOString(); open.current = null; open.abandoned = true; journal(item, device, 'playbook', `Stopped playbook "${playbook.title}": the playbook changed`); }
      if (item.playbooks.length >= CASE_LIMITS.playbooks) throw httpError(409, 'too_many_playbooks', `At most ${CASE_LIMITS.playbooks} playbook runs per case.`);
      const now = new Date().toISOString();
      item.playbooks.push({ runId: randomUUID(), id: playbook.id, title: clip(playbook.title, CASE_LIMITS.title), version: clip(playbook.version, 20), sha256: playbook.sha256, startedAt: now, by: analystOf(device), current: playbook.steps[0].id, path: [], done: null });
      journal(item, device, 'playbook', `Started playbook "${playbook.title}"${playbook.version ? ` v${playbook.version}` : ''}`);
      return touch(item, device, 'case_playbook_started', { playbook: playbook.id });
    },

    /**
     * Complete the current step of a playbook run: { step, option } for an ask step, { step, text }
     * for a note step, { step } for the others, { step, skip: true } to skip a step that is not a
     * question. `step` must be the run's current step (409 if another device moved it on).
     */
    async playbookStep(id, runId, playbook, body, device) {
      const item = find(id, device, 'write');
      const run = (item.playbooks || []).find((entry) => entry.runId === runId);
      if (!run) throw httpError(404, 'not_found', 'No such playbook run in this case.');
      if (run.done) throw httpError(409, 'playbook_finished', 'This playbook run is finished.');
      if (!playbook || playbook.sha256 !== run.sha256) throw httpError(409, 'playbook_changed', 'The playbook changed since this run started. Start it again.');
      if (body.step !== run.current) throw httpError(409, 'playbook_step', 'This playbook moved on (another device?). Reload the case.');
      const step = playbook.steps.find((entry) => entry.id === run.current);
      const now = new Date().toISOString();
      let outcome;
      let next = step.next;
      if (body.skip === true) {
        if (step.kind === 'ask') throw httpError(400, 'cannot_skip', 'A question cannot be skipped: choose an option.');
        outcome = 'Skipped';
      } else if (step.kind === 'ask') {
        const option = step.options[Number(body.option)];
        if (!Number.isInteger(Number(body.option)) || !option) throw httpError(400, 'invalid_option', 'Choose one of the options.');
        outcome = `Answered: ${option.label}`;
        next = option.next;
      } else if (step.kind === 'note') {
        let value = clip(body.text, CASE_LIMITS.text).trim();
        if (!value) throw httpError(400, 'empty_note', 'The note is empty.');
        if (item.notes.length >= CASE_LIMITS.notes) throw httpError(409, 'too_many_notes', `At most ${CASE_LIMITS.notes} notes per case.`);
        if (step.conclusion && !/^(conclusion|verdict|finding)s?\s*:/i.test(value)) value = `Conclusion: ${value}`.slice(0, CASE_LIMITS.text);
        item.notes.push({ at: now, by: analystOf(device), text: value });
        outcome = step.conclusion ? 'Conclusion written' : 'Note written';
      } else outcome = step.kind === 'hunt' ? 'Hunt run' : 'Done';
      run.path.push({ at: now, step: step.id, title: clip(step.title, CASE_LIMITS.title), outcome, by: analystOf(device) });
      journal(item, device, 'playbook', `${playbook.title} › ${step.title}: ${outcome}`);
      if (next === 'end') { run.done = now; run.current = null; journal(item, device, 'playbook', `Finished playbook "${playbook.title}"`); } else run.current = next;
      return touch(item, device, 'case_playbook_step', { playbook: playbook.id, step: step.id, outcome: outcome.slice(0, 40) });
    },

    /** Save the Markdown report on the gateway host (data/reports, owner-only). */
    async saveReport(id, device, markdown) {
      const item = find(id, device, 'read');
      await mkdir(reportsDir, { recursive: true, mode: 0o700 });
      const name = `case-${item.id}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.md`;
      await writeFile(path.join(reportsDir, name), markdown, { mode: 0o600 });
      await audit('case_report_saved', { caseId: id, ...who(device), file: `reports/${name}` });
      return name;
    },

    /** Delete a case and its saved reports (owner or lead). */
    async remove(id, device) {
      const item = find(id, device, 'manage');
      const reports = await dropReports(id);
      cases = cases.filter((entry) => entry !== item);
      await persist();
      await audit('case_removed', { caseId: id, ...who(device), reports });
    },

    /**
     * Retention: remove closed cases untouched for `days` (with their reports), and saved reports
     * older than `days` whose case is gone. 0 keeps everything. Returns what was removed.
     */
    async expire(days, now = Date.now()) {
      if (!days) return { cases: 0, reports: 0 };
      const limit = now - days * 86_400_000;
      const old = cases.filter((item) => item.status === 'closed' && Date.parse(item.updatedAt) < limit);
      let reports = 0;
      for (const item of old) {
        reports += await dropReports(item.id);
        cases = cases.filter((entry) => entry !== item);
        await audit('case_expired', { caseId: item.id, days });
      }
      if (old.length) await persist();
      let names = [];
      try { names = await readdir(reportsDir); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      for (const name of names) {
        if (!/^case-.*\.md$/.test(name) || cases.some((item) => name.startsWith(`case-${item.id}-`) || name.startsWith(`case-${item.id.slice(0, 8)}-`))) continue;
        const info = await stat(path.join(reportsDir, name)).catch(() => null);
        if (info && info.mtimeMs < limit) { await unlink(path.join(reportsDir, name)).catch(() => {}); reports++; await audit('report_expired', { file: `reports/${name}`, days }); }
      }
      return { cases: old.length, reports };
    },
  };
}
