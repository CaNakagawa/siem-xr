// Normalized data model shared by the gateway, the connectors, and the XR app.
// Every connector maps its source's records into Alert objects; nothing downstream
// knows whether an alert came from Splunk, Elasticsearch, or the EDR lab.

import { createHash } from 'node:crypto';

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
export const STATUSES = ['open', 'acknowledged', 'escalated', 'closed'];

// Entity types, in the order used to link entities of one alert into a chain
// (user -> host -> process -> file -> network). See buildGraph().
export const ENTITY_TYPES = ['user', 'host', 'process', 'file', 'hash', 'ip', 'domain'];

/**
 * @typedef {{type: string, value: string}} Entity
 * @typedef {{
 *   id: string, source: string, sourceRef: string, title: string,
 *   severity: 'low'|'medium'|'high'|'critical', riskScore: number|null,
 *   status: string, time: string, rule: string|null, techniques: string[],
 *   entities: Entity[], description: string|null, playbook?: string,
 *   evidence?: {label: string, value: string}[]
 * }} Alert
 */

const PLAYBOOK_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const PLAYBOOK_LINE = /(?:^|[\s;,(|])playbook\s*[:=]\s*["']?([a-z0-9][a-z0-9._-]{0,63})/i;

/**
 * The playbook a rule names (playbooks/<id>.yaml), from a "playbook: <id>" line in a text (the alert description, Elastic's investigation guide). The
 * line is the same in every SIEM and survives Sigma conversion. Returns the id or null.
 */
export function playbookLine(...texts) {
  for (const text of texts.flat()) {
    if (typeof text !== 'string') continue;
    const match = text.match(PLAYBOOK_LINE);
    if (match) return match[1].toLowerCase().replace(/\.ya?ml$/, '');
  }
  return null;
}

/** A bare playbook id from a field meant to hold one (or a "playbook: <id>" line in it). */
export function playbookRef(...values) {
  for (const value of values.flat()) {
    if (value === null || value === undefined || typeof value === 'object') continue;
    const text = String(value).trim();
    if (PLAYBOOK_ID.test(text.toLowerCase()) && !/\s/.test(text)) return text.toLowerCase().replace(/\.ya?ml$/, '');
    const match = text.match(PLAYBOOK_LINE);
    if (match) return match[1].toLowerCase().replace(/\.ya?ml$/, '');
  }
  return null;
}

/** Map the many ways sources express severity onto four levels. */
export function normalizeSeverity(value, riskScore) {
  if (typeof value === 'string') {
    const text = value.trim().toLowerCase();
    if (/^(crit|critical|fatal|emergency|severe|p1|sev1)/.test(text)) return 'critical';
    if (/^(high|error|major|p2|sev2)/.test(text)) return 'high';
    if (/^(med|medium|moderate|warn|warning|p3|sev3)/.test(text)) return 'medium';
    if (/^(low|info|informational|minor|notice|p4|p5|sev4|sev5)/.test(text)) return 'low';
    if (text !== '' && Number.isFinite(Number(text))) return normalizeSeverity(Number(text), riskScore);
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    // 1-5 scales (Splunk urgency style), else 0-100 scores.
    if (value <= 5) return ['low', 'low', 'medium', 'high', 'critical', 'critical'][Math.max(0, Math.round(value))];
    return scoreToSeverity(value);
  }
  if (typeof riskScore === 'number' && Number.isFinite(riskScore)) return scoreToSeverity(riskScore);
  return 'medium';
}

function scoreToSeverity(score) {
  if (score >= 90) return 'critical';
  if (score >= 70) return 'high';
  if (score >= 40) return 'medium';
  return 'low';
}

/**
 * Read a field by dotted path from documents that may be nested ({host: {name}}),
 * flat with dotted keys ({"host.name": ...}, as Elastic alert indices store them),
 * or a mix of both.
 */
export function getPath(object, path) {
  if (object == null || typeof object !== 'object') return undefined;
  if (Object.hasOwn(object, path)) return object[path];
  const parts = path.split('.');
  for (let i = 1; i < parts.length; i += 1) {
    const head = parts.slice(0, i).join('.');
    if (Object.hasOwn(object, head)) {
      const found = getPath(object[head], parts.slice(i).join('.'));
      if (found !== undefined) return found;
    }
  }
  return undefined;
}

/** First non-empty value among candidate paths. */
export function pick(object, candidates) {
  for (const path of candidates) {
    const value = getPath(object, path);
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value) && value.length === 0) continue;
    return value;
  }
  return undefined;
}

const asArray = (value) => (value === undefined || value === null ? [] : Array.isArray(value) ? value : [value]);

const TECHNIQUE = /^T\d{4}(?:\.\d{3})?$/;

/** Accept technique IDs as strings, arrays, or nested threat objects. */
export function normalizeTechniques(value) {
  const found = new Set();
  const visit = (item) => {
    if (item == null) return;
    if (Array.isArray(item)) { item.forEach(visit); return; }
    if (typeof item === 'object') { visit(item.id); visit(item.technique); visit(item.subtechnique); return; }
    for (const part of String(item).split(/[,\s]+/)) if (TECHNIQUE.test(part.toUpperCase())) found.add(part.toUpperCase());
  };
  visit(value);
  return [...found].sort();
}

/** Evidence fields an alert may carry: the few raw values that explain why the rule fired. */
export const EVIDENCE_MAX = 6;
/**
 * A bounded evidence list from [{label, value}] or {label: value}: at most EVIDENCE_MAX entries,
 * labels up to 40 and values up to 400 characters, empty values dropped, duplicates removed.
 */
export function normalizeEvidence(input) {
  const pairs = Array.isArray(input) ? input.map((item) => [item?.label, item?.value]) : input && typeof input === 'object' ? Object.entries(input) : [];
  const out = [];
  const seen = new Set();
  for (const [label, raw] of pairs) {
    const value = Array.isArray(raw) ? raw.filter((item) => item != null && item !== '').join(', ') : raw;
    if (label == null || value == null || typeof value === 'object') continue;
    const name = String(label).replace(/\s+/g, ' ').trim().slice(0, 40);
    const text = String(value).replace(/[\u0000-\u0008\u000b-\u001f]/g, ' ').trim().slice(0, 400);
    if (!name || !text || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    out.push({ label: name, value: text });
    if (out.length >= EVIDENCE_MAX) break;
  }
  return out;
}

/**
 * Where each evidence value is found, per SIEM field naming (ECS for Elastic, Wazuh's
 * data.win.eventdata, Sysmon and CIM names for Splunk). Connectors request only these fields
 * beyond their mapped ones; nothing else of the raw event is read.
 */
export const EVIDENCE_FIELDS = {
  'Command line': ['process.command_line', 'data.win.eventdata.commandLine', 'CommandLine', 'ProcessCommandLine', 'process_command_line', 'cmdline'],
  'Parent': ['process.parent.command_line', 'process.parent.executable', 'data.win.eventdata.parentCommandLine', 'data.win.eventdata.parentImage', 'ParentCommandLine', 'ParentImage', 'parent_process', 'parent_process_name'],
  'Target file': ['file.path', 'data.win.eventdata.targetFilename', 'TargetFilename', 'file_path', 'syscheck.path'],
  'Registry': ['registry.path', 'data.win.eventdata.targetObject', 'TargetObject', 'registry_path'],
  'Dest. port': ['destination.port', 'data.win.eventdata.destinationPort', 'DestinationPort', 'dest_port'],
  'URL': ['url.full', 'url.original', 'data.url', 'url'],
};
export const EVIDENCE_PATHS = [...new Set(Object.values(EVIDENCE_FIELDS).flat())];

/** The evidence values present in a raw record (pick() per label), as {label: value}. */
export function pickEvidence(record) {
  const out = {};
  if (!record || typeof record !== 'object') return out;
  for (const [label, paths] of Object.entries(EVIDENCE_FIELDS)) {
    const value = pick(record, paths);
    if (value !== undefined && (typeof value !== 'object' || Array.isArray(value))) out[label] = value;
  }
  return out;
}

/** Build a clean, bounded Alert. Unknown fields are dropped: no raw event passes through. */
export function makeAlert(fields) {
  const clip = (value, max) => (value == null ? null : String(value).slice(0, max));
  const time = Date.parse(fields.time);
  const entities = [];
  const seen = new Set();
  for (const entity of fields.entities || []) {
    for (const value of asArray(entity.value)) {
      const text = clip(value, 256);
      if (!text || !ENTITY_TYPES.includes(entity.type)) continue;
      const key = `${entity.type}:${text}`;
      if (seen.has(key)) continue;
      seen.add(key);
      entities.push({ type: entity.type, value: text });
    }
  }
  const riskScore = Number.isFinite(Number(fields.riskScore)) && fields.riskScore !== null && fields.riskScore !== ''
    ? Number(fields.riskScore) : null;
  const status = STATUSES.includes(String(fields.status || '').toLowerCase()) ? String(fields.status).toLowerCase() : 'open';
  // Only an explicit field or a "playbook: <id>" line: a description word alone is never taken as an id.
  const playbook = playbookRef(fields.playbook) || playbookLine(fields.description);
  const evidence = normalizeEvidence(fields.evidence);
  return {
    id: `${fields.source}:${fields.sourceRef}`,
    source: fields.source,
    sourceRef: clip(fields.sourceRef, 200),
    title: clip(fields.title, 200) || 'Untitled alert',
    severity: normalizeSeverity(fields.severity, riskScore),
    riskScore,
    status,
    time: Number.isFinite(time) ? new Date(time).toISOString() : new Date().toISOString(),
    rule: clip(fields.rule, 200),
    techniques: normalizeTechniques(fields.techniques),
    entities,
    description: clip(fields.description, 1000),
    ...(playbook ? { playbook } : {}),
    ...(evidence.length ? { evidence } : {}),
  };
}

/** Stable reference for records that carry no ID of their own. */
export function digestRef(...parts) {
  return createHash('sha256').update(parts.map((part) => JSON.stringify(part ?? null)).join('|')).digest('hex').slice(0, 24);
}

/**
 * Entity graph for the XR scene: one node per entity, and an edge between entities that
 * appear in the same alert, following ENTITY_TYPES order.
 */
export function buildGraph(alerts) {
  const nodes = new Map();
  const edges = new Map();
  for (const alert of alerts) {
    const ordered = [...alert.entities].sort((a, b) => ENTITY_TYPES.indexOf(a.type) - ENTITY_TYPES.indexOf(b.type));
    for (const entity of ordered) {
      const id = `${entity.type}:${entity.value}`;
      const node = nodes.get(id) || { id, type: entity.type, value: entity.value, alerts: [], maxSeverity: 'low' };
      node.alerts.push(alert.id);
      if (SEVERITY_RANK[alert.severity] > SEVERITY_RANK[node.maxSeverity]) node.maxSeverity = alert.severity;
      nodes.set(id, node);
    }
    for (let i = 1; i < ordered.length; i += 1) {
      const from = `${ordered[i - 1].type}:${ordered[i - 1].value}`;
      const to = `${ordered[i].type}:${ordered[i].value}`;
      if (from === to) continue;
      const key = `${from}->${to}`;
      const edge = edges.get(key) || { id: key, from, to, alerts: [] };
      edge.alerts.push(alert.id);
      edges.set(key, edge);
    }
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

/**
 * Partial masking for people's identifiers. The same input always gives the same output,
 * so the graph still links a user across alerts without showing the full name.
 */
export function maskValue(value, salt) {
  const text = String(value);
  const tag = createHash('sha256').update(`${salt}|${text}`).digest('hex').slice(0, 4);
  const at = text.indexOf('@');
  const local = at > 0 ? text.slice(0, at) : text;
  const domain = at > 0 ? text.slice(at) : '';
  const backslash = local.lastIndexOf('\\');
  const prefix = backslash >= 0 ? local.slice(0, backslash + 1) : '';
  const name = local.slice(backslash + 1);
  return `${prefix}${name.slice(0, 2)}***#${tag}${domain}`;
}

/**
 * Mask an alert's user entities, and the same names where the title or description repeats
 * them (for example "Failed logon for CORP\\ana.silva"). Names that appear only in the text,
 * without a user entity, cannot be recognised and stay as the SIEM wrote them.
 */
export function maskAlert(alert, salt) {
  const users = alert.entities.filter((entity) => entity.type === 'user').map((entity) => String(entity.value));
  return {
    ...alert,
    title: maskText(alert.title, users, salt),
    description: maskText(alert.description, users, salt),
    ...(alert.evidence ? { evidence: alert.evidence.map((item) => ({ ...item, value: maskText(item.value, users, salt) })) } : {}),
    entities: alert.entities.map((entity) => (entity.type === 'user' ? { ...entity, value: maskValue(entity.value, salt) } : entity)),
  };
}

/** Replace each known user name in free text with its masked form (whole words, any case). */
export function maskText(text, users, salt) {
  if (!text || !users.length) return text;
  const forms = new Map();
  for (const user of users) {
    forms.set(user, maskValue(user, salt));
    // The bare account name too, when the entity carries a domain (CORP\ana, ana@corp.example).
    const bare = user.replace(/^.*\\/, '').replace(/@.*$/, '');
    if (bare.length >= 3 && bare !== user && !forms.has(bare)) forms.set(bare, maskValue(bare, salt));
  }
  const escape = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Longest first, so "CORP\ana" is replaced before "ana".
  const names = [...forms.keys()].sort((a, b) => b.length - a.length);
  const pattern = new RegExp(`(?<![\\w.@\\\\-])(?:${names.map(escape).join('|')})(?![\\w@-])`, 'gi');
  const lower = new Map([...forms].map(([name, masked]) => [name.toLowerCase(), masked]));
  return text.replace(pattern, (match) => lower.get(match.toLowerCase()) ?? match);
}
