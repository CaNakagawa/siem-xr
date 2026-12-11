// Hunt files: searches written by the owner, one file per hunt and platform, that the headset
// can run by name. Built-in hunts ship in hunts/ (repository); the owner's own hunts live in
// SIEMXR_HUNTS_DIR (default data/hunts), with the same layout:
//
//   <dir>/splunk/<id>.spl     SPL with a "# key: value" header
//   <dir>/wazuh/<id>.json     OpenSearch query DSL ({ query, aggs, sort, index, ... } + metadata)
//   <dir>/elastic/<id>.json   Elasticsearch query DSL, same shape
//   <dir>/sentinel/<id>.kql   KQL for Microsoft Sentinel with a "// key: value" header
//
// The same id in several platform folders is one hunt (one button) that runs on each configured
// platform and merges the rows. A custom file replaces the built-in file of the same id and
// platform. The headset still sends only a hunt id and an indicator: the query text never comes
// from a headset, and the indicator reaches the query only through typed, escaped tokens.
//
// Tokens: $ip$, $host$, $user$, $process$, $hash$, $domain$, $file$ (the hunt's indicator type),
// $user:short$ (the name after DOMAIN\), and in Splunk $<type>:endswith$ ("*\value", a path
// ending), $<type>:contains$ ("*value*"),
// $base:processes$, $base:logons$, $base:connections$ (the base searches set in .env).

import { readdirSync, readFileSync, statSync, watch } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

/** MITRE ATT&CK Enterprise tactics, in matrix order: the classifier of standard hunts. */
export const TACTICS = [
  ['reconnaissance', 'TA0043', 'Reconnaissance'], ['resource-development', 'TA0042', 'Resource Development'],
  ['initial-access', 'TA0001', 'Initial Access'], ['execution', 'TA0002', 'Execution'], ['persistence', 'TA0003', 'Persistence'],
  ['privilege-escalation', 'TA0004', 'Privilege Escalation'], ['defense-evasion', 'TA0005', 'Defense Evasion'],
  ['credential-access', 'TA0006', 'Credential Access'], ['discovery', 'TA0007', 'Discovery'], ['lateral-movement', 'TA0008', 'Lateral Movement'],
  ['collection', 'TA0009', 'Collection'], ['command-and-control', 'TA0011', 'Command and Control'], ['exfiltration', 'TA0010', 'Exfiltration'],
  ['impact', 'TA0040', 'Impact'],
].map(([id, code, name]) => ({ id, code, name }));
const TACTIC_IDS = new Set(TACTICS.map((tactic) => tactic.id));
export const tacticOrder = (id) => { const index = TACTICS.findIndex((tactic) => tactic.id === id); return index < 0 ? TACTICS.length : index; };

export const PLATFORMS = { splunk: '.spl', wazuh: '.json', elastic: '.json', sentinel: '.kql' };
const INDICATORS = ['ip', 'host', 'user', 'process', 'hash', 'domain', 'file'];
const COLUMN_TYPES = new Set(INDICATORS);
const BASES = new Set(['processes', 'logons', 'connections']);

// SPL commands that write, send, run code or reach other systems. A hunt file is refused when any
// command position (start, after a pipe, at the start of a subsearch) names one of them.
export const SPLUNK_FORBIDDEN = new Set(['delete', 'outputlookup', 'outputcsv', 'outputtext', 'collect', 'mcollect', 'meventcollect', 'tscollect',
  'sendemail', 'sendalert', 'script', 'run', 'runshellscript', 'map', 'rest', 'dbxquery', 'dbxoutput', 'dbxlookup', 'sendsnmptrap', 'summaryindex']);
// KQL that reads outside the workspace or is not a query. The Log Analytics query API runs
// queries only, so these are refused for clarity, not as the only safeguard.
export const KQL_FORBIDDEN = /\b(externaldata|external_table|cluster|database|workspace|app|resource|adx)\s*\(|\bevaluate\s+(http_request|python|r|sql_request)\b/i;
// JSON keys that run scripts on the cluster, or that the gateway sets itself.
const JSON_FORBIDDEN = new Set(['script', 'script_fields', 'runtime_mappings', 'scripted_metric', 'stored_fields', 'pit', 'search_after']);
const JSON_TOP = new Set(['id', 'title', 'description', 'tactics', 'techniques', 'indicator', 'scope', 'hours', 'columns', 'query', 'aggs', 'sort', 'index']);
const INDEX = /^[a-z0-9.*_,-][a-z0-9.*_,+-]*$/i;
const TOKEN = /\$([a-z]+)(?::([a-z]+))?\$/g;

const fail = (message) => { throw new Error(message); };
const slug = (label) => String(label).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '') || 'col';

// ---- Parsing ----------------------------------------------------------------------------------

/** "field[:type] Label | ..." (Splunk header) into columns. */
function parseColumns(text) {
  return String(text).split('|').map((part) => part.trim()).filter(Boolean).map((part) => {
    const [spec, ...rest] = part.split(/\s+/);
    const [field, type] = spec.split(':');
    return { field, ...(type ? { type } : {}), label: rest.join(' ') || field };
  });
}

/** A Splunk hunt file: "# key: value" lines at the top, then the SPL. */
export function parseSplunkFile(text) {
  const meta = {};
  const lines = String(text).replace(/\r\n/g, '\n').split('\n');
  let i = 0;
  for (; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    if (!line.startsWith('#')) break;
    const match = line.match(/^#\s*([a-z]+)\s*:\s*(.*)$/i);
    if (match) meta[match[1].toLowerCase()] = match[2].trim();
  }
  const spl = lines.slice(i).filter((line) => !/^\s*#/.test(line)).join('\n').trim();
  return {
    id: meta.id, title: meta.title, description: meta.description, indicator: meta.indicator || undefined, scope: meta.scope || undefined,
    tactics: meta.tactics || meta.tactic ? String(meta.tactics || meta.tactic).split(',').map((value) => value.trim()).filter(Boolean) : [],
    techniques: meta.techniques ? meta.techniques.split(',').map((value) => value.trim()).filter(Boolean) : [],
    columns: meta.columns ? parseColumns(meta.columns) : [],
    ...(meta.hours !== undefined ? { hours: Number(meta.hours) } : {}),
    spl,
  };
}

/** A Sentinel hunt file: "// key: value" lines at the top, then the KQL. */
export function parseKqlFile(text) {
  const lines = String(text).replace(/\r\n/g, '\n').split('\n');
  let i = 0;
  while (i < lines.length && (!lines[i].trim() || /^\s*\/\//.test(lines[i]))) i++;
  // The header reads like a Splunk one once "//" becomes "#".
  const { spl, ...meta } = parseSplunkFile(lines.slice(0, i).map((line) => line.replace(/^\s*\/\//, '#')).join('\n'));
  return { ...meta, kql: lines.slice(i).filter((line) => !/^\s*\/\//.test(line)).join('\n').trim() };
}

/** A Wazuh or Elasticsearch hunt file: JSON with metadata and the query DSL. */
export function parseSearchFile(text) {
  const doc = JSON.parse(text);
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) fail('the file must hold one JSON object');
  for (const key of Object.keys(doc)) if (!JSON_TOP.has(key)) fail(`unknown key "${key}"`);
  return {
    id: doc.id, title: doc.title, description: doc.description, indicator: doc.indicator || undefined, scope: doc.scope || undefined,
    tactics: [].concat(doc.tactics || []), techniques: [].concat(doc.techniques || []),
    columns: [].concat(doc.columns || []).map((column) => (column && typeof column === 'object' ? column : {})),
    body: { query: doc.query, aggs: doc.aggs, sort: doc.sort }, index: doc.index,
    ...(doc.hours !== undefined ? { hours: doc.hours } : {}),
  };
}

// ---- Validation -------------------------------------------------------------------------------

function walkJson(value, visit, ancestors = []) {
  if (Array.isArray(value)) value.forEach((item) => walkJson(item, visit, ancestors));
  else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) { visit(key, child, ancestors); walkJson(child, visit, [...ancestors, key]); }
  }
}

function checkTokens(text, hunt, platform) {
  for (const [, name, mod] of String(text).matchAll(TOKEN)) {
    if (name === 'base') {
      if (platform !== 'splunk' || !BASES.has(mod)) fail(`$base:${mod || ''}$ is a Splunk token: $base:processes$, $base:logons$ or $base:connections$`);
      continue;
    }
    if (!INDICATORS.includes(name)) fail(`unknown token $${name}$`);
    if (name !== hunt.indicator) fail(`$${name}$ needs "indicator: ${name}"`);
    if (mod && !((name === 'user' && mod === 'short') || (platform === 'splunk' && ['endswith', 'contains'].includes(mod)))) fail(`unknown token $${name}:${mod}$`);
  }
}

/** Throws with the first problem of a parsed hunt file. */
export function validateHunt(hunt, platform) {
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(hunt.id || '')) fail('id: lower-case letters, digits, ".", "_" or "-" (up to 64)');
  if (typeof hunt.title !== 'string' || !hunt.title.trim() || hunt.title.length > 80) fail('title: 1 to 80 characters');
  if (hunt.indicator && !INDICATORS.includes(hunt.indicator)) fail(`indicator: one of ${INDICATORS.join(', ')}`);
  if (hunt.scope && !['internal', 'external'].includes(hunt.scope)) fail('scope: internal or external');
  if (hunt.scope && !['ip', 'domain'].includes(hunt.indicator)) fail('scope applies to ip and domain hunts');
  for (const tactic of hunt.tactics) if (!TACTIC_IDS.has(tactic)) fail(`tactics: "${tactic}" is not an ATT&CK tactic (${TACTICS.map((t) => t.id).join(', ')})`);
  if (!hunt.indicator && !hunt.tactics.length) fail('a hunt without an indicator needs at least one ATT&CK tactic');
  for (const technique of hunt.techniques) if (!/^T\d{4}(\.\d{3})?$/.test(technique)) fail(`techniques: "${technique}" is not an ATT&CK technique id`);
  // A hunt about a fixed recent period (the last hour) narrows the gateway's window, never widens it.
  if (hunt.hours !== undefined && !(Number.isInteger(hunt.hours) && hunt.hours >= 1 && hunt.hours <= 720)) fail('hours: a whole number of hours from 1 to 720');
  if (!hunt.columns.length || hunt.columns.length > 12) fail('columns: 1 to 12');
  for (const column of hunt.columns) {
    const fields = [].concat(column.field || []);
    if (!fields.length || fields.some((field) => typeof field !== 'string' || !/^[A-Za-z0-9_@.:-]{1,120}$/.test(field))) fail('columns: each needs a field name');
    if (column.type && !COLUMN_TYPES.has(column.type)) fail(`columns: type "${column.type}" (use ${[...COLUMN_TYPES].join(', ')})`);
    if (column.label !== undefined && (typeof column.label !== 'string' || column.label.length > 40)) fail('columns: label up to 40 characters');
  }
  if (platform === 'splunk') {
    if (!hunt.spl) fail('no SPL after the header');
    if (hunt.spl.length > 8000) fail('SPL longer than 8000 characters');
    // Quoted strings (regular expressions, values) may hold "|" or "[": commands are read outside them.
    const bare = hunt.spl.replace(/"(?:\\.|[^"\\])*"/g, '""');
    const commands = [bare.match(/^\s*\|?\s*([a-z_]+)/i)?.[1], ...[...bare.matchAll(/(?:\||\[)\s*([a-z_]+)/gi)].map((match) => match[1])];
    for (const command of commands) if (command && SPLUNK_FORBIDDEN.has(command.toLowerCase())) fail(`SPL command "${command}" is not allowed (hunts are read-only)`);
    checkTokens(hunt.spl, hunt, platform);
  } else if (platform === 'sentinel') {
    if (!hunt.kql) fail('no KQL after the header');
    if (hunt.kql.length > 8000) fail('KQL longer than 8000 characters');
    const bare = hunt.kql.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""');
    if (/^\s*\./m.test(bare)) fail('control commands (lines starting with ".") are not allowed (hunts are read-only queries)');
    if (KQL_FORBIDDEN.test(bare)) fail('KQL that reads outside the workspace (externaldata, cluster(), workspace(), evaluate plugins) is not allowed');
    checkTokens(hunt.kql, hunt, platform);
  } else {
    if (hunt.body.query !== undefined && (typeof hunt.body.query !== 'object' || hunt.body.query === null)) fail('query must be an object');
    if (hunt.body.aggs !== undefined && (typeof hunt.body.aggs !== 'object' || hunt.body.aggs === null)) fail('aggs must be an object');
    if (hunt.index !== undefined && (typeof hunt.index !== 'string' || !INDEX.test(hunt.index) || hunt.index.includes('..'))) fail('index: an index pattern such as logs-*');
    walkJson(hunt.body, (key, value) => {
      if (JSON_FORBIDDEN.has(key)) fail(`"${key}" is not allowed (no scripts; the gateway sets paging)`);
      if (typeof value === 'string') checkTokens(value, hunt, platform);
    });
    if (JSON.stringify(hunt.body).length > 32_000) fail('query larger than 32 KB');
  }
  hunt.columns = hunt.columns.map((column) => ({ ...column, label: column.label || [].concat(column.field)[0], key: slug(column.label || [].concat(column.field)[0]) }));
  return hunt;
}

// ---- Loading ----------------------------------------------------------------------------------

/**
 * Reads hunt files from the given folders, in order (later folders replace earlier files of the
 * same id and platform). Invalid files are reported, never loaded.
 */
export function loadHuntFiles(dirs) {
  const hunts = new Map(); // id -> { id, title, ..., platforms: { splunk: hunt, ... } }
  const problems = [];
  for (const { dir, origin } of dirs) {
    for (const [platform, extension] of Object.entries(PLATFORMS)) {
      const folder = path.join(dir, platform);
      let names = [];
      try { names = readdirSync(folder).filter((name) => name.endsWith(extension)).sort(); } catch { continue; }
      for (const name of names) {
        const file = path.join(folder, name);
        const shown = `${origin}/${platform}/${name}`;
        try {
          if (statSync(file).size > 64 * 1024) fail('larger than 64 KB');
          const text = readFileSync(file, 'utf8');
          const hunt = validateHunt(platform === 'splunk' ? parseSplunkFile(text) : platform === 'sentinel' ? parseKqlFile(text) : parseSearchFile(text), platform);
          if (`${hunt.id}${extension}` !== name) fail(`the file name must be ${hunt.id}${extension}`);
          Object.assign(hunt, { platform, origin, file: shown, sha256: createHash('sha256').update(text).digest('hex').slice(0, 16) });
          const entry = hunts.get(hunt.id) || { id: hunt.id, platforms: {} };
          const others = Object.values(entry.platforms).filter((other) => other.platform !== platform);
          if (others.some((other) => (other.indicator || '') !== (hunt.indicator || ''))) fail(`its indicator differs from ${others[0].file}`);
          entry.platforms[platform] = hunt;
          // The metadata (title, tactics, scope) comes from a custom file when there is one.
          const lead = Object.values(entry.platforms).find((one) => one.origin === 'custom') || Object.values(entry.platforms)[0];
          Object.assign(entry, { title: lead.title, description: lead.description, indicator: lead.indicator, scope: lead.scope, tactics: lead.tactics, techniques: lead.techniques, hours: lead.hours, custom: Object.values(entry.platforms).some((one) => one.origin === 'custom') });
          hunts.set(hunt.id, entry);
        } catch (error) {
          problems.push({ file: shown, error: String(error.message).slice(0, 200) });
        }
      }
    }
  }
  return { hunts, problems };
}

/** Calls onChange (debounced) when a file under the folders changes. Returns a close function. */
export function watchHuntDirs(dirs, onChange, { debounceMs = 300 } = {}) {
  let timer = null;
  const watchers = [];
  for (const dir of dirs) {
    try {
      const watcher = watch(dir, { recursive: true }, () => { clearTimeout(timer); timer = setTimeout(onChange, debounceMs); timer.unref?.(); });
      watcher.unref?.(); // never keeps the gateway (or a test) alive
      watchers.push(watcher);
    } catch { /* folder absent */ }
  }
  return () => { clearTimeout(timer); watchers.forEach((watcher) => watcher.close()); };
}

// ---- Rendering a query ------------------------------------------------------------------------

const splunkQuote = (value) => `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
const shortUser = (value) => String(value).split('\\').pop();

/** The SPL of a Splunk hunt file with its tokens replaced (values always escaped and quoted). */
export function renderSplunk(hunt, value, bases = {}) {
  return hunt.spl.replace(TOKEN, (_, name, mod) => {
    if (name === 'base') {
      if (!bases[mod]) fail(`SIEMXR_HUNT_SPLUNK_${mod.toUpperCase()} is not set`);
      return `(${bases[mod]})`;
    }
    if (mod === 'short') return splunkQuote(shortUser(value));
    if (mod === 'endswith') return splunkQuote(`*\\${value}`);
    if (mod === 'contains') return splunkQuote(`*${value}*`);
    return splunkQuote(value);
  });
}

const kqlQuote = (value) => `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r')}"`;

/** The KQL of a Sentinel hunt file with its tokens replaced by escaped string literals. */
export function renderKql(hunt, value) {
  return hunt.kql.replace(TOKEN, (_, name, mod) => kqlQuote(mod === 'short' ? shortUser(value) : value));
}

/** True when a Splunk hunt file can run with these base searches. */
export const splunkReady = (hunt, bases = {}) => [...hunt.spl.matchAll(TOKEN)].every(([, name, mod]) => name !== 'base' || Boolean(bases[mod]));

const WILDCARD_KEYS = new Set(['wildcard', 'prefix']);
const escapeWildcard = (value) => String(value).replace(/[\\*?]/g, '\\$&');
const escapeRegexp = (value) => String(value).replace(/[.?+*|{}[\]()"\\#@&<>~]/g, '\\$&');

/** The search body of a JSON hunt file with its tokens replaced inside string values only. */
export function renderSearch(hunt, value) {
  const fill = (node, ancestors) => {
    if (Array.isArray(node)) return node.map((item) => fill(item, ancestors));
    if (node && typeof node === 'object') return Object.fromEntries(Object.entries(node).map(([key, child]) => [key, fill(child, [...ancestors, key])]));
    if (typeof node !== 'string') return node;
    const escape = ancestors.some((key) => WILDCARD_KEYS.has(key)) ? escapeWildcard : ancestors.includes('regexp') ? escapeRegexp : String;
    return node.replace(TOKEN, (_, name, mod) => escape(mod === 'short' ? shortUser(value) : value));
  };
  return fill(hunt.body, []);
}

// ---- Rows -------------------------------------------------------------------------------------

const dig = (object, dotted) => {
  if (object == null) return undefined;
  if (Object.hasOwn(object, dotted)) return object[dotted];
  return dotted.split('.').reduce((value, key) => (value == null ? value : value[key]), object);
};

/**
 * Aggregation buckets into rows: the first bucket aggregation of a level groups (one row per
 * bucket, its key under the aggregation's name, `count` its documents), metrics (min, max,
 * cardinality...) add their value, and a bucket aggregation marked "meta": { "list": true } adds
 * its keys as a list (like Splunk's values()).
 */
export function flattenAggs(aggregations) {
  const rows = [];
  const isBucketed = (agg) => Array.isArray(agg.buckets) || (agg.buckets && typeof agg.buckets === 'object');
  const walk = (aggs, row) => {
    const entries = Object.entries(aggs || {}).filter(([, agg]) => agg && typeof agg === 'object');
    const bucketed = entries.find(([, agg]) => isBucketed(agg) && !agg.meta?.list);
    const metrics = Object.fromEntries(entries.filter(([, agg]) => 'value' in agg).map(([name, agg]) => [name, agg.value_as_string ?? agg.value]));
    for (const [name, agg] of entries.filter(([, one]) => isBucketed(one) && one.meta?.list)) {
      metrics[name] = (Array.isArray(agg.buckets) ? agg.buckets : []).map((bucket) => bucket.key_as_string ?? bucket.key).filter((key) => !SKIP.has(String(key)));
    }
    if (!bucketed) { rows.push({ ...row, ...metrics }); return; }
    const [name, agg] = bucketed;
    const buckets = Array.isArray(agg.buckets) ? agg.buckets : Object.entries(agg.buckets).map(([key, bucket]) => ({ key, ...bucket }));
    for (const bucket of buckets) {
      const { key, key_as_string: keyText, doc_count: count, ...children } = bucket;
      walk(children, { ...row, ...metrics, [name]: keyText ?? key, count });
    }
  };
  walk(aggregations, {});
  return rows;
}

const SKIP = new Set(['', '-', 'null', 'undefined']);
const baseName = (value) => String(value).split(/[\\/]/).pop();
const isoTime = (value) => {
  if (typeof value === 'number' && value > 1e11) return new Date(value).toISOString();
  if (/^\d{9,10}(\.\d+)?$/.test(String(value))) return new Date(Number(value) * 1000).toISOString(); // Splunk epoch seconds
  const time = Date.parse(String(value ?? '').replace(/ UTC$/, 'Z').replace(/^(\d{4}-\d\d-\d\d) /, '$1T'));
  return Number.isFinite(time) && /^\d{4}-\d\d-\d\d/.test(String(value)) ? new Date(time).toISOString() : value;
};

/** One result row (Splunk row, _source, or aggregation row) as cells keyed by column key. */
export function rowFor(hunt, record) {
  const out = {};
  for (const column of hunt.columns) {
    let value = [].concat(column.field).map((field) => dig(record, field)).find((one) => one !== undefined && one !== null && !SKIP.has(String(one)) && !(Array.isArray(one) && !one.length));
    if (value === undefined) continue;
    if (Array.isArray(value)) value = value.filter((one) => !SKIP.has(String(one))).join(', ');
    if (column.type === 'process' && !String(value).includes(', ')) value = baseName(value);
    if (column.type === 'hash') value = String(value).match(/SHA256=([0-9a-f]{64})/i)?.[1] || value;
    if (/(^|[._])(time|timestamp|last|first|lastseen)$/i.test([].concat(column.field)[0]) || column.key === 'time') value = isoTime(value);
    out[column.key] = value;
  }
  return out;
}
