// Playbooks: the step-by-step guide for one kind of investigation, written beforehand and valid
// for every SIEM. One YAML file per playbook, named after its id (playbooks/<id>.yaml); the id is
// usually the same as the hunt it goes with (soc.failed-logons). They live in their own folder
// because the Elastic hunt files already use .json next to the .spl and .kql files.
//
// Steps (exactly one of these keys each):
//   hunt:   run a hunt in the case (pivot hunts take the indicator type from `indicator` or the hunt)
//   ask:    a decision; `options` (2 to 6) each name the step that follows
//   action: a manual task the analyst confirms; SIEM XR never runs it
//   note:   the analyst writes a note into the case (`conclusion: true` makes it a conclusion)
// `next` names the following step (default: the next one in the list; "end" finishes).
//
// Checked at load: ids, unknown hunts, missing steps, unreachable steps and cycles. A playbook
// with a problem is left out and the problem is listed (GET /api/playbooks), like hunt files.
//
// Where they come from: the content repository copy (data/content/playbooks, see content.mjs)
// first, then the local folder (playbooks/ or SIEMXR_PLAYBOOKS_DIR), which wins on the same id.

import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { parseYaml } from './yaml.mjs';

export const PLAYBOOK_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const STEP_ID = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const TECHNIQUE = /^T\d{4}(\.\d{3})?$/;
const TYPES = ['user', 'host', 'ip', 'process', 'file', 'hash', 'domain'];
const KINDS = ['hunt', 'ask', 'action', 'note'];
export const PLAYBOOK_LIMITS = { files: 300, bytes: 64 * 1024, steps: 40, options: 6, text: 600, title: 120, triggers: 20 };
const STEP_KEYS = new Set(['id', 'title', 'help', 'next', 'hunt', 'indicator', 'ask', 'options', 'action', 'note', 'conclusion']);
const TOP_KEYS = new Set(['id', 'title', 'version', 'description', 'author', 'triggers', 'steps']);

const text = (value, max, where) => {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') throw new Error(`${where} must be text`);
  return String(value).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '').trim().slice(0, max);
};
const list = (value, where) => {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value)) throw new Error(`${where} must be a list`);
  if (value.length > PLAYBOOK_LIMITS.triggers) throw new Error(`${where}: at most ${PLAYBOOK_LIMITS.triggers} entries`);
  return value.map((one) => text(one, PLAYBOOK_LIMITS.title, where)).filter(Boolean);
};

/**
 * Check a parsed playbook and return its normalized form. `knownHunts` (id -> { kind, types })
 * lets the check refuse hunts the gateway does not have; without it hunt ids are only checked
 * for form. Throws an Error that says what to fix.
 */
export function validatePlaybook(doc, { knownHunts } = {}) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('a playbook is a mapping (id, title, steps)');
  for (const key of Object.keys(doc)) if (!TOP_KEYS.has(key)) throw new Error(`unknown key "${key}" (allowed: ${[...TOP_KEYS].join(', ')})`);
  const id = text(doc.id, 64, 'id');
  if (!PLAYBOOK_ID.test(id)) throw new Error('id: lower-case letters, digits, dots, dashes and underscores (up to 64), e.g. soc.failed-logons');
  const title = text(doc.title, PLAYBOOK_LIMITS.title, 'title');
  if (!title) throw new Error('title is required');
  const triggers = doc.triggers ?? {};
  if (typeof triggers !== 'object' || Array.isArray(triggers)) throw new Error('triggers is a mapping (rules, techniques, hunts)');
  for (const key of Object.keys(triggers)) if (!['rules', 'techniques', 'hunts'].includes(key)) throw new Error(`triggers: unknown key "${key}"`);
  const techniques = list(triggers.techniques, 'triggers.techniques').map((one) => one.toUpperCase());
  const badTechnique = techniques.find((one) => !TECHNIQUE.test(one));
  if (badTechnique) throw new Error(`triggers.techniques: "${badTechnique}" is not an ATT&CK technique id (T1110, T1059.001)`);

  if (!Array.isArray(doc.steps) || !doc.steps.length) throw new Error('steps: a list with at least one step');
  if (doc.steps.length > PLAYBOOK_LIMITS.steps) throw new Error(`steps: at most ${PLAYBOOK_LIMITS.steps}`);
  const ids = new Set();
  const steps = doc.steps.map((raw, index) => {
    const where = `step ${index + 1}`;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${where}: a step is a mapping`);
    for (const key of Object.keys(raw)) if (!STEP_KEYS.has(key)) throw new Error(`${where}: unknown key "${key}"`);
    const stepId = text(raw.id, 40, `${where} id`);
    if (!STEP_ID.test(stepId)) throw new Error(`${where}: id is required (lower-case letters, digits, dashes, underscores; up to 40)`);
    if (ids.has(stepId)) throw new Error(`${where}: id "${stepId}" is used twice`);
    ids.add(stepId);
    const kinds = KINDS.filter((kind) => raw[kind] !== undefined && raw[kind] !== null);
    if (kinds.length !== 1) throw new Error(`step "${stepId}": give exactly one of ${KINDS.join(', ')}`);
    const kind = kinds[0];
    const step = { id: stepId, kind, title: '', text: '', next: null };
    if (raw.help !== undefined) step.help = text(raw.help, PLAYBOOK_LIMITS.text, `step "${stepId}" help`);
    if (kind === 'hunt') {
      const hunt = text(raw.hunt, 64, `step "${stepId}" hunt`);
      if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(hunt)) throw new Error(`step "${stepId}": hunt must be a hunt id, e.g. user.logons`);
      const known = knownHunts?.get(hunt);
      if (knownHunts && !known) throw new Error(`step "${stepId}": unknown hunt "${hunt}"`);
      step.hunt = hunt;
      const indicator = raw.indicator === undefined ? '' : text(raw.indicator, 20, `step "${stepId}" indicator`);
      if (indicator && !TYPES.includes(indicator)) throw new Error(`step "${stepId}": indicator is one of ${TYPES.join(', ')}`);
      if (known?.kind === 'pivot') {
        if (indicator && !known.types.includes(indicator)) throw new Error(`step "${stepId}": hunt "${hunt}" takes ${known.types.join(' or ')}, not ${indicator}`);
        step.indicator = indicator || known.types[0];
      } else if (known) {
        if (indicator) throw new Error(`step "${stepId}": hunt "${hunt}" needs no indicator`);
      } else if (indicator) step.indicator = indicator;
      step.title = text(raw.title, PLAYBOOK_LIMITS.title, `step "${stepId}" title`) || `Run ${known?.label || hunt}`;
    } else if (kind === 'ask') {
      step.text = text(raw.ask, PLAYBOOK_LIMITS.text, `step "${stepId}" ask`);
      if (!step.text) throw new Error(`step "${stepId}": ask needs the question`);
      if (raw.next !== undefined) throw new Error(`step "${stepId}": an ask step takes next from its options`);
      if (!Array.isArray(raw.options) || raw.options.length < 2 || raw.options.length > PLAYBOOK_LIMITS.options) throw new Error(`step "${stepId}": options is a list of 2 to ${PLAYBOOK_LIMITS.options}`);
      step.options = raw.options.map((option, n) => {
        if (!option || typeof option !== 'object' || Array.isArray(option)) throw new Error(`step "${stepId}" option ${n + 1}: { label, next }`);
        for (const key of Object.keys(option)) if (!['label', 'next'].includes(key)) throw new Error(`step "${stepId}" option ${n + 1}: unknown key "${key}"`);
        const label = text(option.label, 60, `step "${stepId}" option ${n + 1} label`);
        const next = text(option.next, 40, `step "${stepId}" option ${n + 1} next`);
        if (!label || !next) throw new Error(`step "${stepId}" option ${n + 1}: label and next are required`);
        return { label, next };
      });
      step.title = text(raw.title, PLAYBOOK_LIMITS.title, `step "${stepId}" title`) || step.text.slice(0, 80);
    } else {
      step.text = text(raw[kind], PLAYBOOK_LIMITS.text, `step "${stepId}" ${kind}`);
      if (!step.text) throw new Error(`step "${stepId}": ${kind} needs its text`);
      step.title = text(raw.title, PLAYBOOK_LIMITS.title, `step "${stepId}" title`) || step.text.slice(0, 80);
      if (kind === 'note' && raw.conclusion === true) step.conclusion = true;
    }
    if (raw.conclusion !== undefined && kind !== 'note') throw new Error(`step "${stepId}": conclusion is only for note steps`);
    if (kind !== 'ask') step.next = raw.next === undefined || raw.next === null ? null : text(raw.next, 40, `step "${stepId}" next`);
    return step;
  });
  // Default next: the following step, or the end.
  steps.forEach((step, index) => { if (step.kind !== 'ask' && !step.next) step.next = steps[index + 1]?.id || 'end'; });
  const targets = (step) => (step.kind === 'ask' ? step.options.map((option) => option.next) : [step.next]);
  for (const step of steps) for (const target of targets(step)) if (target !== 'end' && !ids.has(target)) throw new Error(`step "${step.id}": next step "${target}" does not exist`);
  // Every step reachable from the first; no cycles (an investigation always moves forward).
  const byId = new Map(steps.map((step) => [step.id, step]));
  const state = new Map();
  const visit = (stepId, trail) => {
    if (stepId === 'end') return;
    if (state.get(stepId) === 'open') throw new Error(`steps loop back: ${[...trail, stepId].join(' → ')}`);
    if (state.get(stepId) === 'done') return;
    state.set(stepId, 'open');
    for (const target of targets(byId.get(stepId))) visit(target, [...trail, stepId]);
    state.set(stepId, 'done');
  };
  visit(steps[0].id, []);
  const unreachable = steps.filter((step) => !state.has(step.id)).map((step) => step.id);
  if (unreachable.length) throw new Error(`no path reaches step(s) ${unreachable.join(', ')}`);

  const huntTriggers = list(triggers.hunts, 'triggers.hunts');
  return {
    id, title,
    version: doc.version === undefined || doc.version === null ? '' : text(doc.version, 20, 'version'),
    description: text(doc.description, 1000, 'description'),
    author: text(doc.author, 80, 'author'),
    triggers: { rules: list(triggers.rules, 'triggers.rules'), techniques, hunts: huntTriggers },
    steps,
  };
}

/** Read one playbook file. Returns the normalized playbook with file, origin and sha256. */
export function readPlaybookFile(file, origin, options = {}) {
  const info = statSync(file);
  if (info.size > PLAYBOOK_LIMITS.bytes) throw new Error(`larger than ${PLAYBOOK_LIMITS.bytes} bytes`);
  const source = readFileSync(file, 'utf8');
  const playbook = validatePlaybook(parseYaml(source, { maxBytes: PLAYBOOK_LIMITS.bytes }), options);
  const base = path.basename(file).replace(/\.ya?ml$/, '');
  if (base !== playbook.id) throw new Error(`the file name must be the id: ${playbook.id}.yaml`);
  return { ...playbook, file: path.basename(file), origin, sha256: createHash('sha256').update(source).digest('hex') };
}

/**
 * Load the playbooks of `dirs` ([{ dir, origin }], later folders win on the same id).
 * Returns { playbooks: Map(id -> playbook), problems: [{ file, origin, error }] }.
 */
export function loadPlaybooks(dirs, options = {}) {
  const playbooks = new Map();
  const problems = [];
  for (const { dir, origin } of dirs) {
    let names = [];
    try { names = readdirSync(dir).filter((name) => /\.ya?ml$/.test(name) && !name.startsWith('.')).sort(); } catch { continue; }
    if (names.length > PLAYBOOK_LIMITS.files) { problems.push({ file: dir, origin, error: `more than ${PLAYBOOK_LIMITS.files} files; only the first are read` }); names = names.slice(0, PLAYBOOK_LIMITS.files); }
    for (const name of names) {
      try {
        const playbook = readPlaybookFile(path.join(dir, name), origin, options);
        const before = playbooks.get(playbook.id);
        playbooks.set(playbook.id, before ? { ...playbook, overrides: before.origin } : playbook);
      } catch (error) { problems.push({ file: name, origin, error: String(error.message).slice(0, 300) }); }
    }
  }
  return { playbooks, problems };
}

/** What the headset lists: no steps. */
export const playbookSummary = (playbook) => ({
  id: playbook.id, title: playbook.title, version: playbook.version, description: playbook.description, origin: playbook.origin,
  steps: playbook.steps.length, triggers: playbook.triggers, ...(playbook.overrides ? { overrides: playbook.overrides } : {}),
});

/**
 * Playbooks for an alert, best first (at most 3): the one its rule names (alert.playbook), then
 * those whose triggers match the rule or title (text contained, case ignored) or a technique
 * (a sub-technique matches its parent). Each: { id, title, reason }.
 */
export function suggestPlaybooks(alert, playbooks) {
  if (!alert) return [];
  const out = [];
  if (alert.playbook && playbooks.has(alert.playbook)) {
    const named = playbooks.get(alert.playbook);
    out.push({ id: named.id, title: named.title, reason: 'named by the rule', score: 100 });
  }
  const haystack = `${alert.rule || ''} ${alert.title || ''}`.toLowerCase();
  const techniques = (alert.techniques || []).map((one) => String(one).toUpperCase());
  for (const playbook of playbooks.values()) {
    if (out.some((one) => one.id === playbook.id)) continue;
    const reasons = [];
    let score = 0;
    const rule = playbook.triggers.rules.find((one) => haystack.includes(one.toLowerCase()));
    if (rule) { score += 3; reasons.push(`rule matches "${rule}"`); }
    const technique = playbook.triggers.techniques.find((one) => techniques.some((t) => t === one || t.startsWith(`${one}.`) || one.startsWith(`${t}.`)));
    if (technique) { score += 2; reasons.push(`technique ${technique}`); }
    if (score) out.push({ id: playbook.id, title: playbook.title, reason: reasons.join(', '), score });
  }
  return out.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title)).slice(0, 3).map(({ score, ...rest }) => rest);
}

/** The step that follows `step` for `outcome` ({ option } for ask steps). */
export function nextStep(step, outcome = {}) {
  if (step.kind === 'ask') {
    const option = step.options[Number(outcome.option)];
    if (!option) throw Object.assign(new Error('Choose one of the options.'), { statusCode: 400, code: 'invalid_option' });
    return { next: option.next, label: option.label };
  }
  return { next: step.next };
}
