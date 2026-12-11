// Default room layout (0.9.3): the analyst saves the current arrangement of windows and graph as
// the default; Reset brings it back, and a headset without a layout of its own starts from it.
// Kept in data/layout-default.json (owner-only), shared by every paired device, so it survives a
// cleared browser cache or a reinstalled app. Only known windows and well-formed numbers are kept.

import { readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const LAYOUT_WINDOWS = ['graph', 'detail', 'header', 'remote', 'hunt', 'results', 'related', 'ai', 'shell', 'keyboard', 'timeline'];
const MAX_NODES = 500, MAX_HIDDEN = 500, MAX_ADDED = 200;

const finite = (n, limit) => typeof n === 'number' && Number.isFinite(n) && Math.abs(n) <= limit;

function transform(raw) {
  if (!raw || !Array.isArray(raw.p) || !Array.isArray(raw.q) || raw.p.length !== 3 || raw.q.length !== 4) return null;
  if (!raw.p.every((n) => finite(n, 50)) || !raw.q.every((n) => finite(n, 1.01)) || !finite(raw.s, 3) || raw.s < 0.4) return null;
  return { p: raw.p.map(Number), q: raw.q.map(Number), s: Number(raw.s) };
}

/** A clean copy of a layout from a device, or null when nothing usable is in it. */
export function sanitizeLayout(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  for (const name of LAYOUT_WINDOWS) { const t = transform(raw[name]); if (t) out[name] = t; }
  if (!Object.keys(out).length) return null;
  out.pinned = Array.isArray(raw.pinned) ? [...new Set(raw.pinned.filter((name) => out[name]))] : [];
  out.nodes = Array.isArray(raw.nodes)
    ? raw.nodes.filter((e) => Array.isArray(e) && typeof e[0] === 'string' && e[0].length < 300 && Array.isArray(e[1]) && e[1].length === 3 && e[1].every((n) => finite(n, 5))).slice(0, MAX_NODES).map(([id, p]) => [id, p.map(Number)])
    : [];
  const edits = raw.graphEdits && typeof raw.graphEdits === 'object' ? raw.graphEdits : {};
  out.graphEdits = {
    hidden: Array.isArray(edits.hidden) ? edits.hidden.filter((id) => typeof id === 'string' && id.length < 300).slice(0, MAX_HIDDEN) : [],
    added: Array.isArray(edits.added) ? edits.added.filter((e) => typeof e?.type === 'string' && e.type.length < 40 && typeof e?.value === 'string' && e.value.length < 260).slice(0, MAX_ADDED).map(({ type, value }) => ({ type, value })) : [],
  };
  if (typeof raw.graphSort === 'string' && /^[a-z-]{1,40}$/.test(raw.graphSort)) out.graphSort = raw.graphSort;
  return out;
}

export async function openLayouts(dataDir) {
  const file = path.join(dataDir, 'layout-default.json');
  let current = null;
  try { const saved = JSON.parse(await readFile(file, 'utf8')); current = sanitizeLayout(saved.layout) ? saved : null; } catch { /* none saved yet */ }
  return {
    get: () => current,
    async save(layout, device) {
      current = { layout, savedAt: new Date().toISOString(), savedBy: String(device?.name || '').slice(0, 64) };
      const temp = `${file}.${process.pid}.tmp`;
      await writeFile(temp, `${JSON.stringify(current, null, 2)}\n`, { mode: 0o600 });
      await rename(temp, file);
      return current;
    },
    async clear() {
      current = null;
      const temp = `${file}.${process.pid}.tmp`;
      await writeFile(temp, 'null\n', { mode: 0o600 });
      await rename(temp, file);
    },
  };
}
