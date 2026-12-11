// One word, one meaning (2026-12-10). "Close" had four: hide a window, close an alert, close a
// case, end an investigation, and a red ✕ Close sat under the CLOSE AS… verdict menu. Now:
// Close… / Close case… change a status; ✕ Hide puts a window away; Cancel leaves a menu;
// Investigate ▶ / Exit Hunt mode are the only words for entering and leaving an investigation.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

const root = new URL('../apps/xr/', import.meta.url);
const sources = [
  ...readdirSync(new URL('src/', root)).filter((f) => f.endsWith('.js')).map((f) => `src/${f}`),
  ...readdirSync(new URL('src/scene/', root)).filter((f) => f.endsWith('.js')).map((f) => `src/scene/${f}`),
  'index.html',
].map((path) => [path, readFileSync(new URL(path, root), 'utf8')]);

test('no window, menu or panel button is labelled Close', () => {
  for (const [path, text] of sources) {
    assert.doesNotMatch(text, /['"`>]✕ Close['"`<]/, `${path}: a window button says ✕ Close (use ✕ Hide, Cancel or what it ends)`);
    assert.doesNotMatch(text, />Close</, `${path}: an HTML button says Close`);
  }
});

test('one pair of words to enter and leave an investigation', () => {
  for (const [path, text] of sources) {
    assert.doesNotMatch(text, /Investigate this alert|End investigation/, `${path}: old investigation wording`);
  }
});

test('decision buttons say what they do', () => {
  const html = sources.find(([path]) => path === 'index.html')[1];
  assert.doesNotMatch(html, /id="verdict-save">Confirm</, 'the verdict dialog button says Confirm');
});
