import { test } from 'node:test';
import assert from 'node:assert/strict';
import { t, setLang } from '../apps/xr/src/i18n.js';
import { CHOICES, DEFAULTS, readPrefs } from '../apps/xr/src/prefs.js';

test('page language: English stays as it is, Portuguese translates labels and sentences with data', () => {
  assert.equal(t('Take it', 'en'), 'Take it');
  assert.equal(t('Take it', 'pt-BR'), 'Assumir');
  assert.equal(t('  Triage   log ', 'pt-BR'), 'Registro de triagem', 'spaces collapse before the lookup');
  // The data in a sentence (alert title, counts) stays; only the words around it change.
  assert.equal(t('Acknowledged: LSASS memory read · Undo reverts it', 'pt-BR'), 'Assumido: LSASS memory read · Desfazer reverte');
  assert.equal(t('12 open alerts · oldest untaken 1 h 35 · fixtures: ok · live', 'pt-BR'), '12 alertas abertos · mais antigo sem dono: 1 h 35 · fixtures: ok · ao vivo');
  assert.equal(t('2026-12-11 05:57 UTC · 38 min ago', 'pt-BR'), '2026-12-11 05:57 UTC · há 38 min');
  assert.equal(t('⚠ 1 other alert', 'pt-BR'), '⚠ 1 outro alerta');
  // An alert title, a host name: no entry, no pattern, unchanged.
  assert.equal(t('Volume shadow copies deleted', 'pt-BR'), 'Volume shadow copies deleted');
  assert.equal(t('WS-FIN-07', 'pt-BR'), 'WS-FIN-07');
  setLang('en');
  assert.equal(t('Take it'), 'Take it', 'the default language is English');
});

test('page language is a saved preference: English by default, Portuguese on request', () => {
  assert.deepEqual(CHOICES.lang, ['en', 'pt-BR']);
  assert.equal(DEFAULTS.lang, 'en');
  const store = new Map([['siemxr.lang', 'pt-BR']]);
  assert.equal(readPrefs({ getItem: (key) => store.get(key) ?? null }).lang, 'pt-BR');
  store.set('siemxr.lang', 'fr');
  assert.equal(readPrefs({ getItem: (key) => store.get(key) ?? null }).lang, 'en', 'an unknown language falls back to English');
});
