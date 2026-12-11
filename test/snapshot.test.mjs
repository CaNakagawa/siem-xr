// Exercise the actual same-origin bootstrap with a small DOM fixture and controlled gateway responses.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { bootstrap } from '../apps/xr/src/bootstrap.js';

const markup = await readFile(new URL('../apps/xr/index.html', import.meta.url), 'utf8');

class Element {
  constructor() {
    this.children = [];
    this.events = new Map();
    this.style = { setProperty() {} };
  }
  addEventListener(type, callback) { this.events.set(type, callback); }
  fire(type) { return this.events.get(type)({ preventDefault() {} }); }
  append(...children) { this.children.push(...children); }
  replaceChildren() { this.children = []; }
  getContext() {
    this.drawn = [];
    return { setTransform() {}, measureText: text => ({width:text.length * 7}), fillText: text => this.drawn.push(text) };
  }
  focus() { this.focused = true; }
}

function documentFixture() {
  const elements = new Map();
  for (const [, tag, id] of markup.matchAll(/(<[^>]*\bid="([^"]+)"[^>]*>)/g)) {
    const element = new Element();
    element.hidden = /\bhidden\b/.test(tag);
    element.disabled = /\bdisabled\b/.test(tag);
    elements.set(id, element);
  }
  return { getElementById: (id) => elements.get(id), createElement: () => new Element() };
}

const alert = {
  title: 'Synthetic <b>review</b>', severity: 'high', time: '2026-11-23T09:00:00Z',
  source: 'fixtures', status: 'open', entities: [{ type: 'host', value: 'LAB-01' }],
};
const unauthorized = Object.assign(new Error('not paired'), { status: 401 });

test('SOC snapshot 1: pairing works before any CDN import; failed import shows text-only alert details', async () => {
  const doc = documentFixture();
  let loads = 0;
  let pairedCode;
  await bootstrap({
    doc,
    gateway: {
      async me() { throw unauthorized; },
      async pair(code) { pairedCode = code; },
      async alerts() { return { alerts: [alert] }; },
    },
    async loadRoom() { loads++; throw new Error('CDN unavailable'); },
  });
  assert.equal(loads, 0);
  assert.equal(doc.getElementById('pairing').hidden, false);
  doc.getElementById('pairing-code').value = '1234 5678';
  await doc.getElementById('pairing-form').fire('submit');
  assert.equal(pairedCode, '12345678');
  assert.equal(loads, 1);
  assert.equal(doc.getElementById('pairing-code').value, '');
  assert.equal(doc.getElementById('fallback').hidden, false);
  assert.equal(doc.getElementById('toolbar-status').textContent, 'Read-only snapshot');
  const [canvas] = doc.getElementById('snapshot-alerts').children[0].children;
  assert.ok(canvas.drawn.includes('Synthetic <b>review</b>'));
  assert.ok(canvas.drawn.some(line => line.includes('LAB-01')));
  assert.equal(canvas.textContent, undefined);
});

test('SOC snapshot 2: renderer failure falls back; refresh clears stale data on failure and requires pairing after 401', async () => {
  const doc = documentFixture();
  let response = { alerts: [alert] };
  await bootstrap({
    doc,
    gateway: { async me() {}, async alerts() { if (response instanceof Error) throw response; return response; } },
    async loadRoom() { return { startRoom() { throw new Error('WebGL unavailable'); } }; },
  });
  const refresh = doc.getElementById('refresh-list');
  const list = doc.getElementById('snapshot-alerts');
  assert.equal(list.children.length, 1);
  response = new Error('offline');
  await refresh.fire('click');
  assert.equal(list.children.length, 0);
  assert.equal(doc.getElementById('toolbar-status').textContent, 'Snapshot unavailable');
  response = { alerts: [alert] };
  await refresh.fire('click');
  assert.equal(list.children.length, 1);
  response = unauthorized;
  await refresh.fire('click');
  assert.equal(list.children.length, 0);
  assert.equal(doc.getElementById('toolbar').hidden, true);
  assert.equal(doc.getElementById('fallback').hidden, true);
  assert.equal(doc.getElementById('pairing').hidden, false);
});

test('SOC snapshot 3: sign-out failures remain visible and retryable until gateway logout succeeds', async () => {
  const doc = documentFixture();
  let reloads = 0;
  let reachable = false;
  await bootstrap({
    doc,
    gateway: {
      async me() {}, async alerts() { return { alerts: [] }; },
      async logout() { if (!reachable) throw new Error('offline'); },
    },
    async loadRoom() { throw new Error('unavailable'); },
    reload() { reloads++; },
  });
  const logout = doc.getElementById('logout');
  await logout.fire('click');
  assert.equal(reloads, 0);
  assert.equal(logout.disabled, false);
  assert.equal(doc.getElementById('session-error').hidden, false);
  reachable = true;
  await logout.fire('click');
  assert.equal(reloads, 1);
  assert.equal(doc.getElementById('session-error').hidden, true);
});
