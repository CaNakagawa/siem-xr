// three.js is vendored: the app imports the local file, its SHA-256 is the pinned one, and the
// gateway's Content-Security-Policy no longer allows any CDN.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { threeHash } from '../scripts/preview/inputs.mjs';

test('three.js is the pinned 0.170.0 build, loaded same-origin', async () => {
  const bytes = await readFile(new URL('../apps/xr/vendor/three.module.min.js', import.meta.url));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), threeHash);
  const entry = await readFile(new URL('../apps/xr/src/three.js', import.meta.url), 'utf8');
  assert.match(entry, /from '\.\.\/vendor\/three\.module\.min\.js'/);
  assert.doesNotMatch(entry, /https?:/);
  const server = await readFile(new URL('../services/gateway/src/server.mjs', import.meta.url), 'utf8');
  assert.match(server, /"script-src 'self'"/);
  assert.doesNotMatch(server, /cdn\.jsdelivr\.net/);
});
