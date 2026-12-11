import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkBuild, resolveThree } from '../scripts/preview/inputs.mjs';
import { VERSION } from '../services/gateway/src/server.mjs';

test('offline resolver checks each supported source and never falls back from an invalid explicit pin', async t => {
  const root = await mkdtemp(join(tmpdir(), 'preview-resolve-'));
  t.after(() => rm(root, {recursive:true, force:true}));
  const bytes = Buffer.from('synthetic dependency bytes');
  const expected = createHash('sha256').update(bytes).digest('hex');
  const options = {root, override:'', expected};
  const vendor = join(root, 'scripts/preview/vendor/three.module.min.js');
  const npm = join(root, 'node_modules/three/build/three.module.min.js');
  await assert.rejects(resolveThree(options), error => error.code === 'PREVIEW_MODULE_MISSING' && error.message.includes(expected) && error.message.includes(vendor));
  for (const path of [npm, vendor]) {
    await mkdir(dirname(path), {recursive:true});
    await writeFile(path, bytes);
    assert.deepEqual(await resolveThree(options), bytes);
  }
  await writeFile(vendor, 'corrupt');
  await assert.rejects(resolveThree(options), /Unexpected SHA-256/);
  assert.deepEqual(await resolveThree({...options, override:npm}), bytes);
  await assert.rejects(resolveThree({...options, override:vendor}), /Unexpected SHA-256/);
  await assert.rejects(resolveThree({...options, override:join(root, 'absent')}), {code:'PREVIEW_MODULE_MISSING'});
});

test('client build marker matches the package and gateway release', async () => {
  for (const path of ['../apps/xr/build.json', '../package.json']) {
    assert.equal(JSON.parse(await readFile(new URL(path, import.meta.url))).version, VERSION);
  }
});

test('QA compares versions actually served and reports both sides of a stale gateway', async () => {
  const base = 'http://127.0.0.1:1234';
  const response = gateway => async url => {
    assert.ok([base+'/build.json', base+'/api/health'].includes(url));
    return Response.json({version:url.endsWith('build.json') ? '0.6.1' : gateway});
  };
  assert.equal(await checkBuild(base, response('0.6.1')), 'client=0.6.1 gateway=0.6.1');
  await assert.rejects(checkBuild(base, response('0.6.0')), /mismatch: client=0.6.1 gateway=0.6.0/);
  await assert.rejects(checkBuild(base, response(null)), /invalid version/);
  await assert.rejects(checkBuild(base, async () => new Response(null,{status:404})), /HTTP 404/);
});
