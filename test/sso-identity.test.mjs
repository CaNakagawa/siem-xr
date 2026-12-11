// SEC-AUTHN-009: an SSO sign-in cannot take another analyst's name (and so their cases) by
// changing an editable claim at the identity provider. Synthetic identities, temporary folders.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { identityFrom } from '../services/gateway/src/oidc.mjs';
import { openState } from '../services/gateway/src/state.mjs';

const settings = { userClaim: 'preferred_username', groupsClaim: 'groups' };

test('the email fallback needs email_verified: true; otherwise the subject is the name', () => {
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test', email_verified: true }, settings).analyst, 'dana@example.test');
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test', email_verified: false }, settings).analyst, 'u-1');
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test' }, settings).analyst, 'u-1', 'no email_verified claim');
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test', email_verified: 'true' }, settings).analyst, 'u-1', 'only the boolean true counts');
  assert.equal(identityFrom({ sub: 'u-1', preferred_username: 'dana', email: 'x@example.test' }, settings).analyst, 'dana', 'the configured claim first');
});

test('email as the configured claim is refused only when the provider says it is not verified', () => {
  const byEmail = { ...settings, userClaim: 'email' };
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test' }, byEmail).analyst, 'dana@example.test', 'providers that send no email_verified');
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test', email_verified: true }, byEmail).analyst, 'dana@example.test');
  assert.equal(identityFrom({ sub: 'u-1', email: 'dana@example.test', email_verified: false }, byEmail).analyst, 'u-1');
});

test('a token without a subject is refused', () => {
  assert.throws(() => identityFrom({ preferred_username: 'dana' }, settings), /no sub claim/);
  assert.throws(() => identityFrom({ sub: '', preferred_username: 'dana' }, settings), /no sub claim/);
});

test('a name stays with the first account that signed in with it, across restarts', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-sso-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dana = { analyst: 'dana', role: 'analyst', subject: 'https://idp.example.test\nu-1' };
  const other = { analyst: 'dana', role: 'analyst', subject: 'https://idp.example.test\nu-2' };

  let store = await openState(dir);
  await store.createSsoSession(dana, 1, '127.0.0.1');
  await store.createSsoSession(dana, 1, '127.0.0.1'); // the same account again
  await assert.rejects(store.createSsoSession(other, 1, '127.0.0.1'), (error) => error.statusCode === 403 && /already belongs to another account/.test(error.message));
  await store.createSsoSession({ ...other, analyst: 'erin' }, 1, '127.0.0.1');

  const saved = await readFile(path.join(dir, 'state.json'), 'utf8');
  assert.ok(!saved.includes('u-1') && !saved.includes('u-2'), 'only digests of the accounts are kept');
  store.close?.();

  store = await openState(dir);
  await assert.rejects(store.createSsoSession(other, 1, '127.0.0.1'), /already belongs/, 'the binding survives a restart');
  await store.createSsoSession(dana, 1, '127.0.0.1');
  store.close?.();
});

test('a name such as __proto__ is bound like any other', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-sso-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = await openState(dir);
  await store.createSsoSession({ analyst: '__proto__', role: 'analyst', subject: 'i\na' }, 1, '127.0.0.1');
  await assert.rejects(store.createSsoSession({ analyst: '__proto__', role: 'analyst', subject: 'i\nb' }, 1, '127.0.0.1'), /already belongs/);
  store.close?.();
});
