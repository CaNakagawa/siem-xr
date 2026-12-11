// Single sign-on (oidc.mjs, 0.9.7) against a mock OpenID Connect provider on loopback, and the
// enterprise profile that requires it. Synthetic keys and identities only.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { verifyIdToken, identityFrom } from '../services/gateway/src/oidc.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { isSplunkDefaultCa } from '../packages/connectors/splunk.mjs';
import { request } from '../packages/connectors/lib/http.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'o'.repeat(40);
const b64 = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
const rsa = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
function jwt(claims, privateKey, kid = 'k1', alg = 'RS256') {
  const head = b64({ alg, kid, typ: 'JWT' });
  const body = b64(claims);
  const signature = alg === 'ES256'
    ? sign('sha256', Buffer.from(`${head}.${body}`), { key: privateKey, dsaEncoding: 'ieee-p1363' })
    : sign('sha256', Buffer.from(`${head}.${body}`), privateKey);
  return `${head}.${body}.${signature.toString('base64url')}`;
}

/** A minimal OIDC provider: discovery, JWKS, and a token endpoint for codes the test registers. */
async function mockProvider(t) {
  const { publicKey, privateKey } = rsa();
  const codes = new Map();
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const send = (status, data) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(data)); };
      if (req.url === '/.well-known/openid-configuration') return send(200, { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` });
      if (req.url === '/jwks') return send(200, { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig', alg: 'RS256' }] });
      if (req.url === '/token' && req.method === 'POST') {
        const form = new URLSearchParams(body);
        seen.push({ form, auth: req.headers.authorization });
        const entry = codes.get(form.get('code'));
        codes.delete(form.get('code'));
        if (!entry) return send(400, { error: 'invalid_grant' });
        if (createHash('sha256').update(form.get('code_verifier') || '').digest('base64url') !== entry.challenge) return send(400, { error: 'invalid_grant', error_description: 'PKCE' });
        return send(200, { id_token: jwt(entry.claims, entry.key || privateKey), token_type: 'Bearer' });
      }
      return send(404, {});
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const issuer = `http://127.0.0.1:${server.address().port}`;
  return { issuer, codes, seen, privateKey };
}

async function start(t, env) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-sso-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...env });
  const gateway = await createGateway(config, { connectors: [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') })], log: { warn() {}, error() {} } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  return { base: `http://127.0.0.1:${port}`, dataDir };
}

test('SSO: code flow with PKCE, state cookie and nonce gives a session for the person', async (t) => {
  const idp = await mockProvider(t);
  const { base, dataDir } = await start(t, {
    SIEMXR_OIDC_ISSUER: idp.issuer, SIEMXR_OIDC_CLIENT_ID: 'siem-xr', SIEMXR_OIDC_CLIENT_SECRET: 'test-client-secret',
    SIEMXR_OIDC_REDIRECT: 'http://127.0.0.1:1/api/oidc/callback', SIEMXR_OIDC_ALLOWED_GROUP: 'soc', SIEMXR_OIDC_LEAD_GROUP: 'soc-leads',
  });
  assert.equal((await (await fetch(`${base}/api/health`)).json()).sso, true);

  const login = async () => {
    const response = await fetch(`${base}/api/oidc/login`, { redirect: 'manual' });
    assert.equal(response.status, 302);
    const target = new URL(response.headers.get('location'));
    assert.equal(target.origin + target.pathname, `${idp.issuer}/authorize`);
    assert.equal(target.searchParams.get('code_challenge_method'), 'S256');
    assert.match(response.headers.get('set-cookie'), /^siemxr_oidc=[\w-]+; HttpOnly; Secure; SameSite=Lax; Path=\/api\/oidc/);
    return { state: target.searchParams.get('state'), nonce: target.searchParams.get('nonce'), challenge: target.searchParams.get('code_challenge'), cookie: response.headers.get('set-cookie').split(';')[0] };
  };
  const claims = (nonce, extra = {}) => ({ iss: idp.issuer, aud: 'siem-xr', sub: 'u-123', preferred_username: 'dana', groups: ['soc', 'soc-leads'], nonce, exp: Math.floor(Date.now() / 1000) + 300, iat: Math.floor(Date.now() / 1000), ...extra });
  const callback = (flow, code, cookie = flow.cookie) => fetch(`${base}/api/oidc/callback?${new URLSearchParams({ code, state: flow.state })}`, { headers: { cookie }, redirect: 'manual' });

  const flow = await login();
  idp.codes.set('c1', { challenge: flow.challenge, claims: claims(flow.nonce) });
  const done = await callback(flow, 'c1');
  assert.equal(done.status, 200);
  assert.match(await done.text(), /http-equiv="refresh" content="0;url=\/"/);
  const session = done.headers.getSetCookie().find((c) => c.startsWith('siemxr_session=')).split(';')[0];
  assert.equal(idp.seen[0].auth, `Basic ${Buffer.from('siem-xr:test-client-secret').toString('base64')}`);
  const me = await (await fetch(`${base}/api/me`, { headers: { cookie: session } })).json();
  assert.equal(me.device.analyst, 'dana');
  assert.equal(me.device.role, 'lead');
  assert.equal((await fetch(`${base}/api/desktop`, { headers: { cookie: session } }).then((r) => r.json())).allowed, false, 'SSO never grants host access');

  // The same state cannot be used twice, and a callback without the browser's cookie is refused.
  idp.codes.set('c2', { challenge: flow.challenge, claims: claims(flow.nonce) });
  assert.equal((await callback(flow, 'c2')).status, 401);
  const other = await login();
  idp.codes.set('c3', { challenge: other.challenge, claims: claims(other.nonce) });
  assert.equal((await callback(other, 'c3', 'siemxr_oidc=someone-else')).status, 401);
  // Outside the allowed group: refused. Wrong nonce: refused. Signed by another key: refused.
  const outsider = await login();
  idp.codes.set('c4', { challenge: outsider.challenge, claims: claims(outsider.nonce, { groups: ['finance'] }) });
  assert.equal((await callback(outsider, 'c4')).status, 403);
  const replay = await login();
  idp.codes.set('c5', { challenge: replay.challenge, claims: claims('another-nonce') });
  assert.equal((await callback(replay, 'c5')).status, 401);
  const forged = await login();
  idp.codes.set('c6', { challenge: forged.challenge, claims: claims(forged.nonce), key: rsa().privateKey });
  assert.equal((await callback(forged, 'c6')).status, 401);

  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  assert.match(audit, /"sso_signed_in".*"analyst":"dana","role":"lead"/);
  assert.match(audit, /"sso_failed"/);
  assert.doesNotMatch(audit, /u-123|test-client-secret/, 'subject digested, secret never logged');
});

test('ID token checks: signature, issuer, audience, expiry, nonce, algorithm', () => {
  const { publicKey, privateKey } = rsa();
  const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1' }] };
  const now = Math.floor(Date.now() / 1000);
  const base = { iss: 'https://idp.example.test', aud: 'siem-xr', sub: 's', nonce: 'n', exp: now + 60 };
  const opts = { issuer: 'https://idp.example.test', audience: 'siem-xr', nonce: 'n' };
  assert.equal(verifyIdToken(jwt(base, privateKey), jwks, opts).sub, 's');
  assert.throws(() => verifyIdToken(jwt({ ...base, iss: 'https://evil.example.test' }, privateKey), jwks, opts), /issuer/);
  assert.throws(() => verifyIdToken(jwt({ ...base, aud: 'other' }, privateKey), jwks, opts), /another client/);
  assert.throws(() => verifyIdToken(jwt({ ...base, exp: now - 3600 }, privateKey), jwks, opts), /expired/);
  assert.throws(() => verifyIdToken(jwt({ ...base, nonce: 'x' }, privateKey), jwks, opts), /does not match/);
  assert.throws(() => verifyIdToken(`${b64({ alg: 'none' })}.${b64(base)}.`, jwks, opts), /not accepted/);
  assert.throws(() => verifyIdToken(`${b64({ alg: 'HS256', kid: 'k1' })}.${b64(base)}.x`, jwks, opts), /not accepted/);
  const tampered = jwt(base, privateKey).split('.');
  tampered[1] = b64({ ...base, sub: 'admin' });
  assert.throws(() => verifyIdToken(tampered.join('.'), jwks, opts), /signature/);
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.equal(verifyIdToken(jwt(base, ec.privateKey, 'e1', 'ES256'), { keys: [{ ...ec.publicKey.export({ format: 'jwk' }), kid: 'e1' }] }, opts).sub, 's');
  assert.throws(() => identityFrom({ sub: 's', preferred_username: '<x>' }, { userClaim: 'preferred_username', groupsClaim: 'groups' }), /cannot use/);
  assert.equal(identityFrom({ sub: 's', email: 'a@example.test', groups: [] }, { userClaim: 'preferred_username', groupsClaim: 'groups', leadGroup: 'l' }).role, 'analyst');
});

test('enterprise profile requires SSO and turns pairing codes off', async (t) => {
  const idp = await mockProvider(t);
  const sso = { SIEMXR_OIDC_ISSUER: idp.issuer, SIEMXR_OIDC_CLIENT_ID: 'siem-xr', SIEMXR_OIDC_REDIRECT: 'https://gw.example.test/api/oidc/callback' };
  const enterprise = { SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_ENTERPRISE: 'true', SPLUNK_URL: 'https://splunk.example.test:8089', SPLUNK_TOKEN: 't' };
  assert.throws(() => loadConfig(enterprise), /single sign-on is required/);
  assert.throws(() => loadConfig({ ...enterprise, ...sso, SIEMXR_CODE_PAIRING: 'true' }), /pairing codes must stay off/);
  assert.equal(loadConfig({ ...enterprise, ...sso }).codePairing, false);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_OIDC_ISSUER: idp.issuer, SIEMXR_OIDC_CLIENT_ID: 'x', SIEMXR_OIDC_REDIRECT: 'https://gw.example.test/elsewhere' }), /\/api\/oidc\/callback/);
  const { base } = await start(t, { ...sso, SIEMXR_CODE_PAIRING: 'false' });
  const pair = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code: '12345678' }) });
  assert.equal(pair.status, 403);
  const issued = await fetch(`${base}/api/admin/pairings`, { method: 'POST', headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' }, body: JSON.stringify({ name: 'q' }) });
  assert.equal(issued.status, 403);
  assert.equal((await (await fetch(`${base}/api/health`)).json()).codePairing, false);
});

test('SEC-TLS-008: a certificate from scripts/splunk-cert.sh verifies and is not the default CA', { skip: process.platform !== 'linux' }, async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-cert-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  execFileSync('bash', [path.join(ROOT, 'scripts/splunk-cert.sh'), 'localhost', '127.0.0.1'], { env: { ...process.env, SIEMXR_CERT_DIR: dir }, stdio: 'ignore' });
  const pem = await readFile(path.join(dir, 'splunk-localhost.pem'), 'utf8');
  const ca = await readFile(path.join(dir, 'siemxr-ca.pem'));
  assert.equal(isSplunkDefaultCa(ca, ''), false);
  const server = https.createServer({ cert: pem, key: pem }, (req, res) => res.end('{"ok":true}'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const reply = await request(`https://localhost:${server.address().port}/`, { ca });
  assert.equal(JSON.parse(reply.body).ok, true);
  await assert.rejects(request(`https://localhost:${server.address().port}/`, {}), 'without the private CA, TLS fails');
});
