// Gateway side of the desktop app (docs/DESKTOP_CONTROL.md):
// source freshness and error classes, the settings file, and the per-provider reputation opt-in.

import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig, loadEnvironment } from '../services/gateway/src/config.mjs';
import { applySettings, readSettings, writeSettings, SETTINGS_KEYS } from '../services/gateway/src/settings.mjs';
import { classifySourceError, cleanSourceError, newestAlertTime, sourceState } from '../services/gateway/src/source-status.mjs';
import { SECRET_NAMES } from '../services/gateway/src/secrets.mjs';
import { UpstreamError } from '../packages/connectors/lib/http.mjs';
import { makeAlert } from '../packages/schema/index.mjs';

const ADMIN = 'd'.repeat(40);
const tmp = async (t) => { const dir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-desk-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; };

test('classifySourceError sorts connector failures', () => {
  const coded = (code, message = code) => Object.assign(new Error(message), { code });
  assert.equal(classifySourceError(new UpstreamError('splunk:8089/x: HTTP 401 Unauthorized', 401)), 'auth');
  assert.equal(classifySourceError(new UpstreamError('HTTP 403', 403)), 'permission');
  assert.equal(classifySourceError(coded('ECONNREFUSED')), 'unreachable');
  assert.equal(classifySourceError(coded('ENOTFOUND')), 'unreachable');
  assert.equal(classifySourceError(coded('UNABLE_TO_VERIFY_LEAF_SIGNATURE')), 'tls');
  assert.equal(classifySourceError(coded('ERR_TLS_CERT_ALTNAME_INVALID', "Hostname/IP does not match certificate's altnames")), 'tls');
  assert.equal(classifySourceError(new UpstreamError('host: no answer within 30000 ms')), 'timeout');
  assert.equal(classifySourceError(new Error('Sentinel sign-in failed (HTTP 400): invalid_client. Check SENTINEL_TENANT_ID')), 'auth');
  assert.equal(classifySourceError(new Error('ELASTIC_API_KEY is required')), 'config');
  assert.equal(classifySourceError(new Error('SPLUNK_URL: plain HTTP is only allowed to loopback; use https://')), 'config');
  assert.equal(classifySourceError(new UpstreamError('HTTP 500 search failed', 500)), 'query');
});

test('cleanSourceError drops query strings and credential-looking pairs', () => {
  const text = cleanSourceError('splunk:8089/services/search?search=index%3Dsecret&output_mode=json: HTTP 400 token=abc123 password: hunter2');
  assert.ok(!/index%3Dsecret|abc123|hunter2/.test(text), text);
  assert.match(text, /\?…/);
  assert.ok(cleanSourceError('x'.repeat(500)).length <= 300);
});

test('newestAlertTime and sourceState tell "receiving" from "connected, nothing recent"', () => {
  const now = Date.parse('2026-12-09T12:00:00Z');
  assert.equal(newestAlertTime([{ time: '2026-12-09T10:00:00Z' }, { time: '2026-12-09T11:30:00Z' }, { time: 'bad' }]), '2026-12-09T11:30:00.000Z');
  assert.equal(newestAlertTime([]), null);
  assert.equal(sourceState({ ok: null }), 'not_run');
  assert.equal(sourceState({ ok: false }), 'error');
  assert.equal(sourceState({ ok: true, newestAt: '2026-12-09T11:30:00Z' }, { lookbackMinutes: 60, now }), 'receiving');
  assert.equal(sourceState({ ok: true, newestAt: '2026-12-09T09:00:00Z' }, { lookbackMinutes: 60, now }), 'connected_no_recent_data');
  assert.equal(sourceState({ ok: true, newestAt: null }, { now }), 'connected_no_recent_data');
});

test('the gateway records newestAt, lastSuccessAt and errorClass per source', async (t) => {
  const dataDir = await tmp(t);
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir });
  const time = new Date(Date.now() - 5 * 60_000).toISOString();
  const fresh = { name: 'fresh', describe: () => ({ name: 'fresh', kind: 'test' }), fetchAlerts: async () => [makeAlert({ source: 'fresh', sourceRef: 'a1', title: 'T', severity: 'high', time })] };
  const empty = { name: 'empty', describe: () => ({ name: 'empty', kind: 'test' }), fetchAlerts: async () => [] };
  const denied = { name: 'denied', describe: () => ({ name: 'denied', kind: 'test' }), fetchAlerts: async () => { throw new UpstreamError('siem:9200/_search?q=user%3Dalice: HTTP 401 nope', 401); } };
  const gateway = await createGateway(config, { connectors: [fresh, empty, denied], log: { warn() {}, error() {} } });
  t.after(() => gateway.stop());
  await gateway.pollOnce();
  const get = (name) => gateway.sources.get(name);
  assert.equal(get('fresh').newestAt, new Date(time).toISOString());
  assert.ok(get('fresh').lastSuccessAt);
  assert.equal(sourceState(get('fresh'), { lookbackMinutes: config.lookbackMinutes }), 'receiving');
  assert.equal(sourceState(get('empty'), { lookbackMinutes: config.lookbackMinutes }), 'connected_no_recent_data');
  assert.equal(get('denied').errorClass, 'auth');
  assert.ok(!get('denied').lastError.includes('alice'), 'the query string is not kept');
});

test('settings file: owner-only round trip; secrets, unknown keys and multi-line values refused', async (t) => {
  const dir = await tmp(t);
  const file = path.join(dir, 'conf', 'settings.env');
  writeSettings(file, { SPLUNK_URL: 'https://splunk.lab.test:8089', SPLUNK_SEARCH: 'search index="a b" | head 5', ELASTIC_URL: '' });
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal((await stat(path.dirname(file))).mode & 0o777, 0o700);
  assert.deepEqual(readSettings(file), { SPLUNK_URL: 'https://splunk.lab.test:8089', SPLUNK_SEARCH: 'search index="a b" | head 5' });
  assert.throws(() => writeSettings(file, { SPLUNK_PASSWORD: 'x' }), /is a secret/);
  assert.throws(() => writeSettings(file, { NODE_OPTIONS: '--inspect' }), /not a setting/);
  assert.throws(() => writeSettings(file, { SPLUNK_URL: 'https://a\nSPLUNK_PASSWORD=x' }), /one line/);
  assert.ok(!SETTINGS_KEYS.some((key) => SECRET_NAMES.includes(key) || (/PASSWORD|TOKEN|SECRET|_KEY$/.test(key) && key !== 'SIEMXR_TLS_KEY')), 'no secret is a setting (SIEMXR_TLS_KEY is a file path)');
  await writeFile(file, 'SPLUNK_PASSWORD=leaked\n', { mode: 0o600 });
  assert.throws(() => readSettings(file), /is a secret/);
  await writeFile(file, 'SPLUNK_URL=https://x\n');
  await chmod(file, 0o644);
  assert.throws(() => readSettings(file), /other users/);
  assert.deepEqual(readSettings(path.join(dir, 'missing.env')), {});
});

test('the settings file wins over .env values; loadEnvironment reports names, not values', async (t) => {
  const dir = await tmp(t);
  const file = path.join(dir, 'settings.env');
  writeSettings(file, { WAZUH_URL: 'https://wazuh.lab.test:9200' });
  const env = { WAZUH_URL: 'https://old.example:9200', SIEMXR_SETTINGS_FILE: file, SIEMXR_CREDENTIALS_DIR: path.join(dir, 'no-store') };
  assert.equal(applySettings(env).env.WAZUH_URL, 'https://wazuh.lab.test:9200');
  const loaded = loadEnvironment(env);
  assert.equal(loaded.env.WAZUH_URL, 'https://wazuh.lab.test:9200');
  assert.deepEqual(loaded.settings, ['WAZUH_URL']);
  assert.equal(loaded.settingsFile, file);
  assert.equal(await readFile(file, 'utf8').then((text) => text.includes('No secrets here')), true);
});

test('reputation opt-in per provider, also in profile v1', () => {
  const base = { SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_ABUSEIPDB_KEY: 'k1', SIEMXR_VIRUSTOTAL_KEY: 'k2' };
  const off = loadConfig(base);
  assert.equal(off.hunt.abuseipdbKey, '');
  assert.equal(off.hunt.virustotalKey, '');
  assert.ok(off.profileOff.includes('external reputation'));
  const one = loadConfig({ ...base, SIEMXR_REPUTATION: 'abuseipdb' });
  assert.deepEqual(one.reputation, ['abuseipdb']);
  assert.equal(one.hunt.abuseipdbKey, 'k1');
  assert.equal(one.hunt.virustotalKey, '', 'a provider not named stays off');
  const both = loadConfig({ ...base, SIEMXR_REPUTATION: ' AbuseIPDB , virustotal ' });
  assert.equal(both.hunt.virustotalKey, 'k2');
  assert.ok(!both.profileOff.includes('external reputation'));
  assert.equal(loadConfig({ ...base, SIEMXR_REPUTATION: 'abuseipdb' }).ai && Object.keys(loadConfig({ ...base, SIEMXR_REPUTATION: 'abuseipdb', ANTHROPIC_API_KEY: 'x' }).ai).length, 0, 'AI stays off in v1');
  assert.throws(() => loadConfig({ ...base, SIEMXR_REPUTATION: 'shodan' }), /SIEMXR_REPUTATION/);
});
