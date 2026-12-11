// Gateway end to end on loopback: pairing, sessions, alerts, graph, status changes, live
// stream, revocation, and the static app with its security headers.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildConnectors, createGateway } from '../services/gateway/src/server.mjs';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createFixtureConnector } from '../packages/connectors/fixtures.mjs';
import { makeAlert } from '../packages/schema/index.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN = 'a'.repeat(40);

async function start(t, extraEnv = {}, extraConnectors = []) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'siemxr-test-'));
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_PORT: '0', SIEMXR_DATA_DIR: dataDir, ...extraEnv });
  const connectors = [createFixtureConnector({ file: path.join(ROOT, 'fixtures/alerts.json') }), ...extraConnectors];
  const gateway = await createGateway(config, { connectors, log: { warn() {}, error() {} } });
  const { port } = await gateway.start();
  t.after(async () => { await gateway.stop(); await rm(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  const admin = (method, pathname, body) => fetch(`${base}${pathname}`, {
    method, headers: { authorization: `Bearer ${ADMIN}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body && JSON.stringify(body),
  });
  return { gateway, base, admin, dataDir };
}

async function pair(base, admin, name = 'quest3', desktop = false, extra = {}) {
  const { code } = await (await admin('POST', '/api/admin/pairings', { name, desktop, ...extra })).json();
  const response = await fetch(`${base}/api/pair`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }),
  });
  assert.equal(response.status, 201);
  const setCookie = response.headers.get('set-cookie');
  assert.match(setCookie, /HttpOnly; Secure; SameSite=Strict/);
  return { cookie: setCookie.split(';')[0], code, device: (await response.json()).device };
}

test('configuration refuses unsafe settings', () => {
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: 'short' }), /at least 32/);
  assert.throws(() => loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SIEMXR_HOST: '0.0.0.0' }), /requires SIEMXR_TLS_CERT/);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN }).fixtures, true);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089' }).fixtures, false);
  assert.equal(loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://s.test:8089', SPLUNK_ALERT_SOURCE: 'triggered' }).splunk.alertSource, 'triggered');
});

test('real-source gateway keeps only three local examples beside the connector', async () => {
  const config = loadConfig({ SIEMXR_ADMIN_TOKEN: ADMIN, SPLUNK_URL: 'https://splunk.test:8089', SPLUNK_TOKEN: 'test-token' });
  const connectors = buildConnectors(config);
  assert.deepEqual(connectors.map((connector) => connector.name), ['examples', 'splunk']);
  const examples = await connectors[0].fetchAlerts();
  assert.equal(examples.length, 3);
  assert.ok(examples.every((alert) => alert.source === 'examples'));
});

test('pairing, alerts, graph, masking, status, and revocation', async (t) => {
  const { gateway, base, admin, dataDir } = await start(t);

  assert.equal((await fetch(`${base}/api/health`)).status, 200);
  assert.equal((await fetch(`${base}/api/alerts`)).status, 401);
  assert.equal((await fetch(`${base}/api/admin/devices`)).status, 401);
  assert.equal((await admin('POST', '/api/admin/pairings', { name: '<script>' })).status, 400);

  // Wrong code, then a code without the custom header, then the real pairing.
  const wrong = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: '{"code":"00000000"}' });
  assert.equal(wrong.status, 401);
  const noHeader = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"code":"12345678"}' });
  assert.equal(noHeader.status, 403);
  const { cookie, code, device } = await pair(base, admin);

  // A code works once.
  const reused = await fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: JSON.stringify({ code }) });
  assert.equal(reused.status, 401);

  const get = (pathname) => fetch(`${base}${pathname}`, { headers: { cookie } });
  const me = await (await get('/api/me')).json();
  assert.equal(me.device.name, 'quest3');

  const { alerts } = await (await get('/api/alerts')).json();
  assert.equal(alerts.length, 12);
  assert.deepEqual([...new Set(alerts.map((alert) => alert.severity))], ['critical', 'high', 'medium', 'low']);
  const users = alerts.flatMap((alert) => alert.entities.filter((entity) => entity.type === 'user').map((entity) => entity.value));
  assert.ok(users.length > 0 && users.every((user) => user.includes('***#')), 'user names masked');
  assert.ok(!JSON.stringify(alerts).includes('ana.lima@'), 'full user name never sent');

  const critical = await (await get('/api/alerts?severity=critical')).json();
  assert.equal(critical.alerts.length, 3);

  const graph = await (await get('/api/graph')).json();
  assert.ok(graph.nodes.some((node) => node.id === 'host:WS-FIN-07'));
  assert.ok(graph.edges.some((edge) => edge.from === 'host:WS-FIN-07' && edge.to === 'process:powershell.exe'));

  const sources = await (await get('/api/sources')).json();
  assert.equal(sources.sources[0].name, 'fixtures');
  assert.equal(sources.sources[0].ok, true);

  // Status change: needs the custom header, then is persisted and audited.
  const id = alerts[0].id;
  const statusUrl = `${base}/api/alerts/${encodeURIComponent(id)}/status`;
  const blocked = await fetch(statusUrl, { method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-siemxr-request': '1', origin: 'https://evil.test' }, body: '{"status":"acknowledged"}' });
  assert.equal(blocked.status, 403);
  const invalid = await fetch(statusUrl, { method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: '{"status":"deleted"}' });
  assert.equal(invalid.status, 400);
  const changed = await fetch(statusUrl, { method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: '{"status":"acknowledged"}' });
  assert.equal(changed.status, 200);
  assert.equal((await changed.json()).alert.statusBy, 'quest3');
  const detail = await (await get(`/api/alerts/${encodeURIComponent(id)}`)).json();
  assert.equal(detail.alert.status, 'acknowledged');

  const state = JSON.parse(await readFile(path.join(dataDir, 'state.json'), 'utf8'));
  assert.ok(!JSON.stringify(state).includes(cookie.split('=')[1]), 'session token stored only as a digest');
  assert.equal((await stat(path.join(dataDir, 'state.json'))).mode & 0o077, 0);
  const audit = await readFile(path.join(dataDir, 'audit.jsonl'), 'utf8');
  for (const action of ['pairing_created', 'pairing_failed', 'device_paired', 'alert_status_changed']) assert.match(audit, new RegExp(action));

  // Revocation ends the session at once.
  assert.equal((await admin('POST', `/api/admin/devices/${device.id}/revoke`)).status, 200);
  assert.equal((await get('/api/alerts')).status, 401);
  assert.equal(gateway.store.state.sessions.length, 0);
});

test('live stream delivers new alerts and status changes', async (t) => {
  const extra = [];
  const dynamic = { name: 'dynamic', describe: () => ({ name: 'dynamic' }), fetchAlerts: async () => extra };
  const { gateway, base, admin } = await start(t, { SIEMXR_MASK_USERS: 'false' }, [dynamic]);
  const { cookie } = await pair(base, admin);

  const controller = new AbortController();
  t.after(() => controller.abort());
  const response = await fetch(`${base}/api/stream`, { headers: { cookie }, signal: controller.signal });
  assert.equal(response.headers.get('content-type'), 'text/event-stream');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const waitFor = async (pattern) => {
    while (!pattern.test(buffer)) {
      const { value, done } = await reader.read();
      if (done) throw new Error('stream closed');
      buffer += decoder.decode(value);
    }
  };
  await waitFor(/event: hello/);

  extra.push(makeAlert({ source: 'dynamic', sourceRef: 'n1', title: 'Brand new alert', severity: 'critical', entities: [{ type: 'host', value: 'WS-NEW' }] }));
  const fresh = await gateway.pollOnce();
  assert.equal(fresh.length, 1);
  await waitFor(/event: alerts\ndata: .*Brand new alert/);
  assert.equal((await gateway.pollOnce()).length, 0, 'known alerts are not broadcast again');

  await fetch(`${base}/api/alerts/${encodeURIComponent('dynamic:n1')}/status`, {
    method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: '{"status":"escalated"}',
  });
  await waitFor(/event: status\ndata: .*"escalated"/);
});

test('failing source is reported without stopping the others', async (t) => {
  const broken = { name: 'broken', describe: () => ({ name: 'broken' }), fetchAlerts: async () => { throw new Error('connect ECONNREFUSED'); } };
  const { gateway } = await start(t, {}, [broken]);
  assert.equal(gateway.sources.get('broken').ok, false);
  assert.match(gateway.sources.get('broken').lastError, /ECONNREFUSED/);
  assert.equal(gateway.sources.get('fixtures').ok, true);
  assert.equal(gateway.alerts.size, 12);
});

test('static app is served with security headers; traversal is refused', async (t) => {
  const { base } = await start(t);
  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self';/, 'scripts are same-origin only (three.js is vendored)');
  assert.match(page.headers.get('permissions-policy'), /xr-spatial-tracking=\(self\)/);
  assert.match(await page.text(), /SIEM XR/);
  assert.equal((await fetch(`${base}/src/main.js`)).headers.get('content-type'), 'text/javascript; charset=utf-8');
  // Installable app: manifest, service worker, icons, and the offline page.
  const manifest = await fetch(`${base}/manifest.webmanifest`);
  assert.equal(manifest.headers.get('content-type'), 'application/manifest+json');
  const parsed = await manifest.json();
  assert.equal(parsed.start_url, '/');
  assert.ok(parsed.icons.some((icon) => icon.sizes === '512x512'));
  assert.equal((await fetch(`${base}/sw.js`)).headers.get('content-type'), 'text/javascript; charset=utf-8');
  assert.equal((await fetch(`${base}/icons/icon-512.png`)).headers.get('content-type'), 'image/png');
  assert.equal((await fetch(`${base}/offline.html`)).status, 200);
  assert.match(page.headers.get('content-security-policy'), /worker-src 'self'/);
  assert.equal((await fetch(`${base}/..%2f..%2fpackage.json`)).status, 404);
  assert.equal((await fetch(`${base}/%2e%2e/%2e%2e/.env.example`)).status, 404);
});

test('pairing attempts are rate limited per address', async (t) => {
  const { base } = await start(t);
  const attempt = () => fetch(`${base}/api/pair`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-siemxr-request': '1' }, body: '{"code":"00000001"}' });
  for (let i = 0; i < 10; i += 1) assert.equal((await attempt()).status, 401);
  assert.equal((await attempt()).status, 429);
});

test('RDP grants, isolated frames, input and revocation', async t => {
  const {installDesktopFixture} = await import('./helpers/desktop-fixture.mjs');
  const {base,admin,dataDir} = await start(t,{SIEMXR_RDP_CERT:fileURLToPath(import.meta.url)});
  const path='/api/desktop';
  const request=(pathname,cookie,body,origin)=>fetch(base+pathname,{method:body?'POST':'GET',
    headers:{cookie,'x-siemxr-request':'1','content-type':'application/json',...(origin?{origin}:{})},body:body&&JSON.stringify(body)});
  assert.equal((await fetch(base+path)).status,401);
  const normal=await pair(base,admin);
  assert.equal((await request(path,normal.cookie,{})).status,403);
  const owner=await pair(base,admin,'rdp user',true);
  assert.equal((await request(path,owner.cookie,{})).status,503);
  await installDesktopFixture(dataDir);
  assert.equal((await request(path,owner.cookie,{},'https://example.invalid')).status,403);
  const connected=await request(path,owner.cookie,{});
  assert.equal(connected.status,201);
  const {id}=await connected.json();
  const session=path+'/'+id;
  const other=await pair(base,admin,'other',true);
  assert.equal((await request(session+'/frame',other.cookie)).status,404);
  assert.equal((await request(path,other.cookie,{})).status,409);
  async function frame(after=0) {
    for(let i=0;i<100;i++){
      const res=await request(session+'/frame?after='+after,owner.cookie);
      if(res.status===200)return res;
      assert.equal(res.status,204);
      await new Promise(resolve=>setTimeout(resolve,30));
    }
    assert.fail('No updated RDP fixture frame');
  }
  const first=await frame();
  assert.equal(first.headers.get('cache-control'),'no-store');
  assert.equal(first.headers.get('content-type'),'image/png');
  const before=Buffer.from(await first.arrayBuffer());
  assert.equal(before.readUInt32BE(16),1024);
  assert.equal((await request(session+'/input',owner.cookie,{type:'click',x:-1,y:5})).status,400);
  assert.equal((await request(session+'/input',owner.cookie,{type:'click',x:400,y:280})).status,200);
  const after=await frame(first.headers.get('x-frame-revision'));
  assert.notDeepEqual(Buffer.from(await after.arrayBuffer()),before);
  await admin('POST','/api/admin/devices/'+owner.device.id+'/revoke');
  assert.equal((await request(session+'/frame',owner.cookie)).status,401);
  assert.equal((await request(path,other.cookie,{})).status,201);
});

test('QR pairing is single-use under concurrent scans, scoped by host grant and expires',async t=>{
  const {base,admin,gateway,dataDir}=await start(t);
  const issue=async desktop=>(await admin('POST','/api/admin/pairings',{name:'QR test',qr:true,desktop})).json();
  const scan=(invite,extra={})=>fetch(base+'/api/pair',{method:'POST',headers:{'x-siemxr-request':'1','content-type':'application/json'},
    body:JSON.stringify({invite,...extra})});
  const {invite,code}=await issue(true);
  assert.match(invite,/^[a-zA-Z0-9_-]{43}$/);
  assert.equal(code,undefined);
  assert.equal((await readFile(path.join(dataDir,'state.json'),'utf8')).includes(invite),false);
  const scans=await Promise.all([scan(invite),scan(invite)]);
  assert.deepEqual(scans.map(r=>r.status).sort(),[201,401]);
  const ok=scans.find(r=>r.status===201);
  assert.equal((await ok.json()).desktop,true);
  assert.match(ok.headers.get('set-cookie'),/HttpOnly; Secure; SameSite=Strict/);
  const expired=await issue(true);
  gateway.store.state.pairings[0].expiresAt=new Date(0).toISOString();
  assert.equal((await scan(expired.invite)).status,401);
  const viewer=await issue(false);
  assert.equal((await(await scan(viewer.invite,{desktop:true})).json()).desktop,false);
  assert.equal((await readFile(path.join(dataDir,'audit.jsonl'),'utf8')).includes(invite),false);
});

test('a saved Linux login reaches the RDP helper over fd 4 only (0.9.1)', async t => {
  const {installDesktopFixture} = await import('./helpers/desktop-fixture.mjs');
  const {readLogin} = await import('../services/gateway/src/desktop.mjs');
  const {writeFile, readFile, chmod} = await import('node:fs/promises');
  const {join} = await import('node:path');
  const {base,admin,dataDir} = await start(t,{SIEMXR_RDP_CERT:fileURLToPath(import.meta.url)});
  await installDesktopFixture(dataDir);
  const loginFile = join(dataDir,'rdp-login');
  assert.equal(readLogin(dataDir), null, 'nothing saved');
  await writeFile(loginFile, JSON.stringify({username:'analyst',password:'test-only pw'}), {mode:0o644});
  await chmod(loginFile, 0o644);
  assert.match(readLogin(dataDir).error, /owner-only/, 'a readable file is ignored');
  await chmod(loginFile, 0o600);
  assert.deepEqual(readLogin(dataDir), {username:'analyst',password:'test-only pw'});
  const owner = await pair(base,admin,'rdp user',true);
  const request=(pathname,body)=>fetch(base+pathname,{method:body?'POST':'GET',headers:{cookie:owner.cookie,'x-siemxr-request':'1','content-type':'application/json'},body:body&&JSON.stringify(body)});
  assert.equal((await (await request('/api/desktop')).json()).autoLogin, true);
  const res = await request('/api/desktop',{});
  assert.equal(res.status,201);
  const body = await res.json();
  assert.equal(body.autoLogin,true);
  assert.ok(!JSON.stringify(body).includes('test-only pw'), 'the password is not sent to the browser');
  let seen;
  for (let i=0;i<100 && !seen;i++) { try { seen = JSON.parse(await readFile(join(dataDir,'login-seen.json'),'utf8')); } catch { await new Promise(r=>setTimeout(r,30)); } }
  assert.deepEqual(seen, {user:'analyst',password:'test-only pw',rest:'',argv:[fileURLToPath(import.meta.url),'--login']}, 'argv carries only the flag');
  const audit = await readFile(join(dataDir,'audit.jsonl'),'utf8');
  assert.ok(!audit.includes('test-only pw') && audit.includes('"autoLogin":true'));
  await writeFile(loginFile, '{"username":"x"}', {mode:0o600});
  assert.match(readLogin(dataDir).error, /malformed/);
});

test('AI questions: configured provider, alert data only when chosen, audit without the question (0.9.2)', async t => {
  const http = await import('node:http');
  const {readFile} = await import('node:fs/promises');
  const {join} = await import('node:path');
  const seen = [];
  const mock = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      seen.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(body) });
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ model: 'mock-model', choices: [{ message: { content: 'Mock answer.' }, finish_reason: 'stop' }] }));
    });
  });
  await new Promise((resolve) => mock.listen(0, '127.0.0.1', resolve));
  t.after(() => mock.close());
  const url = `http://127.0.0.1:${mock.address().port}/v1`;
  const {base,admin,dataDir} = await start(t,{SIEMXR_PROFILE:'lab',SIEMXR_AI_CUSTOM_URL:url,SIEMXR_AI_CUSTOM_MODEL:'mock-model',SIEMXR_AI_CUSTOM_KEY:'test-ai-key',SIEMXR_AI_CUSTOM_NAME:'Local',SIEMXR_AI_ALERT_CONTEXT:'case'});
  const device = await pair(base,admin);
  const call=(method,body)=>fetch(base+'/api/ai',{method,headers:{cookie:device.cookie,'x-siemxr-request':'1','content-type':'application/json'},body:body&&JSON.stringify(body)});
  const info = await (await call('GET')).json();
  assert.equal(info.enabled,true);
  assert.deepEqual(info.providers,[{id:'custom',label:'Local',model:'mock-model'}]);
  assert.ok(!JSON.stringify(info).includes('test-ai-key'));
  const alerts = (await (await fetch(base+'/api/alerts',{headers:{cookie:device.cookie}})).json()).alerts;
  const target = alerts[0];
  const plain = await (await call('POST',{provider:'custom',question:'What is T1003?',context:'question',alertIds:[target.id]})).json();
  assert.equal(plain.text,'Mock answer.');
  assert.equal(plain.shared,'question');
  assert.ok(!JSON.stringify(seen[0].body).includes(target.title),'question only: no alert data even if ids are sent');
  assert.equal(seen[0].auth,'Bearer test-ai-key');
  assert.equal(seen[0].url,'/v1/chat/completions');
  const withCase = await (await call('POST',{provider:'custom',question:'Next steps?',context:'case',alertIds:[target.id]})).json();
  assert.equal(withCase.shared,'case');
  assert.ok(JSON.stringify(seen[1].body).includes(target.title),'case context includes the alert');
  const audit = await readFile(join(dataDir,'audit.jsonl'),'utf8');
  assert.ok(audit.includes('"ai_question"') && !audit.includes('What is T1003') && !audit.includes('test-ai-key'));
  assert.equal((await call('POST',{question:''})).status,400);
  for (let i = 0; i < 8; i++) await call('POST',{question:'again?'});
  assert.equal(info.alertContext,true);
  assert.equal((await call('POST',{question:'one too many'})).status,429);
});

test('default layout: saved by a lead for every paired device, cleaned, audited, cleared (0.9.3, 0.9.7)', async t => {
  const {readFile, stat} = await import('node:fs/promises');
  const {join} = await import('node:path');
  const {base,admin,dataDir} = await start(t);
  const a = await pair(base,admin,'lead-quest',false,{analyst:'lea',role:'lead'}), b = await pair(base,admin);
  const call=(device,method,body)=>fetch(base+'/api/layout',{method,headers:{cookie:device.cookie,'x-siemxr-request':'1','content-type':'application/json'},body:body&&JSON.stringify(body)});
  assert.equal((await (await call(a,'GET')).json()).default, null);
  const t1 = { p:[0.1,1.2,-1.5], q:[0,0.2,0,0.98], s:1.2 };
  const layout = { graph:t1, ai:{ p:[1,1.4,-0.8], q:[0,0,0,1], s:1 }, bogus:t1, header:{ p:[0,1e9,0], q:[0,0,0,1], s:1 },
    pinned:['ai','bogus','header'], nodes:[['ip:10.0.0.5',[0.1,0.2,0.3]],['x',[99,0,0]]], graphEdits:{hidden:['host:a'],added:[{type:'ip',value:'1.2.3.4',extra:1}]}, graphSort:'timeline', script:'<x>' };
  const saved = await call(a,'PUT',{layout});
  assert.equal(saved.status,200);
  const other = (await (await call(b,'GET')).json()).default; // another headset sees it
  assert.deepEqual(Object.keys(other.layout).sort(), ['ai','graph','graphEdits','graphSort','nodes','pinned']);
  assert.deepEqual(other.layout.pinned,['ai']); // only windows that were kept
  assert.deepEqual(other.layout.nodes,[['ip:10.0.0.5',[0.1,0.2,0.3]]]);
  assert.deepEqual(other.layout.graphEdits.added,[{type:'ip',value:'1.2.3.4'}]);
  assert.ok(other.savedAt);
  assert.equal((await stat(join(dataDir,'layout-default.json'))).mode & 0o777, 0o600);
  assert.equal((await call(a,'PUT',{layout:{nothing:true}})).status,400);
  assert.equal((await fetch(base+'/api/layout',{method:'PUT',headers:{cookie:a.cookie,'content-type':'application/json'},body:JSON.stringify({layout})})).status,403); // no same-origin marker
  assert.equal((await fetch(base+'/api/layout')).status,401); // not paired
  // SEC-AUTHZ-001 (0.9.7): an analyst cannot replace or clear what every headset starts from.
  assert.equal((await call(b,'PUT',{layout})).status,403);
  assert.equal((await call(b,'DELETE')).status,403);
  assert.equal((await (await call(b,'GET')).json()).canSave,false);
  assert.equal((await call(a,'DELETE')).status,200);
  assert.equal((await (await call(b,'GET')).json()).default, null);
  const audit = await readFile(join(dataDir,'audit.jsonl'),'utf8');
  assert.match(audit,/layout_default_saved.*"analyst":"lea"/);
  assert.match(audit,/layout_default_cleared/);
});
