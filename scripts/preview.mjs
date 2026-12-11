// node scripts/preview.mjs scripts/preview/room.json [other scenarios ...]
// SIEMXR_PREVIEW_THREE points to an existing unmodified 0.170.0 module. No network fetch.
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes } from 'node:crypto';
import { mkdtemp, copyFile, readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as wait } from 'node:timers/promises';
import { loadConfig } from '../services/gateway/src/config.mjs';
import { createGateway } from '../services/gateway/src/server.mjs';
import { createFixtureConnector, loadFixtureFile } from '../packages/connectors/fixtures.mjs';
import { fileURLToPath } from 'node:url';
import { resolveThree, checkBuild } from './preview/inputs.mjs';
import { connect } from './preview/cdp.mjs';

const output = new URL('../docs/img/visual/', import.meta.url);
const files = process.argv.slice(2);
if (!files.length) throw Error('Supply a local scenario JSON file.');
const scenarios=await Promise.all(files.map(async file=>JSON.parse(await readFile(file,'utf8'))));
const count=scenarios[0].fixtureCount || 12;
if(![12,24].includes(count) || scenarios.some(s=>(s.fixtureCount || 12)!==count)) throw Error('Group scenarios by fixture count (12 or 24).');
// The pairing, offline and error shells load only same-origin application code.
let moduleBytes;
if (scenarios.some(s => !['pairing', 'offline', 'loading', 'unreachable'].includes(s.shell))) {
  try {
    moduleBytes = await resolveThree();
  } catch (error) {
    console.error(error.message);
    process.exit(error.code === 'PREVIEW_MODULE_MISSING' ? 66 : 1);
  }
}
const dir = await mkdtemp(join(tmpdir(), 'siemxr-preview-'));
const token = randomBytes(40).toString('hex');
let gateway, chrome, exited, cdp;
try {
  let fixtureFile=fileURLToPath(new URL('../fixtures/alerts.json',import.meta.url));
  if(count===24){
    const originals=loadFixtureFile(fixtureFile);
    fixtureFile=join(dir,'preview-fixtures.json');
    await writeFile(fixtureFile,JSON.stringify({alerts:[...originals,...originals.map(a=>({...a,ref:a.ref+'-second'}))]}));
  }
  const mode = scenarios[0].desktopTest;
  if (scenarios.some(s=>s.desktopTest!==mode)) throw Error('Group desktop scenarios by access mode.');
  const config = loadConfig({SIEMXR_ADMIN_TOKEN:token,SIEMXR_PORT:'0',SIEMXR_DATA_DIR:join(dir,'data')});
  if (scenarios[0].hostShell) config.shell.enabled = true; // opt-in shell scenarios: the shell runs as you, locally
  if (mode === 'fixture') {
    const { installDesktopFixture } = await import('../test/helpers/desktop-fixture.mjs');
    config.rdpCert = await installDesktopFixture(config.dataDir);
  }
  if (mode === 'local-rdp') {
    if (process.env.SIEMXR_PREVIEW_RDP !== '1') throw Error('Set SIEMXR_PREVIEW_RDP=1 to test the local xrdp login screen.');
    await mkdir(config.dataDir,{recursive:true,mode:0o700});
    await copyFile(fileURLToPath(new URL('../data/rdp-client',import.meta.url)),join(config.dataDir,'rdp-client'));
  }
  gateway = await createGateway(config,{connectors:[createFixtureConnector({file:fixtureFile})]});
  const { port } = await gateway.start();
  const base = 'http://127.0.0.1:' + port;
  const builds = await checkBuild(base);
  console.log('Preview fixture:', builds);
  const post = (path, body, headers) => fetch(base + path, { method: 'POST', headers: { 'content-type':'application/json', ...headers }, body: JSON.stringify(body) });
  const qrFlow = scenarios.some(s=>s.scanQR);
  if (qrFlow && !scenarios.every(s=>s.scanQR)) throw Error('Run QR previews separately.');
  let cookie;
  if (!qrFlow) {
    const { code } = await (await post('/api/admin/pairings', { name:'visual-preview', desktop:['fixture','unavailable','local-rdp'].includes(mode) || Boolean(scenarios[0].hostShell) }, { authorization:'Bearer ' + token })).json();
    const paired = await post('/api/pair', { code }, { 'x-siemxr-request':'1' });
    if (paired.status !== 201) throw Error('Fixture pairing failed');
    const [name, value] = paired.headers.get('set-cookie').split(';')[0].split('=');
    cookie={name,value,url:base,secure:true,httpOnly:true,sameSite:'Strict'};
  }
  const profile = join(dir, 'chrome');
  chrome = spawn('google-chrome', ['--headless=new','--use-angle=swiftshader','--enable-unsafe-swiftshader','--no-first-run','--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'], { stdio:'ignore' });
  exited = new Promise(resolve => { chrome.once('exit', resolve); chrome.once('error', resolve); });
  let debugPort;
  for (let i=0; i<100 && !debugPort; i++) {
    try { debugPort = (await readFile(join(profile,'DevToolsActivePort'),'utf8')).split('\n')[0]; } catch { await wait(100); }
  }
  const targets = await (await fetch('http://127.0.0.1:'+debugPort+'/json')).json();
  cdp = await connect(targets.find(target => target.type === 'page').webSocketDebuggerUrl);
  const { send, evaluate, until } = cdp;
  await send('Page.enable'); await send('Runtime.enable'); await send('Log.enable'); await send('Network.enable');
  await send('Network.setBypassServiceWorker',{ bypass:true });
  if (cookie) await send('Network.setCookie',cookie);
  if (moduleBytes) await send('Fetch.enable',{patterns:[{urlPattern:'https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.min.js'}]});
  cdp.events['Fetch.requestPaused'] = ({requestId}) => send('Fetch.fulfillRequest',{requestId,responseCode:200,responseHeaders:[{name:'Content-Type',value:'text/javascript'},{name:'Access-Control-Allow-Origin',value:'*'}],body:moduleBytes.toString('base64')});
  await mkdir(output,{recursive:true});
  const mouse = (type,x,y,extra={}) => send('Input.dispatchMouseEvent',{type,x,y,button:'left',clickCount:1,...extra});
  const size = ([width,height]) => send('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
  for (const scenario of scenarios) {
    console.log('Scenario', basename(files[scenarios.indexOf(scenario)]), builds);
    const prefix = process.env.SIEMXR_PREVIEW_PREFIX || 'preview';
    await size(scenario.size || [1000,600]);
    await send('Page.navigate',{url:base+'/offline.html'});
    await until('location.pathname === "/offline.html" && document.readyState === "complete"');
    await evaluate('localStorage.clear(); localStorage.setItem("siemxr.view.v1",'+JSON.stringify(JSON.stringify(scenario.settings || {}))+')');
    let intercept;
    if(['pairing','unreachable','loading'].includes(scenario.shell)){
      // CDP controls this isolated browser only. The gateway/auth implementation is unchanged.
      const status=scenario.shell==='pairing'?401:503;
      const response=scenario.shell==='loading'?'new Promise(()=>{})':`Promise.resolve(new Response('{}',{status:${status}}))`;
      intercept=await send('Page.addScriptToEvaluateOnNewDocument',{source:
        `const originalFetch=window.fetch.bind(window);window.fetch=(path,...args)=>path==='/api/me'?${response}:originalFetch(path,...args)`});
    }
    if (scenario.scanQR) {
      const tool=fileURLToPath(new URL('./preview/decode-terminal-qr.py',import.meta.url));
      const {stdout}=await promisify(execFile)('python3',[tool,'--adb'],{encoding:'utf8',timeout:10000,
        env:{...process.env,SIEMXR_HOST:'127.0.0.1',SIEMXR_PORT:String(port),SIEMXR_ADMIN_TOKEN:token,
          SIEMXR_TLS_CERT:'',SIEMXR_TLS_KEY:''}});
      const link=stdout.trim();
      if(new URL(link).origin !== 'http://localhost:'+port || !/^#pair=[A-Za-z0-9_-]{43}$/.test(new URL(link).hash))
        throw Error('Decoded QR did not point to this fixture gateway.');
      await send('Page.navigate',{url:link});
      await until("!location.hash && document.querySelector('#remote')?.open && !document.querySelector('#remote-frame').hidden");
      console.log('Decoded terminal QR paired a fresh browser and opened the RDP screen.');
    } else {
    await send('Page.navigate',{url:base+(scenario.shell==='offline'?'/offline.html':'/?debug=1')});
    if(scenario.shell){
      const ready={offline:'location.pathname === "/offline.html"',loading:'!!document.querySelector("#pairing-form")',pairing:'document.querySelector("#pairing")?.hidden === false',unreachable:'document.querySelector("#gateway-error")?.hidden === false'};
      await until(ready[scenario.shell]);
    } else await until(`document.querySelector('#render-counters')?.textContent && document.querySelector('#toolbar-status')?.textContent.includes('${count} open')`);
    }
    for (const step of scenario.steps) {
      if ('wait' in step) await wait(step.wait);
      else if (step.until) await until(step.until);
      else if (step.click) { for (const type of ['mouseMoved','mousePressed','mouseReleased']) await mouse(type,...step.click); }
      else if (step.pointer) {
        const pos = await evaluate(step.at);
        await mouse(step.pointer,pos[0],pos[1],{buttons:step.pointer==='mousePressed'?1:0});
      }
      else if (step.move) await mouse('mouseMoved',...step.move);
      else if (step.drag) {
        const [x,y,endX,endY] = step.drag;
        await mouse('mousePressed',x,y);
        for(let i=1;i<=10;i++){await mouse('mouseMoved',x+(endX-x)*i/10,y+(endY-y)*i/10,{buttons:1}); await wait(20);}
        await mouse('mouseReleased',endX,endY);
      } else if(step.key) {for(const type of ['keyDown','keyUp']) await send('Input.dispatchKeyEvent',{type,key:step.key});}
      else if(step.wheel) {const [x,y,deltaY]=step.wheel;await mouse('mouseWheel',x,y,{deltaX:0,deltaY});}
      else if(step.eval) { const result = await evaluate(step.eval); if (step.report) console.log(step.report, result); }
      else if(step.size) await size(step.size);
      else if(step.screenshot) {
        const name = basename(prefix+'-'+step.screenshot+'.png');
        await writeFile(new URL(name,output),Buffer.from((await send('Page.captureScreenshot',{format:'png'})).data,'base64'));
        console.log(name, await evaluate('document.querySelector("#render-counters")?.textContent || "shell"'));
      } else throw Error('Unknown scenario step');
    }
    if(intercept)await send('Page.removeScriptToEvaluateOnNewDocument',{identifier:intercept.identifier});
    if (cdp.errors.length) throw Error(cdp.errors.join('\n'));
  }
} finally {
  cdp?.close();
  if (chrome) {chrome.kill();await exited;}
  await gateway?.stop();
  await rm(dir,{recursive:true,force:true,maxRetries:4,retryDelay:100});
}
