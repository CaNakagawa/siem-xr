import { api } from './api.js';

const pause = ms => new Promise(resolve => setTimeout(resolve,ms));
export function desktopController() {
  const dialog = document.querySelector('#remote'), canvas = document.querySelector('#remote-frame');
  const status = document.querySelector('#remote-status'), connect = document.querySelector('#remote-connect');
  const hostHelp = document.querySelector('#remote-host-help');
  const context = canvas.getContext('2d');
  let opened = false, canConnect = false, live = false, generation = 0, id = null, spatial = false;
  let changed = () => {};
  let queue = Promise.resolve();
  function state(message, allow = false, showHostHelp = false) {
    canConnect = allow;
    status.textContent = message; connect.hidden = !allow;
    if (hostHelp) { hostHelp.open = false; hostHelp.hidden = !showHostHelp; }
    canvas.hidden = !live;
    changed();
  }
  function disconnect() {
    const active = id;
    id = null; live = false;
    context.clearRect(0,0,canvas.width,canvas.height);
    if (active) api.closeDesktop(active).catch(()=>{});
  }
  function close() {
    generation++;
    opened = false;
    disconnect();
    if (dialog.open) dialog.close();
    state('');
  }
  async function open(inXR = false) {
    close();
    const ticket = generation;
    spatial = inXR; opened = true;
    if (!inXR) dialog.showModal();
    state('Checking access…');
    try {
      const capability = await api.desktop();
      if (ticket !== generation) return;
      if (!capability.allowed) state("Remote desktop isn't available in this session. Your alerts are still here.", false, true);
      else if (!capability.ready) state("Remote desktop isn't available in this session. Your alerts are still here.", false, true);
      else if (capability.autoLogin) { state('Signing in to Linux with the login saved on the gateway…',true); start(); } // 0.9.1: no typing on the headset
      else state('Remote desktop is ready for this session.',true);
    } catch { if (ticket === generation) state("Remote desktop isn't available in this session. Your alerts are still here."); }
  }
  async function start() {
    if (!opened || !canConnect) return;
    const ticket = ++generation;
    state('Connecting to Linux…');
    try {
      const session = await api.connectDesktop();
      if (ticket !== generation) { await api.closeDesktop(session.id); return; }
      id = session.id;
      let after = 0;
      while (ticket === generation) {
        const r = await fetch(`/api/desktop/${session.id}/frame?after=${after}`,{cache:'no-store'});
        if (!r.ok) throw Error("Remote desktop isn't available in this session. Your alerts are still here.");
        if (r.status === 200) {
          const bitmap = await createImageBitmap(await r.blob());
          if (ticket !== generation) { bitmap.close(); return; }
          context.drawImage(bitmap,0,0); bitmap.close();
          after = Number(r.headers.get('x-frame-revision'));
          if (!live) {
            live = true;
            state(session.autoLogin ? 'Connected · signed in automatically' : 'Connected · local RDP session');
            if (!spatial) canvas.focus({preventScroll:true});
          } else changed();
        }
        await pause(220);
      }
    } catch (error) {
      if (ticket === generation) { disconnect(); state(error.message || "Remote desktop isn't available in this session. Your alerts are still here.",true,true); }
    }
  }
  function input(body) {
    const active = id;
    if (!live || !active) return;
    queue = queue.then(async () => {
      if (id === active) await api.desktopInput(active,body);
    }).catch(() => { if (id === active) { generation++; disconnect(); state('Input connection lost. Reconnect to continue.',true); } });
  }
  function key(value) {
    if (['Backspace','Tab','Enter','Escape'].includes(value)) input({type:'key',key:value});
    else if ([...value].length === 1) input({type:'text',value});
  }
  function click(x,y) { input({type:'click',x:Math.min(1023,Math.max(0,Math.floor(x))),y:Math.min(639,Math.max(0,Math.floor(y)))}); }
  canvas.addEventListener('click',e => {
    const rect = canvas.getBoundingClientRect();
    canvas.focus(); click((e.clientX-rect.left)*1024/rect.width,(e.clientY-rect.top)*640/rect.height);
  });
  canvas.addEventListener('keydown',e=>{
    if (e.key==='Escape' || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key==='Tab' && e.shiftKey) return;
    if (e.key.length===1 || ['Enter','Backspace','Tab'].includes(e.key)) { e.preventDefault(); key(e.key); }
  });
  dialog.addEventListener('cancel',e=>{e.preventDefault();close();});
  document.querySelector('#remote-close').onclick=close;
  document.querySelector('#open-desktop').onclick=()=>open(false);
  connect.onclick=start;
  document.addEventListener('visibilitychange',()=>{if (document.hidden && opened) close();});
  window.addEventListener('pagehide',close);
  return { open,close,start,click,key,canvas,get opened(){return opened;},get spatial(){return spatial;},
    get live(){return live;}, get message(){return status.textContent;},get canConnect(){return canConnect;},
    onChange(listener){changed=listener;} };
}
