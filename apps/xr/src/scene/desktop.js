// A single interactive surface in XR. The remote desktop pixels are never stored.
// It is an ordinary window: grab its title bar to move it (it keeps facing you), pull its
// corner to resize, pin it in place. The rest of the room keeps working while it is open.
import * as THREE from '../three.js';

export const REMOTE_W = 1.2;
export const REMOTE_H = REMOTE_W * 1000 / 1024;

const normal = ['1234567890','qwertyuiop','asdfghjkl','zxcvbnm'];
const symbols = ['!@#$%^&*()','-_=+[]{}|',';:\'"<>?,.','/\\~`'];
export function spatialDesktop(scene, desktop) {
  let mesh, ctx, texture, shift=false, symbol=false;
  const controls = [];
  const forward = new THREE.Vector3();
  function button(label,x,y,w,h,action) {
    ctx.fillStyle='#17384b';ctx.fillRect(x+2,y+2,w-4,h-4);
    ctx.fillStyle='#eaf8ff';ctx.font='24px system-ui';
    ctx.fillText(label,x+10,y+h*.67,w-18);
    controls.push({x,y,w,h,action});
  }
  function paint() {
    if (!mesh) return;
    mesh.visible=desktop.opened && desktop.spatial;
    ctx.fillStyle='#071622';ctx.fillRect(0,0,1024,1000); controls.length=0;
    if (!mesh.visible) { texture.needsUpdate=true; return; }
    ctx.fillStyle='#eaf8ff';ctx.font='bold 28px system-ui';ctx.fillText('Linux desktop',16,39);
    ctx.fillStyle='#7fa9c4';ctx.font='20px system-ui';ctx.fillText('drag to move',230,37);
    ctx.fillStyle='#103048';ctx.fillRect(640,2,200,52);
    button('⌨ Keyboard',640,2,200,52,()=>api.onKeyboard?.());
    ctx.fillStyle='#103048';ctx.fillRect(852,2,170,52);
    button('✕ Disconnect',852,2,170,52,()=>desktop.close()); // ends the remote session
    if (desktop.live) {
      ctx.drawImage(desktop.canvas,0,56);
      const rows=symbol?symbols:normal;
      rows.forEach((row,r)=>[...row].forEach((raw,i)=>{
        const char=shift?raw.toUpperCase():raw;
        const w=1024/row.length;
        button(char,i*w,700+r*58,w,58,()=>desktop.key(char));
      }));
      ['Shift',symbol?'ABC':'Symbols','Space','Tab','Backspace','Enter'].forEach((k,i)=>{
        button(k,i*1024/6,934,1024/6,62,()=>{
          if(k==='Shift')shift=!shift;
          else if(k==='Symbols'||k==='ABC')symbol=!symbol;
          else desktop.key(k==='Space'?' ':k);
          paint();
        });
      });
    } else {
      ctx.fillStyle='#c4def0';ctx.font='28px system-ui';
      let line='', y=150;
      for(const word of desktop.message.split(' ')){
        if(ctx.measureText(line+word).width>900){ctx.fillText(line,32,y);line='';y+=44;}
        line+=word+' ';
      }
      ctx.fillText(line,32,y);
      if(desktop.canConnect)button('Connect',32,y+36,200,68,()=>desktop.start());
    }
    texture.needsUpdate=true;
  }
  const canvas=document.createElement('canvas');canvas.width=1024;canvas.height=1000;
  ctx=canvas.getContext('2d');texture=new THREE.CanvasTexture(canvas);texture.colorSpace=THREE.SRGBColorSpace;
  // Drawn like any window (with depth), so the controller ray, the target reticle, and the
  // fingertip glow stay visible over it; it used to be drawn on top of everything.
  mesh=new THREE.Mesh(new THREE.PlaneGeometry(REMOTE_W,REMOTE_H),new THREE.MeshBasicMaterial({map:texture,toneMapped:false,transparent:true}));
  mesh.renderOrder=0;mesh.userData.kind='remote';mesh.visible=false;scene.add(mesh);
  // Invisible grab bar over the title (left of the Close button).
  // (left part only: the Keyboard and Close buttons sit to its right)
  const bar=new THREE.Mesh(new THREE.PlaneGeometry(REMOTE_W*600/1024,REMOTE_H*56/1000),new THREE.MeshBasicMaterial({visible:false}));
  bar.position.set(REMOTE_W*(300/1024-0.5),REMOTE_H/2-REMOTE_H*28/1000,0.004);
  bar.userData.kind='remoteBar';
  mesh.add(bar);
  desktop.onChange(paint);
  const api = {
    root: mesh,
    placed: false, // moved or pinned by the analyst: reopen where it was
    onKeyboard: null, // set by the room: opens the floating keyboard
    get targets(){return mesh.visible?[mesh,bar]:[];},
    open(camera){
      shift=false;symbol=false;
      if (!api.placed) {
        camera.getWorldPosition(mesh.position);
        camera.getWorldDirection(forward);forward.y=0;forward.normalize();
        // Just beyond arm's length, slightly below the eyes: a pinch ray from an outstretched hand
        // still starts in front of it. Grab the title bar to bring it closer and press keys directly.
        mesh.position.addScaledVector(forward,0.9);mesh.position.y-=0.1;
        mesh.lookAt(camera.getWorldPosition(new THREE.Vector3()));
      }
      desktop.open(true);
    },
    setOpacity(value){mesh.material.opacity=Math.max(0.35,value);},
    tap(uv){
      if(!uv)return;
      const x=uv.x*1024,y=(1-uv.y)*1000;
      if(desktop.live && y>=56 && y<696)desktop.click(x,y-56);
      else controls.find(b=>x>=b.x&&x<b.x+b.w&&y>=b.y&&y<b.y+b.h)?.action();
    }
  };
  return api;
}
