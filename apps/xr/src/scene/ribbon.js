import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { HOLO, FONT, SEVERITY_COLORS, severityMark } from './theme.js';
import { LEVELS, hourlySeries, counterValue, oldestUntaken, waitText } from './kpi.js';
import { makeHalo } from './holo.js';

function surface(w,h) {
  const canvas=document.createElement('canvas');
  canvas.width=w;canvas.height=h;
  const texture=new THREE.CanvasTexture(canvas);
  texture.colorSpace=THREE.SRGBColorSpace;
  texture.anisotropy=4;
  return {ctx:canvas.getContext('2d'),texture};
}

/** The sources the header lists: the configured ones; the examples only in training. */
export function sourcesShown(sources,training=false){
  return (sources||[]).filter(s=>s&&s.name&&(training||s.name!=='examples'));
}

export class Ribbon {
  constructor(workspace) {
    Object.assign(this,surface(1600,256));
    this.mesh=new THREE.Mesh(new THREE.PlaneGeometry(2.16,.346),new THREE.MeshBasicMaterial({map:this.texture,transparent:true}));
    this.mesh.position.set(0,2.27,-1.85);
    this.frame=makeHalo(2.16,.346);
    this.mesh.add(this.frame);
    workspace.add(this.mesh);
    this.from=[0,0,0,0];this.values=[0,0,0,0];this.goal=[0,0,0,0];
    this.elapsed=1;
  }
  update(info,alerts,now) {
    this.info=info;
    this.series=hourlySeries(alerts,now);
    this.waiting=oldestUntaken(alerts,now);
    this.updated=info.updated ? new Date(info.updated).toISOString().slice(11,19)+' UTC' : 'Syncing';
    let changed=false;
    LEVELS.forEach((level,i)=>{
      const value=info.bySeverity[level]||0;
      if(this.goal[i]!==value) changed=true;
      this.goal[i]=value;
    });
    if(changed){this.from.splice(0,4,...this.values);this.elapsed=0;}
    this.draw();
  }
  tick(dt,reduced) {
    if(this.elapsed>=1 || !this.info)return;
    this.elapsed=reduced?1:Math.min(1,this.elapsed+dt/.42);
    let changed=false;
    for(let i=0;i<4;i++){const v=counterValue(this.from[i],this.goal[i],this.elapsed);if(this.values[i]!==v)changed=true;this.values[i]=v;}
    if(changed)this.draw();
  }
  draw() {
    const {ctx,info}=this;
    ctx.clearRect(0,0,1600,256);
    ctx.fillStyle=HOLO.glass;ctx.fillRect(0,0,1600,256);
    ctx.font='600 27px '+HOLO.mono;ctx.fillStyle=HOLO.ice;
    // The numbers are the open alerts now; the lines beside them are the last 60 minutes.
    ctx.fillText(t('OPEN ALERTS'),26,41);
    ctx.font='500 22px '+HOLO.mono;ctx.fillStyle=HOLO.middle;ctx.fillText(t('LINES: LAST 60 MIN'),250,41);
    ctx.font='600 27px '+HOLO.mono;
    // The queue's waiting time: the oldest alert nobody has taken (amber past 30 min, red past 2 h).
    if(this.waiting){
      const m=this.waiting.minutes;
      ctx.fillStyle=m>=120?SEVERITY_COLORS.critical:m>=30?SEVERITY_COLORS.medium:HOLO.cyanCss;
      ctx.fillText(t(`OLDEST UNTAKEN ${waitText(m).toUpperCase()} · ${this.waiting.count} OPEN`),680,41);
    }
    ctx.fillStyle=HOLO.middle;
    ctx.textAlign='right';ctx.fillText(this.updated,1574,41);ctx.textAlign='left';
    LEVELS.forEach((level,i)=>{
      const x=24+i*394,color=SEVERITY_COLORS[level];
      // The level the wall is filtered to (a tap on CRITICAL or HIGH filters; again shows all).
      if(info.filter===level){ctx.strokeStyle=color;ctx.lineWidth=3;ctx.beginPath();ctx.roundRect(x-12,56,380,120,10);ctx.stroke();}
      ctx.fillStyle=color;severityMark(ctx,level,x+11,83,10);
      ctx.font='600 27px '+HOLO.mono;ctx.fillText(level.toUpperCase(),x+32,92);
      ctx.fillStyle=HOLO.ice;ctx.font='bold 68px '+FONT;ctx.fillText(String(this.values[i]),x,164);
      const bins=this.series[level],max=Math.max(1,...bins);
      ctx.strokeStyle=color;ctx.lineWidth=3;ctx.beginPath();
      bins.forEach((count,j)=>{const px=x+112+j*4.15,py=158-47*count/max;if(j)ctx.lineTo(px,py);else ctx.moveTo(px,py);});
      ctx.stroke();
    });
    ctx.font='500 22px '+HOLO.mono;
    // The sources this gateway reads, and whether each answers: a fixed list of every SIEM the
    // app supports showed grey names nobody configured (and missed Sentinel).
    const shown=sourcesShown(info.sources,info.training);
    shown.forEach((src,i)=>{
      const x=24+i*(1080/Math.max(4,shown.length));
      ctx.fillStyle=src.ok?HOLO.cyanCss:src.ok===false?SEVERITY_COLORS.critical:HOLO.disabled;
      ctx.fillText(((src.ok?'● ':src.ok===false?'× ':'○ ')+src.name.toUpperCase()).slice(0,22),x,209);
    });
    if(!shown.length){ctx.fillStyle=HOLO.disabled;ctx.fillText(t('○ NO SOURCE CONFIGURED'),24,209);}
    ctx.fillStyle=HOLO.middle;
    ctx.textAlign='right';
    ctx.fillText(t(info.connection)+(info.page.count>1?'   '+t('PAGE')+' '+(info.page.index+1)+'/'+info.page.count:''),1574,209);
    ctx.textAlign='left';
    ctx.fillText(t(info.message || ''),24,242,1550);
    this.texture.needsUpdate=true;
  }
  setOpacity(value){this.mesh.material.opacity=value;this.frame.material.opacity=.4*value;}

  /** The severity column under a tap (uv on the ribbon), or null outside the four counters. */
  levelAt(uv){
    if(!uv)return null;
    const x=uv.x*1600,y=(1-uv.y)*256;
    if(y<52||y>180)return null;
    const i=Math.floor((x-12)/394);
    return i>=0&&i<LEVELS.length?LEVELS[i]:null;
  }
}

export class CommandRing {
  constructor(scene) {
    this.root=new THREE.Group();scene.add(this.root);
    this.band=new THREE.Mesh(new THREE.RingGeometry(.6,.615,96),new THREE.MeshBasicMaterial({color:HOLO.cyan,transparent:true,side:THREE.DoubleSide,depthWrite:false}));
    this.band.rotation.x=-Math.PI/2;this.root.add(this.band);
    Object.assign(this,surface(900,100));
    this.label=new THREE.Mesh(new THREE.PlaneGeometry(.63,.07),new THREE.MeshBasicMaterial({map:this.texture,transparent:true,depthWrite:false}));
    this.label.position.set(0,.04,-.58);this.label.rotation.x=-.65;
    this.root.add(this.label);this.root.visible=false;
    this.head=new THREE.Vector3();this.dir=new THREE.Vector3();
  }
  anchor(camera){
    camera.getWorldPosition(this.head);camera.getWorldDirection(this.dir);
    this.root.position.copy(this.head);this.root.position.y-=.62;
    this.root.rotation.y=Math.atan2(-this.dir.x,-this.dir.z);
  }
  update(counts,newCritical){
    this.ctx.clearRect(0,0,900,100);this.ctx.fillStyle=HOLO.glass;this.ctx.fillRect(0,0,900,100);
    this.ctx.font='bold 31px '+HOLO.mono;
    LEVELS.forEach((level,i)=>{this.ctx.fillStyle=SEVERITY_COLORS[level];this.ctx.fillText((counts[level]||0)+' '+level.toUpperCase(),12+220*i,43);});
    this.ctx.font='26px '+HOLO.mono;this.ctx.fillStyle=HOLO.ice;
    this.ctx.fillText(t(newCritical?'NEW CRITICAL':'OPEN ALERTS'),12,83);
    this.texture.needsUpdate=true;
  }
  setOpacity(value){this.band.material.opacity=value*.56;this.label.material.opacity=value;}
}
