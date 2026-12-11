import * as THREE from '../three.js';
import { HOLO } from './theme.js';
import { frameMaterial } from './holomaterial.js';

// The label sample is unlit and uses the original UV. Only the outer rim reacts to input.
export function controlMaterial(map=null) {
  const material=frameMaterial(HOLO.cyan,1);
  material.blending=THREE.NormalBlending;
  material.uniforms.labelMap={value:map};
  material.fragmentShader='uniform sampler2D labelMap;\n'+material.fragmentShader.replace(
    'gl_FragColor = vec4(uColor*(1.+rim*.6), clamp(alpha*uOpacity*uFade,0.,1.));',
    `vec4 label=texture2D(labelMap,vUv);
     float border=1.-smoothstep(.01,.055,min(min(vUv.x,1.-vUv.x),min(vUv.y,1.-vUv.y)));
     float light=border*(.12+uHover*.75+uSelected*.85);
     gl_FragColor=vec4(mix(label.rgb,uColor,clamp(light,0.,1.)),max(label.a,light)*uOpacity);`);
  material.map=map;
  material.onBeforeRender=()=>{material.uniforms.labelMap.value=material.map;material.uniforms.uOpacity.value=material.opacity;};
  return material;
}

export function updateControls(items,hovered,focused,dt,reduced) {
  const blend=reduced?1:1-Math.exp(-dt*26);
  for(const item of items) {
    const d=item.userData, uniforms=item.material.uniforms;
    if(!uniforms?.labelMap) continue;
    uniforms.uHover.value=d.disabled?0:Number(item===hovered);
    uniforms.uSelected.value=d.disabled?0:Number(item===focused);
    d.homeZ??=item.position.z;
    const target=d.homeZ-(d.pressed && !d.disabled? .004 : 0);
    item.position.z+=(target-item.position.z)*blend;
  }
}

let audio;
export function tickSound(enabled) {
  if(!enabled || !window.AudioContext)return;
  try {
    audio ||= new AudioContext();
    if(audio.state==='suspended') audio.resume().catch(()=>{});
    const tone=audio.createOscillator(), gain=audio.createGain(), start=audio.currentTime;
    tone.frequency.setValueAtTime(680,start);tone.frequency.exponentialRampToValueAtTime(450,start+.045);
    gain.gain.setValueAtTime(.025,start);gain.gain.exponentialRampToValueAtTime(.0001,start+.045);
    tone.connect(gain).connect(audio.destination);
    tone.onended=()=>{gain.disconnect();tone.disconnect();};
    tone.start(start);tone.stop(start+.05);
  } catch { /* Audio may be unavailable on a managed headset. */ }
}
