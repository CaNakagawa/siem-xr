// One shader program for all flat holographic frames. Canvas text has a separate unlit surface.
import * as THREE from '../three.js';

const clock = { value: 0 };
export function setHoloTime(seconds) { clock.value = seconds; }

const vertexShader = `
varying vec2 vUv;
varying float vFresnel;
void main() {
  vUv = uv;
  vec4 point = vec4(position,1.);
  #ifdef USE_INSTANCING
    point = instanceMatrix * point;
  #endif
  vec4 view = modelViewMatrix * point;
  vFresnel = pow(1. - abs(dot(normalize(normalMatrix * normal), normalize(-view.xyz))), 2.);
  gl_Position = projectionMatrix * view;
}`;
const fragmentShader = `
uniform vec3 uColor;
uniform float uOpacity, uTime, uHover, uSelected, uFade;
varying vec2 vUv;
varying float vFresnel;
void main() {
  vec2 d = abs(vUv-.5) - vec2(.375,.359);
  float edge = length(max(d,0.)) + min(max(d.x,d.y),0.) - .022;
  float dist = abs(edge);
  float rim = exp(-dist*210.);
  float halo = exp(-dist*39.);
  float scan = .95 + .05*sin(vUv.y*320.);
  float sheen = .93 + .07*sin(uTime*.9 + 5.*vUv.x + sin(vUv.y*3.));
  float sweep = smoothstep(.78,1.,cos(5.*(vUv.x+vUv.y)-uTime*2.))*uHover;
  float alpha = (rim*(.8 + uSelected*.35 + sweep) + halo*(.32 + vFresnel*.35))*scan*sheen;
  alpha += .035 * (1.-smoothstep(-.09,0.,edge)) * (1.-vUv.y);
  gl_FragColor = vec4(uColor*(1.+rim*.6), clamp(alpha*uOpacity*uFade,0.,1.));
  #include <colorspace_fragment>
}`;

export function frameMaterial(tint, opacity) {
  const color = new THREE.Color(tint);
  const material = new THREE.ShaderMaterial({
    uniforms: { uColor:{value:color}, uOpacity:{value:opacity}, uTime:clock,
      uHover:{value:0}, uSelected:{value:0}, uFade:{value:1} },
    vertexShader, fragmentShader, transparent:true, depthWrite:false, blending:THREE.AdditiveBlending,
  });
  material.color = color;
  material.opacity = opacity;
  material.onBeforeRender = () => { material.uniforms.uOpacity.value = material.opacity; };
  return material;
}
