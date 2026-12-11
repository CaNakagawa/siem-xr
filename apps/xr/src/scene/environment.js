// One floor draw and one instanced billboard draw for environmental particles.
import * as THREE from '../three.js';
import { HOLO } from './theme.js';

export class Environment {
  constructor(scene) {
    const color=new THREE.Color(HOLO.cyan);
    const additive={transparent:true,blending:THREE.AdditiveBlending,depthWrite:false};
    this.floor=new THREE.Mesh(new THREE.PlaneGeometry(12,12),new THREE.ShaderMaterial({
      ...additive,uniforms:{tint:{value:color},opacity:{value:0}},
      vertexShader:`varying vec2 p;void main(){p=position.xy;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
      fragmentShader:`varying vec2 p;uniform vec3 tint;uniform float opacity;
      void main(){float r=length(p);float arc=abs(fract(r*2.5+.5)-.5);
        float ring=1.-smoothstep(0.,max(.025,fwidth(r)*2.5),arc);
        float spoke=abs(sin(atan(p.y,p.x)*12.))*r;
        float line=max(ring,.5*(1.-smoothstep(0.,max(.016,fwidth(spoke)),spoke)));
        gl_FragColor=vec4(tint,line*(1.-smoothstep(.8,5.5,r))*.45*opacity);
        #include <colorspace_fragment>
      }`
    }));
    this.floor.rotation.x=-Math.PI/2;
    scene.add(this.floor);
    const geometry=new THREE.InstancedBufferGeometry().copy(new THREE.PlaneGeometry(1,1));
    const seeds=new Float32Array(256*3);
    let random=1337;
    for(let i=0;i<seeds.length;i++){
      random=(Math.imul(1664525,random)+1013904223)>>>0;
      seeds[i]=random/4294967296;
    }
    const emitters=new Float32Array(256).fill(-1);
    for(let i=0;i<64;i++)emitters[i]=i%4;
    this.emitters=Array.from({length:4},()=>new THREE.Vector4());
    this.strength=new Float32Array(4);
    geometry.setAttribute('emitter',new THREE.InstancedBufferAttribute(emitters,1));
    geometry.setAttribute('seed',new THREE.InstancedBufferAttribute(seeds,3));
    this.motes=new THREE.Mesh(geometry,new THREE.ShaderMaterial({
      ...additive,uniforms:{tint:{value:color},time:{value:0},opacity:{value:.3},emitters:{value:this.emitters},strength:{value:this.strength}},
      vertexShader:`attribute vec3 seed;attribute float emitter;uniform float time;uniform vec4 emitters[4];uniform float strength[4];varying vec2 p;varying float alpha;
      void main(){p=uv-.5;vec3 center=vec3((seed.x-.5)*8.,mod(seed.y*3.2+time*(.02+seed.z*.03),3.2),(seed.z-.65)*7.);
        alpha=1.;
        if(emitter>=0.){
          int i=int(emitter);vec4 base=emitters[i];float h=fract(seed.y+time*.16);
          center=base.xyz+vec3((seed.x-.5)*.35*h,h,(seed.z-.5)*.35*h)*base.w;
          alpha=strength[i]*(1.-h);
        }
        vec4 eye=modelViewMatrix*vec4(center,1.);eye.xy+=position.xy*(.008+.014*seed.y);gl_Position=projectionMatrix*eye;}`,
      fragmentShader:`uniform vec3 tint;uniform float opacity;varying vec2 p;varying float alpha;
        void main(){gl_FragColor=vec4(tint,opacity*alpha*exp(-24.*dot(p,p)));
        #include <colorspace_fragment>
      }`
    }));
    this.motes.frustumCulled=false;
    scene.add(this.motes);
  }
  setImmersion(value) {
    this.immersion=value;
    this.floor.visible=value>0;
    this.floor.material.uniforms.opacity.value=value;
    this.motes.material.uniforms.opacity.value=.3+.25*value;
  }
  update(dt,time,quality='High',global=1){
    this.floor.material.uniforms.opacity.value=this.immersion*global;
    this.motes.visible=quality!=='Low';
    this.motes.geometry.instanceCount=quality==='High'?256:96;
    this.motes.material.uniforms.time.value=time;
    this.motes.material.uniforms.opacity.value=(.3+.25*this.immersion)*global;
  }
}

export class WindowBeams {
  constructor(workspace,wall,graph,detail,header,glow) {
    const cone = new THREE.CylinderGeometry(.38,.025,1,24,1,true);
    const footprint = new THREE.PlaneGeometry(1,1);
    this.workspace=workspace;
    this.point=new THREE.Vector3();
    this.scale=new THREE.Vector3();
    this.items = [[wall.group,'wall',-2],[graph.root,'graph',0],[detail.root,'detail',0],[header.mesh,'header',0]].map(([anchor,name,zOffset])=>{
      const beam=new THREE.Mesh(cone,new THREE.ShaderMaterial({
        transparent:true,depthWrite:false,blending:THREE.AdditiveBlending,
        uniforms:{opacity:{value:1},tint:{value:new THREE.Color(HOLO.cyan)}},
        vertexShader:`varying vec2 p;void main(){p=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
        fragmentShader:`uniform vec3 tint;uniform float opacity;varying vec2 p;varying float alpha;
        void main(){float shaft=.016+.04*pow(abs(cos(p.x*12.566)),14.);
        gl_FragColor=vec4(tint,shaft*(1.-smoothstep(.05,1.,p.y))*opacity);
        #include <colorspace_fragment>
        }`,
      }));
      const pool=new THREE.Mesh(footprint,new THREE.MeshBasicMaterial({map:glow,color:HOLO.cyan,transparent:true,depthWrite:false,blending:THREE.AdditiveBlending}));
      pool.rotation.x=-Math.PI/2;
      workspace.add(beam,pool);
      return {anchor,name,zOffset,beam,pool};
    });
  }
  update(mr,quality,environment){
    this.workspace.getWorldScale(this.scale);
    let i=0;
    const floor=mr.contactY || 0;
    for(const {anchor,name,zOffset,beam,pool} of this.items){
      const height=Math.max(.14,(name==='wall'?1.35:anchor.position.y)-floor);
      beam.visible=anchor.visible && quality!=='Low';pool.visible=anchor.visible;
      pool.position.set(anchor.position.x,floor+.005,anchor.position.z+zOffset);
      beam.position.copy(pool.position);beam.position.y+=height/2;beam.scale.y=height;
      beam.material.uniforms.opacity.value=mr.opacity(name);
      pool.material.opacity=.35*mr.opacity(name);
      this.point.copy(pool.position).applyMatrix4(this.workspace.matrixWorld);
      environment.emitters[i].set(this.point.x,this.point.y,this.point.z,height*this.scale.y);
      environment.strength[i++]=anchor.visible?mr.settings.windows[name]:0;
    }
  }
}
