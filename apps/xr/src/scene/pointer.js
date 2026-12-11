import * as THREE from '../three.js';
import { HOLO } from './theme.js';

export function gradientRay() {
  const geometry=new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(),new THREE.Vector3(0,0,-1)]);
  const colors=new Float32Array(6);
  new THREE.Color(HOLO.grid).toArray(colors,0);new THREE.Color(HOLO.ice).toArray(colors,3);
  geometry.setAttribute('color',new THREE.BufferAttribute(colors,3));
  const ray=new THREE.Line(geometry,new THREE.LineBasicMaterial({vertexColors:true,transparent:true,depthWrite:false,blending:THREE.AdditiveBlending}));
  ray.raycast=()=>{};
  ray.renderOrder=90; // after the panels, so the ray is never painted over
  return ray;
}

export class TargetReticle {
  constructor(scene) {
    this.root=new THREE.Group();scene.add(this.root);
    const material=new THREE.MeshBasicMaterial({color:HOLO.ice,transparent:true,depthTest:false,depthWrite:false,side:THREE.DoubleSide});
    this.dot=new THREE.Mesh(new THREE.RingGeometry(.008,.011,32),material);
    const geometry=new THREE.BufferGeometry().setFromPoints([
      new THREE.Vector3(-.5,-.5,0),new THREE.Vector3(.5,-.5,0),new THREE.Vector3(.5,.5,0),new THREE.Vector3(-.5,.5,0)
    ]);
    this.border=new THREE.LineLoop(geometry,new THREE.LineBasicMaterial({color:HOLO.cyan,transparent:true,depthTest:false,depthWrite:false}));
    this.dot.renderOrder=this.border.renderOrder=95;
    this.root.add(this.dot,this.border);this.root.visible=false;
  }
  update(hit,camera,opacity) {
    this.root.visible=Boolean(hit);
    if(!hit)return;
    this.dot.position.copy(hit.point);camera.getWorldQuaternion(this.dot.quaternion);
    this.dot.scale.setScalar(Math.min(2,Math.max(.55,hit.distance)));
    this.dot.material.opacity=opacity;
    const object=hit.object, params=object.geometry.parameters;
    object.getWorldPosition(this.border.position);object.getWorldScale(this.border.scale);
    if(params.width && params.height) {
      object.getWorldQuaternion(this.border.quaternion);
      this.border.scale.x*=params.width;this.border.scale.y*=params.height;
    } else {
      this.border.quaternion.copy(this.dot.quaternion);this.border.scale.multiplyScalar(2.3);
    }
    this.border.material.opacity=.88*opacity;
  }
}
