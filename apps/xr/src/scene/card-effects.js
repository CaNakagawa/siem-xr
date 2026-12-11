// One reusable transition silhouette and particle trail. The actual alert stays pickable in its slot.
import * as THREE from '../three.js';
import { alertCardTexture, STATUS_COLORS } from './textures.js';
import { HOLO, MOTION } from './theme.js';
import { glowTexture } from './holo.js';

export class CardEffects {
  constructor(parent, geometry) {
    this.root = new THREE.Group();
    parent.add(this.root);
    this.ghost = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({ transparent:true, depthWrite:false }));
    this.root.add(this.ghost);
    this.positions = new Float32Array(48 * 3);
    const trail = new THREE.BufferGeometry();
    trail.setAttribute('position',new THREE.BufferAttribute(this.positions,3).setUsage(THREE.DynamicDrawUsage));
    this.dust = new THREE.Points(trail,new THREE.PointsMaterial({ color:HOLO.cyan, size:0.017, map:glowTexture(), transparent:true, depthWrite:false, blending:THREE.AdditiveBlending }));
    this.dust.frustumCulled = false;
    this.root.add(this.dust);
    this.root.visible = false;
    this.direction = new THREE.Vector3();
  }
  play(mesh, kind, reverse = false, velocity) {
    this.kind = kind;
    this.reverse = reverse;
    this.age = 0;
    this.root.position.copy(mesh.position);
    this.root.quaternion.copy(mesh.quaternion);
    this.root.visible = true;
    this.direction.set(kind === 'acknowledged' ? 0.42 : 0, kind === 'escalated' ? 0.46 : 0, 0.015);
    if (velocity) this.direction.copy(velocity).clampLength(0.2,0.7);
    this.ghost.material.map?.dispose();
    this.ghost.material.map = alertCardTexture(mesh.userData.alert);
    this.ghost.material.needsUpdate = true;
    this.dust.material.color.set(STATUS_COLORS[kind] || HOLO.cyan);
  }
  update(dt, opacity, trails = true) {
    if (!this.root.visible) return;
    this.age += dt;
    const fraction = Math.min(1,this.age / MOTION.arrival);
    const p = this.reverse ? 1-fraction : fraction;
    this.ghost.position.copy(this.direction).multiplyScalar(p);
    this.ghost.scale.set(1,this.kind === 'closed' ? Math.max(0.015,1-p) : 1,1);
    this.ghost.material.opacity = (1-p)*opacity;
    this.dust.visible = trails;
    this.dust.material.opacity = Math.sin(p*Math.PI)*opacity;
    if (trails) {
      const attr = this.dust.geometry.attributes.position;
      for (let i=0;i<attr.count;i++) {
        const k=i/(attr.count-1), travel=p*k;
        const spread=this.kind === 'acknowledged' ? p*0.14 : 0.025;
        attr.setXYZ(i,this.direction.x*travel+Math.sin(i*2.3)*spread,
          this.direction.y*travel+Math.cos(i*3.4)*spread,(1-k)*0.01);
      }
      attr.needsUpdate = true;
    }
    if (fraction === 1) this.root.visible = false;
  }
}
