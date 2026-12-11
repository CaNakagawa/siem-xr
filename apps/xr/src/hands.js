// Tracked hands: draws each hand as glowing joints (the browser does not draw hands in WebXR)
// and reports when the left palm is turned toward the face, which opens the filter menu.
//
// WebXR Hand Input gives 25 joint poses per hand. For every joint, -Z points along the bone
// toward the fingertip and -Y points out of the palm side, so the palm normal is the
// metacarpal joint's -Y axis.

import * as THREE from './three.js';
import { HOLO, glowTexture } from './scene/holo.js';
import { fingerCurl, rollAngle } from './dial.js';

const JOINTS = [
  'wrist',
  'thumb-metacarpal', 'thumb-phalanx-proximal', 'thumb-phalanx-distal', 'thumb-tip',
  'index-finger-metacarpal', 'index-finger-phalanx-proximal', 'index-finger-phalanx-intermediate', 'index-finger-phalanx-distal', 'index-finger-tip',
  'middle-finger-metacarpal', 'middle-finger-phalanx-proximal', 'middle-finger-phalanx-intermediate', 'middle-finger-phalanx-distal', 'middle-finger-tip',
  'ring-finger-metacarpal', 'ring-finger-phalanx-proximal', 'ring-finger-phalanx-intermediate', 'ring-finger-phalanx-distal', 'ring-finger-tip',
  'pinky-finger-metacarpal', 'pinky-finger-phalanx-proximal', 'pinky-finger-phalanx-intermediate', 'pinky-finger-phalanx-distal', 'pinky-finger-tip',
];
const PALM_OPEN = 0.72; // cosine between palm normal and the direction to the eyes
const PALM_CLOSE = 0.45;
const CURL_FINGERS = ['middle', 'ring', 'pinky']; // a pinch leaves these out, a fist curls them
const PALM_HOLD = 0.25; // seconds the palm must face you before the menu opens

export class Hands {
  constructor(renderer, scene) {
    this.hands = [0, 1].map((index) => {
      const hand = renderer.xr.getHand(index);
      hand.userData.handedness = null;
      hand.addEventListener('connected', (event) => {
        hand.userData.handedness = event.data.handedness;
        hand.userData.tracked = Boolean(event.data.hand);
      });
      hand.addEventListener('disconnected', () => { hand.userData.tracked = false; });
      scene.add(hand);

      const dots=new THREE.InstancedMesh(new THREE.IcosahedronGeometry(.007),new THREE.MeshBasicMaterial({color:HOLO.cyan,transparent:true}),JOINTS.length);
      dots.frustumCulled=false;
      const tip=new THREE.Sprite(new THREE.SpriteMaterial({map:glowTexture(),color:HOLO.ice,transparent:true,depthWrite:false,blending:THREE.AdditiveBlending}));
      tip.scale.setScalar(.047);
      const ring=new THREE.Mesh(new THREE.RingGeometry(.012,.015,48),new THREE.MeshBasicMaterial({color:HOLO.cyan,transparent:true,depthWrite:false,side:THREE.DoubleSide}));
      // The fingertip glow and pinch ring draw over panels, so you can see where you press.
      tip.material.depthTest=ring.material.depthTest=false;
      tip.renderOrder=ring.renderOrder=96;dots.renderOrder=90;
      dots.visible=tip.visible=ring.visible=false;
      scene.add(dots,tip,ring);
      return {hand,dots,tip,ring,fingertip:{position:new THREE.Vector3(),active:false,id:index},state:{active:false,handedness:null,wrist:new THREE.Vector3(),pinching:false,pinch:new THREE.Vector3(),pinchValid:false,
        // Wrist dials (0.9.3): the wrist's pose, its roll around the forearm and how closed the hand is.
        dialValid:false,wristQuat:new THREE.Quaternion(),forward:new THREE.Vector3(),handUp:new THREE.Vector3(),roll:0,curl:0}};
    });
    this.palm = { open: false, held: 0, position: new THREE.Vector3(), normal: new THREE.Vector3() };
    this.curlPoints = { knuckles: CURL_FINGERS.map(() => new THREE.Vector3()), tips: CURL_FINGERS.map(() => new THREE.Vector3()) };
    this.tmp = { head: new THREE.Vector3(), toHead: new THREE.Vector3(), a: new THREE.Vector3(), b: new THREE.Vector3() };
  }

  /** Per hand: tracked, handedness, wrist position, pinching (for swipes, swipe.js), pinch point (near grabs). */
  get states() { return this.hands.map((entry) => entry.state); }

  /** Index fingertips of the tracked hands, for pressing buttons directly (poke.js). */
  get fingertips() {
    return this.hands.map((entry) => entry.fingertip);
  }

  /** True when at least one hand is tracked (as opposed to controllers). */
  get active() {
    return this.hands.some(({ hand }) => hand.userData.tracked);
  }

  /** Wrist pose, roll and curl for the wrist dials (dial.js). */
  dialPose(joints, wrist, state) {
    const { knuckles, tips } = this.curlPoints;
    for (let i = 0; i < CURL_FINGERS.length; i++) {
      const knuckle = joints[`${CURL_FINGERS[i]}-finger-phalanx-proximal`], tip = joints[`${CURL_FINGERS[i]}-finger-tip`];
      if (!knuckle?.visible || !tip?.visible) return;
      knuckle.getWorldPosition(knuckles[i]);
      tip.getWorldPosition(tips[i]);
    }
    wrist.getWorldQuaternion(state.wristQuat);
    // Joint axes: -Z along the bone toward the fingers, -Y out of the palm.
    state.forward.set(0, 0, -1).applyQuaternion(state.wristQuat);
    state.handUp.set(0, 1, 0).applyQuaternion(state.wristQuat);
    state.roll = rollAngle(state.forward, state.handUp);
    state.curl = fingerCurl(state.wrist, knuckles, tips);
    state.dialValid = true;
  }

  update(dt, camera, opacity=1) {
    let left = null;
    for (const { hand, dots, tip, ring, fingertip, state } of this.hands) {
      fingertip.active = false;
      state.active = false;
      state.pinchValid = false;
      state.dialValid = false;
      const joints = hand.joints || {};
      const wrist = joints.wrist;
      const tracked = hand.userData.tracked && wrist && wrist.visible;
      dots.visible=Boolean(tracked);
      const index=joints['index-finger-tip'],thumb=joints['thumb-tip'];
      tip.visible=Boolean(tracked && index?.visible);
      ring.visible=Boolean(tip.visible && thumb?.visible);
      if(!tracked)continue;
      state.active=true;state.handedness=hand.userData.handedness;wrist.getWorldPosition(state.wrist);
      state.pinching=Boolean(index?.visible && thumb?.visible && index.getWorldPosition(this.tmp.a).distanceTo(thumb.getWorldPosition(this.tmp.b))<.03);
      // Where the thumb and index meet: the point a near grab holds (gestures.js).
      if(index?.visible && thumb?.visible){state.pinch.copy(index.getWorldPosition(this.tmp.a)).add(thumb.getWorldPosition(this.tmp.b)).multiplyScalar(.5);state.pinchValid=true;}
      let count=0;
      for(const name of JOINTS){
        const joint=joints[name];
        if(joint?.visible)dots.setMatrixAt(count++,joint.matrixWorld);
      }
      dots.count=count;dots.instanceMatrix.needsUpdate=true;dots.material.opacity=.8*opacity;
      if(tip.visible){index.getWorldPosition(tip.position);fingertip.position.copy(tip.position);fingertip.active=true;}
      tip.material.opacity=.8*opacity;
      if(ring.visible){
        const separation=thumb.getWorldPosition(this.tmp.a).distanceTo(tip.position);
        const strength=THREE.MathUtils.clamp((.065-separation)/.045,0,1);
        ring.position.copy(tip.position);camera.getWorldQuaternion(ring.quaternion);
        ring.geometry.setDrawRange(0,Math.max(1,Math.round(strength*48))*6);
        ring.material.opacity=opacity;
      }
      this.dialPose(joints, wrist, state);
      if (hand.userData.handedness === 'left') left = joints;
    }

    const palm = this.palm;
    const metacarpal = left?.['middle-finger-metacarpal'];
    if (!metacarpal || !metacarpal.visible) {
      palm.open = false;
      palm.held = 0;
      return palm;
    }
    palm.position.setFromMatrixPosition(metacarpal.matrix);
    palm.normal.set(0, -1, 0).transformDirection(metacarpal.matrix);
    camera.getWorldPosition(this.tmp.head);
    this.tmp.toHead.subVectors(this.tmp.head, palm.position).normalize();
    const facing = palm.normal.dot(this.tmp.toHead);
    if (palm.open) {
      if (facing < PALM_CLOSE) { palm.open = false; palm.held = 0; }
    } else if (facing > PALM_OPEN) {
      palm.held += dt;
      if (palm.held >= PALM_HOLD) palm.open = true;
    } else {
      palm.held = 0;
    }
    return palm;
  }
}
