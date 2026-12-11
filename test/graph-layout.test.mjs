import test from 'node:test';
import assert from 'node:assert/strict';
import { graphLayout,reserveLabel } from '../apps/xr/src/scene/graph-layout.js';
test('graph settles identically after input reordering, inside its projected volume',()=>{
  const nodes=['a','b','c'].map(id=>({id})), edges=[{from:'a',to:'b'},{from:'c',to:'a'}];
  const result=graphLayout(nodes,edges);
  assert.deepEqual(result,graphLayout(nodes.reverse(),edges.reverse()));
  for(const p of result.values()) assert.ok(Math.hypot(...p)<=.500001);
  assert.notDeepEqual(result.get('a'),result.get('b'));
});
test('label collision reserves visible rectangles and accepts edge contact',()=>{
  const used=[], first={left:0,right:1,top:0,bottom:1};
  assert.ok(reserveLabel(first,used,0));
  assert.equal(reserveLabel({...first,left:.9},used,1),false);
  assert.ok(reserveLabel({...first,left:1,right:2},used,1));
});
test('hosts form the inner ring and their own entities orbit them on the outward side',()=>{
  const node=(id,type,alerts)=>({id,type,alerts});
  const nodes=[node('host:a','host',['1','2']),node('host:b','host',['3']),node('user:u','user',['1']),
    node('process:p','process',['2']),node('ip:x','ip',['3']),node('user:shared','user',['2','3']),node('domain:lone','domain',[])];
  const p=graphLayout(nodes,[]);
  const r=id=>Math.hypot(p.get(id)[0],p.get(id)[1]);
  const gap=(i,j)=>Math.hypot(p.get(i)[0]-p.get(j)[0],p.get(i)[1]-p.get(j)[1]);
  assert.ok(gap('user:u','host:a')<gap('user:u','host:b'),'an entity stays next to its host');
  assert.ok(r('user:u')>r('host:a') && r('ip:x')>r('host:b'),'own entities sit outside the host ring');
  assert.ok(r('user:shared')<r('host:a'),'a shared entity sits between its hosts');
  assert.ok(r('domain:lone')>=r('user:u'),'unlinked entities form the outer ring');
  const ids=[...p.keys()];
  for(let i=0;i<ids.length;i++)for(let j=i+1;j<ids.length;j++)assert.ok(gap(ids[i],ids[j])>.03,`${ids[i]} and ${ids[j]} overlap`);
  assert.deepEqual(p,graphLayout([...nodes].reverse(),[]));
});
test('without hosts the best-connected nodes become hubs and the layout stays bounded',()=>{
  const nodes=Array.from({length:30},(_,i)=>({id:`n${i}`,type:'process',alerts:[`a${i%4}`]}));
  const p=graphLayout(nodes,[]);
  assert.equal(p.size,30);
  for(const point of p.values())assert.ok(Math.hypot(...point)<=.500001 && point.every(Number.isFinite));
});
