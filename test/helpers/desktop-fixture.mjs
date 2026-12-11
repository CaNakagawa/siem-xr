// Test transport only. No socket, credentials or workstation capture.
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function installDesktopFixture(directory) {
  await mkdir(directory,{recursive:true,mode:0o700});
  const program = join(directory,'rdp-client');
  await writeFile(program, `#!${process.execPath}
const fs = require('node:fs');
const width=1024,height=640, frame=Buffer.alloc(width*height*3);
function send(active) {
  for(let y=0;y<height;y++)for(let x=0;x<width;x++){
    const box=x>310 && x<714 && y>222 && y<418, i=(y*width+x)*3;
    frame[i]=box?(active?86:45):12;frame[i+1]=box?145:30;frame[i+2]=box?166:47;
  }
  let offset=0;
  while(offset<frame.length)offset+=fs.writeSync(3,frame,offset,frame.length-offset);
}
// With --login, record what arrived on fd 4 (test data only), as the real helper would use it.
if(process.argv.includes('--login')){const [user,password,rest]=fs.readFileSync(4).toString('utf8').split('\\0');
  fs.writeFileSync(require('node:path').join(__dirname,'login-seen.json'),JSON.stringify({user,password,rest,argv:process.argv.slice(2)}));}
send(false);process.stdin.on('data',()=>send(true));
`,{mode:0o700});
  await writeFile(join(directory,'rdp-client.features'),'login\n',{mode:0o600});
  return program;
}
