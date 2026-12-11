import test from 'node:test';
import assert from 'node:assert/strict';
import {pairingOrigin} from '../services/gateway/src/qr.mjs';
test('QR Wi-Fi links require HTTPS and adb uses the actual forwarded port',()=>{
  assert.equal(pairingOrigin('https://lab.test:8443/',8780,false),'https://lab.test:8443');
  assert.equal(pairingOrigin('',9100,true),'http://localhost:9100');
  for(const unsafe of ['', 'http://lab.test', 'https://0.0.0.0', 'https://user@lab.test','https://lab.test/path','https://lab.test/?secret','https://lab.test/#token'])
    assert.throws(()=>pairingOrigin(unsafe,8780,false));
  assert.throws(()=>pairingOrigin('https://lab.test',8780,true));
});
