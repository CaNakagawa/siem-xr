// SEC-PRIV-010: internal addresses written in IPv6 forms must count as private, so they are
// never sent to AbuseIPDB or VirusTotal (hunt.mjs refuses external lookups for private IPs).

import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIp, validIndicator } from '../services/gateway/src/hunt.mjs';

test('IPv6 forms of internal addresses are private', () => {
  const internal = [
    '::ffff:a00:1', // IPv4-mapped 10.0.0.1
    '::ffff:7f00:1', // IPv4-mapped 127.0.0.1
    '::ffff:a9fe:1', // IPv4-mapped 169.254.0.1
    '::ffff:10.0.0.5', // dotted tail, as a SIEM row may carry it
    '::', '0::1', '0:0:0:0:0:0:0:1', '::1',
    'fec0::1', 'ff02::1', 'fe90::1', 'febf::1', 'fe80::1%eth0',
    'fc00::1', 'fd12:3456::1',
    '64:ff9b::a00:1', // NAT64 of 10.0.0.1
    '64:ff9b:1::1', // local-use NAT64
    '2002:a00:1::1', // 6to4 of 10.0.0.1
    '2001:db8::1', // documentation
    '::a00:1', // IPv4-compatible (deprecated)
  ];
  for (const ip of internal) assert.equal(isPrivateIp(ip), true, ip);
});

test('global IPv6 addresses and public IPv4 inside IPv6 stay public', () => {
  for (const ip of ['2606:4700:4700::1111', '2a00:1450:4001::200e', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::1', '2001:0:4136:e378::1']) {
    assert.equal(isPrivateIp(ip), false, ip);
  }
});

test('text that is not an IPv6 address is not a valid indicator and never public', () => {
  for (const value of [':::', '1:::2', '1::2::3', '12345::1', '1:2:3:4:5:6:7:8:9', ':1:2:3:4:5:6:7']) {
    assert.equal(validIndicator('ip', value), false, value);
    assert.equal(isPrivateIp(value), true, value);
  }
  for (const value of ['::1', '2606:4700::1', 'fe80::1', '::ffff:a00:1']) assert.equal(validIndicator('ip', value), true, value);
});
