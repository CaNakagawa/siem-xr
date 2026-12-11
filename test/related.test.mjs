// Investigation: related alerts by indicator (IOC) and technique (IOA), open ones first, dashed
// lines only for open alerts, and the opening hunts chosen from the alert's indicators.

import test from 'node:test';
import assert from 'node:assert/strict';
import { relatedAlerts, openingHunts } from '../apps/xr/src/scene/related.js';

const alert = (id, { severity = 'medium', status = 'open', entities = [], techniques = [], time = '2026-10-27T20:00:00Z' } = {}) => ({ id, title: id, severity, status, entities, techniques, time, source: 'splunk' });
const host = (value) => ({ type: 'host', value });

test('related alerts: shared indicators and techniques, focus left out, open first', () => {
  const focus = alert('a', { entities: [host('WS-0494'), { type: 'user', value: 'svc_hlprdesk' }], techniques: ['T1486'] });
  const alerts = [
    focus,
    alert('b', { severity: 'critical', entities: [host('WS-0494')] }),
    alert('c', { severity: 'critical', status: 'closed', entities: [host('WS-0494'), { type: 'user', value: 'svc_hlprdesk' }] }),
    alert('d', { severity: 'high', techniques: ['T1486'], entities: [host('FS-01')] }),
    alert('e', { entities: [host('FS-02')], techniques: ['T1041'] }),
  ];
  const result = relatedAlerts({ focusIds: ['a'], indicatorKeys: ['host:WS-0494', 'user:svc_hlprdesk'], techniques: ['T1486'], alerts });
  assert.deepEqual(result.list.map((item) => item.alert.id), ['b', 'd', 'c'], 'open first, then shared count and severity; unrelated left out');
  assert.equal(result.total, 3);
  assert.deepEqual(result.list.find((item) => item.alert.id === 'd').techniques, ['T1486'], 'IOA by technique');
  assert.deepEqual(result.byIndicator.get('host:WS-0494').map((a) => a.id), ['b'], 'closed alerts get no dashed line');
  assert.equal(result.byIndicator.has('user:svc_hlprdesk'), false);
  assert.equal(result.list.find((item) => item.alert.id === 'c').open, false);
});

test('opening hunts follow the alert indicators, at most four', () => {
  const hunts = openingHunts(alert('x', { entities: [{ type: 'user', value: 'u' }, host('H'), { type: 'process', value: 'p.exe' }, { type: 'ip', value: '10.0.0.1' }, { type: 'domain', value: 'd.example' }] }));
  assert.deepEqual(hunts.map((h) => h.id), ['host.processes', 'process.tree', 'user.logons', 'ip.connections']);
  assert.deepEqual(hunts[0].entity, { type: 'host', value: 'H' });
  assert.deepEqual(openingHunts(alert('y')), []);
});
