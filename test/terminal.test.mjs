import test from 'node:test';
import assert from 'node:assert/strict';
import { Terminal, keyBytes } from '../apps/xr/src/terminal.js';
import { mergeHuntGraph, tableWindow } from '../apps/xr/src/scene/hunt-graph.js';

test('the terminal handles text, line endings, colours, erase, and split escape sequences', () => {
  const term = new Terminal(20, 4);
  term.write('hello\r\nwor');
  term.write('ld\x1b[1;3');
  term.write('2mX\x1b[0m!\r\n');
  assert.equal(term.line(0), 'hello');
  assert.equal(term.line(1), 'worldX!');
  assert.equal(term.grid[1][5].bold, true);
  assert.notEqual(term.grid[1][5].fg, term.grid[1][6].fg);
  term.write('abc\b\b\x1b[K');
  assert.equal(term.line(2), 'a');
  term.write('\x1b]0;title\x07\x1b[?2004hz');
  assert.equal(term.line(2), 'az', 'OSC and private modes draw nothing');
  term.write('\r\n1\r\n2\r\n3');
  assert.equal(term.line(3), '3', 'scrolls at the bottom');
  term.write('\x1b[2J\x1b[H*');
  assert.equal(term.line(0), '*');
});

test('keys map to terminal bytes, with Ctrl letters as control codes', () => {
  assert.equal(keyBytes('Enter'), '\r');
  assert.equal(keyBytes('ArrowUp'), '\x1b[A');
  assert.equal(keyBytes('c', { ctrl: true }), '\x03');
  assert.equal(keyBytes('F5'), '');
});

test('hunt results grow one investigation graph without duplicates', () => {
  const first = mergeHuntGraph(null, { hunt: 'ip.devices', subject: { type: 'ip', value: '10.0.0.1' }, rows: [{ entities: [{ type: 'host', value: 'A' }, { type: 'ip', value: '10.0.0.2' }] }] });
  assert.equal(first.nodes.length, 3);
  assert.ok(first.edges.some((e) => e.from === 'host:A' && e.to === 'ip:10.0.0.1'), 'links point from host to address (who acts on whom)');
  const second = mergeHuntGraph(first, { hunt: 'host.logons', subject: { type: 'host', value: 'A' }, rows: [{ entities: [{ type: 'user', value: 'u' }] }] });
  assert.equal(second.nodes.length, 4);
  assert.equal(second.runs, 2);
  assert.equal(new Set(second.edges.map((e) => [e.from, e.to].sort().join())).size, second.edges.length);
  assert.deepEqual(tableWindow(30, 26, 13), { start: 17, end: 30, canUp: true, canDown: false });
});

test('hunt links follow the flow: process to address to domain, parent process to child', () => {
  const connections = mergeHuntGraph(null, { hunt: 'ip.connections', subject: { type: 'ip', value: '203.0.113.45' }, rows: [{ entities: [
    { type: 'host', value: 'WS' }, { type: 'ip', value: '10.0.0.5' }, { type: 'ip', value: '203.0.113.45' }, { type: 'domain', value: 'c2.example' }, { type: 'process', value: 'powershell.exe' }] }] });
  const has = (from, to) => connections.edges.some((e) => e.from === from && e.to === to);
  assert.ok(has('host:WS', 'process:powershell.exe') && has('process:powershell.exe', 'ip:10.0.0.5') && has('ip:10.0.0.5', 'ip:203.0.113.45') && has('ip:203.0.113.45', 'domain:c2.example'));
  const tree = mergeHuntGraph(null, { hunt: 'process.tree', tree: true, subject: { type: 'process', value: 'b.exe' }, rows: [
    { depth: 0, entities: [{ type: 'process', value: 'a.exe' }] }, { depth: 1, entities: [{ type: 'process', value: 'b.exe' }] },
    { depth: 2, entities: [{ type: 'process', value: 'c.exe' }] }, { depth: 2, entities: [{ type: 'process', value: 'd.exe' }] }] });
  const edge = (from, to) => tree.edges.some((e) => e.from === `process:${from}` && e.to === `process:${to}`);
  assert.ok(edge('a.exe', 'b.exe') && edge('b.exe', 'c.exe') && edge('b.exe', 'd.exe') && !edge('c.exe', 'd.exe'));
});
