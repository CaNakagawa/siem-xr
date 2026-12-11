// Hunt panels: one canvas window that draws whichever hunt view the controller gives it
// (indicators of an alert, hunt options for an indicator, results as a table or a process
// tree, the Hunt mode console with standard searches and a lookup keyboard). Every button is a
// rectangle on the canvas; a tap (ray or fingertip) is mapped back through its texture
// coordinates. Search results are drawn as text on the canvas, never as HTML.

import { t } from '../i18n.js';
import * as THREE from '../three.js';
import { HOLO, FONT, ENTITY_COLORS, SEVERITY_COLORS, SURFACE } from './theme.js';
import { makeHalo } from './holo.js';
import { LOOKUPS, tableWindow, windowLabel } from './hunt-graph.js';
import { pivotSub } from '../indicator-guide.js';
import { drawIcon, iconKind } from './icons.js';
import { layoutWorkflow, visibleLayers, END } from './workflow-math.js';

const BASE_W = 1024, H = 1152;
const WIDE_W = 1638; // the results panel widened (Wide): 1.6 times, same text size
// The canvas width of the panel being drawn: every draw sets it first (one panel draws at a time).
let W = BASE_W;
const MONO = HOLO.mono;
const ROW_H = 58;
/** A standard search's second line: its ATT&CK tactic and group, or why it cannot run. */
const standardSub = (search) => (search.available === false ? search.reason || 'no source' : `${search.tacticCode ? `${search.tacticCode} · ` : ''}${search.group}${search.custom ? ' · custom' : ''}`);
const VISIBLE_ROWS = 12;
const KEYS = ['1234567890', 'qwertyuiop', 'asdfghjkl.', 'zxcvbnm-_@'];

// Workflow colours: the kind of step (border) and the state of the run (mark, fade). None of them
// is a severity colour (an orange ACTION read as a high alert).
const WF_KIND = {
  hunt: { label: 'HUNT', long: 'HUNT · SIEM XR runs the search', color: HOLO.violet, fill: 'rgba(176, 124, 255, 0.30)' },
  ask: { label: 'DECIDE', long: 'DECISION · you answer', color: HOLO.cyanCss, fill: 'rgba(63, 216, 255, 0.22)' },
  action: { label: 'ACTION', long: 'ACTION · you do it outside SIEM XR', color: HOLO.ice, fill: 'rgba(234, 248, 255, 0.18)' },
  note: { label: 'NOTE', long: 'NOTE · written into the case', color: HOLO.accent, fill: 'rgba(123, 224, 168, 0.26)' },
  end: { label: 'END', long: 'END', color: HOLO.dim, fill: 'rgba(127, 169, 196, 0.2)' },
};
const WF_STATE = {
  done: { mark: '✓', alpha: 1 }, skipped: { mark: '↷', alpha: 0.8 }, current: { mark: '●', alpha: 1 },
  next: { mark: '○', alpha: 1 }, pending: { mark: '○', alpha: 0.85 }, bypassed: { mark: '·', alpha: 0.4 }, idle: { mark: '○', alpha: 1 },
};
const WF_EDGE = {
  taken: { color: HOLO.accent, width: 4 }, next: { color: HOLO.cyanCss, width: 3, dash: [10, 6] },
  open: { color: 'rgba(127, 169, 196, 0.7)', width: 2 }, closed: { color: 'rgba(74, 98, 117, 0.5)', width: 1.5 },
};
function arrowHead(ctx, x, y, angle) {
  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.lineTo(x - 14 * Math.cos(angle - 0.45), y - 14 * Math.sin(angle - 0.45));
  ctx.lineTo(x - 14 * Math.cos(angle + 0.45), y - 14 * Math.sin(angle + 0.45));
  ctx.closePath();
  ctx.fill();
}

export class HuntPanel {
  constructor(parent, name, { width = 0.8 } = {}) {
    this.name = name;
    this.width = width;
    this.height = width * (H / BASE_W);
    this.cw = BASE_W; // canvas width: BASE_W, or WIDE_W when the results are widened
    this.root = new THREE.Group();
    this.root.name = `hunt-${name}`;
    parent.add(this.root);
    this.canvas = document.createElement('canvas');
    this.canvas.width = BASE_W;
    this.canvas.height = H;
    this.ctx = this.canvas.getContext('2d');
    this.texture = new THREE.CanvasTexture(this.canvas);
    this.texture.colorSpace = THREE.SRGBColorSpace;
    this.texture.anisotropy = 4;
    this.mesh = new THREE.Mesh(new THREE.PlaneGeometry(this.width, this.height), new THREE.MeshBasicMaterial({ map: this.texture, transparent: true }));
    this.mesh.userData = { kind: 'hunt', panel: this };
    this.root.add(this.mesh);
    this.halo = makeHalo(this.width, this.height, HOLO.cyan, 0.3);
    this.mesh.add(this.halo);
    // Grab bar over the title line: move the window from here.
    this.bar = new THREE.Mesh(new THREE.PlaneGeometry(this.width * 0.7, this.height * 0.07), new THREE.MeshBasicMaterial({ visible: false }));
    this.bar.position.set(-this.width * 0.12, this.height * 0.465, 0.004);
    this.bar.userData = { kind: 'huntBar', window: name };
    this.root.add(this.bar);
    this.regions = [];
    this.opacity = 1;
    this.view = { kind: 'idle' };
    this.draw();
  }

  get targets() { return this.root.visible ? [this.bar, this.mesh] : []; }

  show(view) { this.view = view; this.draw(); }

  tap(uv) {
    if (!uv) return;
    const x = uv.x * (this.cw || BASE_W), y = (1 - uv.y) * H;
    const hit = this.regions.find((r) => !r.disabled && x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h);
    hit?.action();
  }

  setOpacity(value) {
    this.opacity = value;
    this.mesh.material.opacity = value;
    this.mesh.material.depthWrite = value > 0.98;
  }

  update(dt, time, lit) {
    this.halo.material.opacity = (lit ? 0.8 : 0.25 + 0.05 * Math.sin(time * 1.3)) * this.opacity;
  }

  // ---- drawing kit -------------------------------------------------------------------------

  text(value, x, y, { size = 28, color = HOLO.ice, weight = 500, mono = false, max = W - x - 40, align = 'left' } = {}) {
    const ctx = this.ctx;
    ctx.font = `${weight} ${size}px ${mono ? MONO : FONT}`;
    ctx.fillStyle = color;
    ctx.textAlign = align;
    let s = String(t(value) ?? '');
    if (ctx.measureText(s).width > max) {
      while (s && ctx.measureText(`${s}…`).width > max) s = s.slice(0, -1);
      s += '…';
    }
    ctx.fillText(s, x, y);
    ctx.textAlign = 'left';
  }

  button(x, y, w, h, label, action, { sub, color = HOLO.cyanCss, disabled = false, active = false, size = 28, mono = false } = {}) {
    const ctx = this.ctx;
    ctx.beginPath();
    ctx.roundRect(x + 3, y + 3, w - 6, h - 6, 12);
    ctx.fillStyle = active ? color : disabled ? 'rgba(20, 32, 44, 0.6)' : SURFACE.buttonFill;
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = disabled ? HOLO.disabled : color;
    ctx.stroke();
    const ink = active ? HOLO.ink : disabled ? HOLO.disabled : HOLO.ice;
    if (sub) {
      this.text(label, x + 18, y + h / 2 - 2, { size, color: ink, weight: 600, max: w - 30, mono });
      this.text(sub, x + 18, y + h / 2 + 26, { size: 20, color: active ? HOLO.ink : HOLO.dim, max: w - 30, mono: true });
    } else {
      this.text(label, x + w / 2, y + h / 2 + size * 0.35, { size, color: ink, weight: 600, max: w - 16, align: 'center', mono });
    }
    this.regions.push({ x, y, w, h, action, disabled });
  }

  header(eyebrow, title, color = HOLO.cyanCss) {
    const ctx = this.ctx;
    ctx.clearRect(0, 0, W, H);
    ctx.beginPath();
    ctx.roundRect(4, 4, W - 8, H - 8, 26);
    ctx.fillStyle = HOLO.glass;
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = color;
    ctx.stroke();
    this.text(eyebrow, 40, 52, { size: 22, color, weight: 600, mono: true });
    this.text('drag here to move', W - 40, 52, { size: 18, color: HOLO.disabled, mono: true, align: 'right' });
    this.text(title, 40, 104, { size: 38, weight: 700 });
    ctx.fillStyle = SURFACE.divider;
    ctx.fillRect(40, 124, W - 80, 2);
  }

  chip(entity, x, y) {
    const color = ENTITY_COLORS[entity.type] || HOLO.cyanCss;
    drawIcon(this.ctx, iconKind(entity.type, entity.value), x + 14, y - 8, 30, color);
    this.text(entity.type.toUpperCase(), x + 34, y, { size: 20, color, weight: 700, mono: true });
  }

  // ---- views -------------------------------------------------------------------------------

  /** Widen the panel sideways (long command lines, times): more canvas, same text size. */
  setWide(on) {
    const cw = on ? WIDE_W : BASE_W;
    if (cw === this.cw) return;
    this.cw = cw;
    this.canvas.width = cw;
    this.texture.dispose(); // a new size needs a new GPU texture
    this.mesh.scale.x = cw / BASE_W;
    this.draw();
  }

  get wide() { return this.cw === WIDE_W; }

  draw() {
    W = this.cw || BASE_W;
    this.regions = [];
    const v = this.view;
    const views = { idle: this.idle, details: this.details, indicators: this.indicators, pivots: this.pivots, loading: this.loading, error: this.error, results: this.results, row: this.row, triage: this.triage, console: this.console, add: this.add, related: this.related, playbook: this.playbook, playbooks: this.playbooks, workflow: this.workflow };
    (views[v.kind] || this.idle).call(this, v);
    this.texture.needsUpdate = true;
  }

  idle(v) {
    this.header('// HUNT', 'Pick an alert or an entity');
    this.text('Selecting an alert lists its indicators here; tap one for hunt options.', 40, 172, { size: 24, color: HOLO.dim });
    this.text('Or start from a standard search:', 40, 222, { size: 24, color: HOLO.dim });
    (v.standard || []).slice(0, 10).forEach((search, i) => {
      const off = search.available === false;
      const sub = standardSub(search);
      this.button(40 + (i % 2) * 476, 250 + Math.floor(i / 2) * 92, 468, 84, search.label, () => v.onSearch?.(search), { sub, size: 24, disabled: off });
    });
    if (v.pages > 1) {
      this.button(40, 724, 120, 64, '◀', () => v.onPage?.(-1), { size: 28 });
      this.text(`page ${v.page + 1} of ${v.pages}`, W / 2, 764, { size: 22, color: HOLO.dim, mono: true, align: 'center' });
      this.button(W - 160, 724, 120, 64, '▶', () => v.onPage?.(1), { size: 28 });
    }
    this.button(40, H - 120, W - 80, 84, 'Open Hunt mode', () => v.onHuntMode?.(), { color: HOLO.violet, size: 30 });
  }

  indicators(v) {
    this.header('// INDICATORS', v.alert?.title || 'Alert', SEVERITY_COLORS[v.alert?.severity] || HOLO.cyanCss);
    this.text('Tap an indicator for hunt options.', 40, 172, { size: 24, color: HOLO.dim });
    const room = (v.onPlaybook ? 7 : 9) - (v.onTriage ? 1 : 0);
    const entities = v.entities || [];
    entities.slice(0, room).forEach((entity, i) => {
      const y = 200 + i * 92;
      this.button(40, y, W - 80, 84, '', () => v.onPick?.(entity));
      this.chip(entity, 64, y + 52);
      // How many other open alerts name it: the first sign that it is not alone.
      const others = v.otherOpen?.[i] || 0;
      this.text(entity.value, 230, y + 54, { size: 28, mono: true, max: W - 300 - (others ? 220 : 0) });
      if (others) this.text(`in ${others} other alert${others === 1 ? '' : 's'}`, W - 64, y + 52, { size: 19, mono: true, color: HOLO.ice, align: 'right', max: 210 });
    });
    if (entities.length > room) this.text(`+${entities.length - room} more in the alert detail`, 40, 200 + room * 92 + 20, { size: 20, color: HOLO.dim, mono: true });
    // Triage: the device, user and indicators of this alert in one tap (above the playbook offer).
    if (v.onTriage) this.button(40, H - (v.onPlaybook ? 308 : 214), W - 80, 84, 'Triage this alert', () => v.onTriage(), { sub: 'device, user and indicator context from the SIEMs', color: HOLO.violet, size: 26 });
    if (v.onPlaybook) {
      this.button(40, H - 214, W - 80, 84, v.playbook ? `Playbook: ${v.playbook.title}` : 'Choose a playbook', () => v.onPlaybook(),
        { sub: v.playbook ? v.playbook.reason : 'no playbook matches this alert', color: HOLO.accent, size: 26 });
    }
    if (v.onHuntMode) this.button(40, H - 120, W - 80, 84, 'Investigate ▶', () => v.onHuntMode(), { sub: 'Hunt mode and a case', color: HOLO.violet, size: 28 });
  }

  /** Triage: per indicator, the facts the context hunts found and what each hunt returned. */
  triage(v) {
    const r = v.result;
    this.header('// TRIAGE', v.title || 'Triage', HOLO.violet);
    // Which sources answered and the window, in one line: the searches are in each hunt's results.
    const from = [...new Set((r.provenance || []).map((p) => p.source))].join(', ');
    this.text(`${from ? `from ${from}` : 'no source answered'}${r.window ? ` · ${windowLabel(r.window)}` : ''}`, 40, 170, { size: 18, color: HOLO.cyanCss, mono: true });
    // Two indicators a page: the highlights (device IP, open sessions, last sign-ins) need the room.
    // With the decision row (triage of an alert), each block gives up a few lines.
    const PER = 2, BLOCK = v.decide ? 368 : 430;
    const list = r.indicators || [];
    list.slice(v.offset || 0, (v.offset || 0) + PER).forEach((one, i) => {
      let y = 196 + i * BLOCK;
      this.button(40, y, W - 80, 56, '', () => v.onPick?.({ type: one.subject.type, value: one.subject.value }), { color: ENTITY_COLORS[one.subject.type] || HOLO.cyanCss });
      this.chip(one.subject, 60, y + 38);
      const seen = one.lastSeen ? `last seen ${String(one.lastSeen).replace('T', ' ').slice(0, 16)}` : '';
      this.text(one.subject.value, 226, y + 38, { size: 24, mono: true, max: W - 300 - (seen ? 290 : 0) });
      this.text(seen, W - 60, y + 38, { size: 17, mono: true, color: HOLO.dim, align: 'right', max: 270 });
      y += 66;
      if (one.error || one.note) { this.wrapped(one.error || one.note, 48, y + 20, { chars: Math.round((W - 100) / 12), max: 2, size: 20, color: HOLO.dim, gap: 28 }); return; }
      const bottom = 196 + i * BLOCK + BLOCK - 60;
      // Highlights first, in white: the answers asked first (who is on the device, from where).
      for (const item of (one.highlights || []).slice(0, 4)) {
        this.text(item.title.toUpperCase(), 48, y + 22, { size: 17, mono: true, weight: 700, color: HOLO.violet, max: 220 });
        // wrapped() returns the baseline after its last line: one line moves y by 30, two by 56.
        const end = this.wrapped(item.values.join(' · '), 280, y + 22, { chars: Math.round((W - 330) / 11.5), max: 2, size: 20, color: '#ffffff', gap: 26 });
        y = end - 22 + 4;
      }
      for (const fact of one.facts) {
        if (y + 30 > bottom) break;
        this.text(fact.title.toUpperCase(), 48, y + 22, { size: 17, mono: true, weight: 700, color: ENTITY_COLORS[fact.key] || HOLO.violet, max: 220 });
        this.text(fact.values.join(', '), 280, y + 22, { size: 20, mono: true, color: HOLO.body, max: W - 330 });
        y += 30;
      }
      if (!one.facts.length && !one.highlights?.length) {
        const empty = one.hunts.find((hunt) => hunt.empty)?.empty;
        this.wrapped(empty || 'Nothing found in the searched window.', 48, y + 20, { chars: Math.round((W - 100) / 12), max: 3, size: 19, color: HOLO.dim, gap: 26 });
        y += 80;
      }
      // What each context hunt returned: counts, ✗ for a failed source.
      const counts = one.hunts.map((hunt) => `${hunt.label} ${hunt.ok ? hunt.count : '✗'}${hunt.ok && hunt.failed ? ` (${hunt.failed.join(', ')} ✗)` : ''}`).join(' · ');
      this.wrapped(counts, 48, Math.min(y + 22, 196 + i * BLOCK + BLOCK - 40), { chars: Math.round((W - 100) / 11), max: 2, size: 17, color: HOLO.dim, gap: 24 });
    });
    if (v.decide) { // the first decision, where the analyst is reading (each says what it opens)
      const third = (W - 80 - 24) / 3;
      this.button(40, H - 214, third, 84, 'Close…', () => v.decide.close(), { sub: 'verdict and reason', color: HOLO.cyanCss, size: 26 });
      this.button(40 + third + 12, H - 214, third, 84, 'Escalate…', () => v.decide.escalate(), { sub: 'pick a reason', color: HOLO.cyanCss, size: 26 });
      this.button(40 + 2 * (third + 12), H - 214, third, 84, 'Investigate ▶', () => v.decide.investigate(), { sub: 'Hunt mode and a case', color: HOLO.violet, size: 26 });
    }
    this.button(40, H - 120, 240, 84, '◀ Back', () => v.onBack?.());
    if (list.length > PER) {
      this.text(`${(v.offset || 0) + 1}–${Math.min(list.length, (v.offset || 0) + PER)} of ${list.length}`, 300, H - 68, { size: 22, color: HOLO.dim, mono: true });
      this.button(W - 300, H - 120, 120, 84, '▲', () => v.onScroll?.(-PER), { disabled: !(v.offset > 0), size: 34 });
      this.button(W - 170, H - 120, 120, 84, '▼', () => v.onScroll?.(PER), { disabled: (v.offset || 0) + PER >= list.length, size: 34 });
    }
  }

  pivots(v) {
    this.header('// HUNT OPTIONS', v.subject?.value || '');
    if (v.subject) this.chip(v.subject, 40, 172);
    this.text(v.scope ? `${v.scope} address` : '', 200, 172, { size: 22, color: HOLO.dim, mono: true });
    (v.pivots || []).slice(0, 8).forEach((pivot, i) => {
      const note = pivot.available ? (pivot.external ? `external · sends the ${v.subject.type} to ${pivot.external}` : 'gateway search') : pivot.reason || 'needs an API key (control page → Settings)';
      this.button(40, 200 + i * 98, W - 80, 90, pivot.label, () => v.onRun?.(pivot), { sub: note, disabled: !pivot.available, color: pivot.external ? HOLO.accent : HOLO.cyanCss });
    });
    this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
  }

  loading(v) {
    this.header('// HUNT', v.title || 'Searching…');
    this.text(v.text || 'Running the search on the gateway…', 40, 190, { size: 28, color: HOLO.dim });
  }

  error(v) {
    this.header('// HUNT', v.title || 'Search failed', SEVERITY_COLORS.high);
    String(v.text || '').match(/.{1,60}(\s|$)/g)?.slice(0, 8).forEach((line, i) => this.text(line.trim(), 40, 190 + i * 40, { size: 28, color: HOLO.body }));
    this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
  }

  results(v) {
    const r = v.result;
    this.header('// RESULTS', r.title);
    let y = 166;
    if (r.subject) { this.chip(r.subject, 40, y); this.text(r.subject.value, 200, y, { size: 24, mono: true, max: 560 }); }
    const sources = (r.sources || []).map((s) => `${s.name} ${s.ok ? `✓ ${s.count ?? ''}` : '✗'}`).join('   ');
    this.text(sources || 'no source', W - 40, y, { size: 20, color: HOLO.dim, mono: true, align: 'right', max: 380 });
    y += 30;
    // Where the rows come from: each source and the search it ran, and the time window.
    const from = (r.provenance || []).map((p) => `${p.source}: ${p.search}`).join(' · ');
    // Desktop page (this.desk): where the rows came from and the query in larger type: the query
    // line was 5 px on a 1280x720 laptop (QA, third pass). The headset reads them at 18 px.
    const lineSize = this.desk ? 22 : 18, noteSize = this.desk ? 28 : 18;
    if (from || r.window) this.text(`from ${from || '—'}${r.window ? ` · ${windowLabel(r.window)}` : ''}`, 40, y + 4, { size: lineSize, color: HOLO.cyanCss, mono: true });
    y += lineSize + 6;
    const failed = (r.sources || []).find((s) => !s.ok);
    // Monitoring agents' own processes are hidden: say so, so an empty or short table is not misread.
    const hiddenNote = r.hidden?.agents ? `${r.hidden.agents} row(s) of monitoring agents' own processes hidden` : '';
    const graphNote = v.graphNote || '';
    const note = failed ? `${failed.name}: ${failed.error}` : r.note || [hiddenNote, graphNote].filter(Boolean).join(' · ') || (r.queries?.[0] ? `query: ${r.queries[0]}` : r.queriesHidden ? 'query kept on the gateway (user names are masked)' : '');
    if (note) this.text(note, 40, y + 4 + (noteSize - 18), { size: noteSize, color: failed ? SEVERITY_COLORS.high : HOLO.disabled, mono: true });
    y += noteSize + 4;
    const columns = (r.columns || []).slice(0, 5);
    const widths = columns.map((c, i) => (r.tree && i === 0 ? 2.2 : c.label === 'Command line' || c.label === 'Alert' ? 2 : 1));
    const total = widths.reduce((a, b) => a + b, 0);
    const xs = [];
    let x = 40;
    for (const w of widths) { xs.push(x); x += ((W - 80) * w) / total; }
    const ctx = this.ctx;
    ctx.fillStyle = 'rgba(63, 216, 255, 0.10)';
    ctx.fillRect(36, y, W - 72, 44);
    columns.forEach((c, i) => this.text(c.label.toUpperCase(), xs[i] + 6, y + 30, { size: 18, color: HOLO.cyanCss, weight: 700, mono: true, max: (xs[i + 1] ?? W - 40) - xs[i] - 12 }));
    y += 50;
    const rows = r.rows || [];
    if (!rows.length) {
      this.text('No matching records in the searched window.', 40, y + 40, { size: 26, color: HOLO.dim });
      // An empty result is not proof: say what the source must collect for this hunt to find anything.
      if (r.empty) this.wrapped(r.empty, 40, y + 90, { chars: Math.round((W - 80) / 13), max: 4, size: 22, color: HOLO.dim, gap: 32 });
    }
    const win = tableWindow(rows.length, v.offset || 0, VISIBLE_ROWS);
    for (let i = win.start; i < win.end; i++) {
      const row = rows[i];
      const top = y + (i - win.start) * ROW_H;
      if (row.role === 'focus') { ctx.fillStyle = 'rgba(176, 124, 255, 0.22)'; ctx.fillRect(36, top + 2, W - 72, ROW_H - 4); }
      else if ((i - win.start) % 2) { ctx.fillStyle = 'rgba(255, 255, 255, 0.035)'; ctx.fillRect(36, top + 2, W - 72, ROW_H - 4); }
      columns.forEach((c, ci) => {
        const indent = r.tree && ci === 0 ? (row.depth || 0) * 22 : 0;
        const value = (r.tree && ci === 0 && row.depth ? '└ ' : '') + (row.cells[ci] ?? '');
        const color = c.type ? (ENTITY_COLORS[c.type] || HOLO.ice) : c.label === 'Severity' ? (SEVERITY_COLORS[row.cells[ci]] || HOLO.ice) : HOLO.body;
        this.text(value, xs[ci] + 6 + indent, top + 37, { size: 21, color, mono: true, max: (xs[ci + 1] ?? W - 40) - xs[ci] - 12 - indent });
      });
      if (row.entities?.length || row.alertId) this.regions.push({ x: 36, y: top, w: W - 72, h: ROW_H, action: () => v.onRow?.(row) });
    }
    this.button(40, H - 120, 240, 84, v.backLabel || '◀ Back', () => v.onBack?.());
    this.button(W - 300, H - 120, 120, 84, '▲', () => v.onScroll?.(-VISIBLE_ROWS), { disabled: !win.canUp, size: 34 });
    this.button(W - 170, H - 120, 120, 84, '▼', () => v.onScroll?.(VISIBLE_ROWS), { disabled: !win.canDown, size: 34 });
    this.text(rows.length ? `${win.start + 1}–${win.end} of ${rows.length}` : '', 300, H - 68, { size: 22, color: HOLO.dim, mono: true, max: W - 640 - 200 });
    if (v.onClose) this.button(W - 470, H - 120, 160, 84, '✕ Hide', () => v.onClose(), { size: 24, color: HOLO.quiet });
    else this.button(W - 470, H - 120, 160, 84, this.wide ? 'Narrow' : 'Wide ⇔', () => this.setWide(!this.wide), { size: 24 });
  }

  /**
   * Investigation (0.8.0): the alert in focus, then the history of other alerts that share an
   * indicator with the investigation graph (IOC) or one of its ATT&CK techniques (IOA). Open
   * alerts first. Tapping a row offers to bring that alert into the investigation.
   */
  related(v) {
    const focus = v.focus;
    this.header('// INVESTIGATION', focus?.title || 'Investigation', SEVERITY_COLORS[focus?.severity] || HOLO.violet);
    const ctx = this.ctx;
    let y = 160;
    if (focus) {
      const when = new Date(focus.time).toISOString().replace('T', ' ').slice(0, 16);
      this.text(`${(focus.severity || '').toUpperCase()} · ${focus.source} · ${when} UTC${focus.techniques?.length ? ` · ${focus.techniques.join(' ')}` : ''}`, 40, y, { size: 20, color: SEVERITY_COLORS[focus.severity] || HOLO.dim, mono: true });
      y += 34;
      if (focus.description) { this.text(focus.description, 40, y, { size: 21, color: HOLO.body }); y += 32; }
      if (v.inFocus > 1) { this.text(`${v.inFocus} alerts in this investigation`, 40, y, { size: 20, color: HOLO.violet, mono: true }); y += 30; }
    }
    if (v.scope) { // step 5: how far it went so far (from the graph), in white
      this.text('SCOPE', 40, y + 4, { size: 20, color: HOLO.violet, weight: 700, mono: true });
      this.text(v.scope, 140, y + 4, { size: 24, color: '#ffffff', weight: 600 });
      y += 38;
    }
    ctx.fillStyle = SURFACE.divider; ctx.fillRect(40, y, W - 80, 2); y += 40;
    const open = v.items.filter((item) => item.open).length;
    this.text(`ALERT HISTORY · ${v.total} related (${open} open)`, 40, y, { size: 22, color: HOLO.cyanCss, weight: 700, mono: true });
    this.text('IOC = same indicator · IOA = same technique', W - 40, y, { size: 17, color: HOLO.disabled, mono: true, align: 'right' });
    y += 18;
    if (!v.items.length) this.text('No other alert shares an indicator or a technique with this investigation.', 40, y + 50, { size: 24, color: HOLO.dim });
    const ROW = 84, per = Math.floor((H - 150 - y) / ROW);
    const start = Math.max(0, Math.min(v.offset || 0, Math.max(0, v.items.length - per)));
    v.items.slice(start, start + per).forEach((item, i) => {
      const top = y + 10 + i * ROW;
      const alert = item.alert;
      const color = SEVERITY_COLORS[alert.severity] || HOLO.cyanCss;
      ctx.beginPath(); ctx.roundRect(40, top, W - 80, ROW - 8, 12);
      ctx.fillStyle = item.open ? SURFACE.buttonFill : 'rgba(20, 32, 44, 0.5)'; ctx.fill();
      ctx.lineWidth = 2; ctx.strokeStyle = item.open ? color : HOLO.disabled;
      if (item.open) ctx.setLineDash([]); else ctx.setLineDash([8, 6]);
      ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = color; ctx.fillRect(40, top, 8, ROW - 8);
      this.text(alert.title, 64, top + 32, { size: 24, weight: 600, color: item.open ? HOLO.ice : HOLO.dim, max: W - 300 });
      this.text(`${alert.severity}${item.open ? '' : ' · closed'}`, W - 60, top + 32, { size: 18, color, mono: true, align: 'right', max: 200 });
      const why = [...item.shared.map((key) => `IOC ${key.slice(key.indexOf(':') + 1)}`), ...item.techniques.map((t) => `IOA ${t}`)].join('  ·  ');
      this.text(why, 64, top + 62, { size: 18, color: HOLO.dim, mono: true, max: W - 140 });
      this.regions.push({ x: 40, y: top, w: W - 80, h: ROW - 8, action: () => v.onPick?.(item) });
    });
    this.button(40, H - 120, 300, 84, v.backLabel || '◀ Exit Hunt mode', () => v.onBack?.(), { color: HOLO.violet, size: 26 }); // the console's button says the same
    if (v.onConsole) this.button(352, H - 120, W - 664, 84, 'Console: searches, notes', () => v.onConsole(), { color: HOLO.accent, size: 22 });
    this.button(W - 300, H - 120, 120, 84, '▲', () => v.onScroll?.(-per), { disabled: start === 0, size: 34 });
    this.button(W - 170, H - 120, 120, 84, '▼', () => v.onScroll?.(per), { disabled: start + per >= v.items.length, size: 34 });
  }

  row(v) {
    this.header('// PIVOT', 'Which indicator?');
    this.text('Tap one to see its hunt options.', 40, 172, { size: 24, color: HOLO.dim });
    (v.row.entities || []).slice(0, 8).forEach((entity, i) => {
      const y = 200 + i * 92;
      this.button(40, y, W - 80, 84, '', () => v.onPick?.(entity));
      this.chip(entity, 64, y + 52);
      this.text(entity.value, 230, y + 54, { size: 28, mono: true, max: W - 300 });
    });
    if (v.row.alertId) this.button(40, H - 220, W - 80, 84, 'Open this alert', () => v.onAlert?.(v.row.alertId), { color: HOLO.accent });
    this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
  }

  /** Lookup type tabs, an input box, and a keyboard; returns the y below them. */
  lookupSection(v, y, title, goLabel, onGo, { keys = true } = {}) {
    this.text(title, 40, y, { size: 20, color: HOLO.violet, weight: 700, mono: true });
    y += 14;
    LOOKUPS.forEach((lookup, i) => {
      this.button(40 + i * 157, y, 151, 54, lookup.label, () => v.onType?.(lookup.type), { active: v.lookupType === lookup.type, size: 20, color: HOLO.violet });
    });
    y += 64;
    const ctx = this.ctx;
    ctx.beginPath(); ctx.roundRect(40, y, W - 80, 58, 10);
    ctx.fillStyle = 'rgba(0, 0, 0, 0.45)'; ctx.fill();
    ctx.strokeStyle = HOLO.violet; ctx.lineWidth = 2; ctx.stroke();
    const hint = LOOKUPS.find((l) => l.type === v.lookupType)?.hint;
    const empty = v.noting ? 'type the note, then Enter' : `e.g. ${hint}`;
    this.text(v.input ? `${v.input}▏` : empty, 58, y + 40, { size: 28, mono: true, color: v.input ? HOLO.ice : HOLO.disabled, max: W - 120 });
    y += 70;
    if (keys) {
      KEYS.forEach((row, r) => [...row].forEach((raw, i) => {
        const char = v.shift ? raw.toUpperCase() : raw;
        this.button(40 + i * 94.4, y + r * 56, 94, 54, char, () => v.onKey?.(char), { size: 26, mono: true });
      }));
      y += 4 * 56;
    }
    [['⇧', 'shift'], [':', ':'], ['\\', '\\'], ['⌫', 'Backspace'], ['Clear', 'Clear']].forEach(([label, key], i) => {
      this.button(40 + i * 132, y, 128, 56, label, () => v.onKey?.(key), { size: 24, active: key === 'shift' && v.shift });
    });
    this.button(40 + 5 * 132, y, W - 80 - 5 * 132, 56, goLabel, () => onGo?.(), { size: 26, color: HOLO.violet, disabled: !v.input });
    return y + 56;
  }

  /** Wrap text into lines of about `chars` characters (at most `max` lines). */
  wrapped(value, x, y, { chars = 58, max = 4, size = 26, color = HOLO.body, gap = 36, weight = 500 } = {}) {
    const lines = String(t(value) || '').match(new RegExp(`.{1,${chars}}(?:\\s|$)|.{1,${chars}}`, 'g')) || [];
    lines.slice(0, max).forEach((line, i) => this.text(i === max - 1 && lines.length > max ? `${line.trim()}…` : line.trim(), x, y + i * gap, { size, color, weight }));
    return y + Math.min(lines.length, max) * gap;
  }

  /**
   * Indicator details, beside the indicator in the graph: what the SIEMs know about it at the
   * time of the alert (triage facts, white first), the alerts that name it, what it is linked to,
   * and the next hunts to run on it. A hunt run from here shows its rows in this same window.
   */
  details(v) {
    const entity = v.entity;
    const color = ENTITY_COLORS[entity.type] || HOLO.cyanCss;
    this.header('// INDICATOR DETAILS', entity.value, color);
    this.chip(entity, 40, 170);
    const info = [v.scope ? `${v.scope} address` : '', v.window ? windowLabel(v.window) : ''].filter(Boolean).join(' · ');
    this.text(info, 200, 170, { size: 19, color: HOLO.dim, mono: true, max: W - 240 });
    const section = (label, y) => { this.text(label, 40, y, { size: 19, color, weight: 700, mono: true }); };
    // What the SIEMs know (triage of this indicator).
    let y = 214;
    section('WHAT THE SIEMS KNOW', y);
    y += 14;
    const one = v.triage;
    const bottom = 560;
    if (v.loading) this.text('Collecting context from the SIEMs…', 48, y + 34, { size: 24, color: HOLO.dim });
    else if (v.error) this.wrapped(v.error, 48, y + 34, { chars: 70, max: 3, size: 21, color: SEVERITY_COLORS.high, gap: 30 });
    else if (one) {
      for (const item of (one.highlights || []).slice(0, 4)) {
        if (y + 34 > bottom) break;
        this.text(item.title.toUpperCase(), 48, y + 32, { size: 17, mono: true, weight: 700, color: HOLO.violet, max: 230 });
        const end = this.wrapped(item.values.join(' · '), 290, y + 32, { chars: Math.round((W - 340) / 11.5), max: 2, size: 21, color: '#ffffff', gap: 27 });
        y = end - 32 + 6;
      }
      for (const fact of one.facts || []) {
        if (y + 34 > bottom) break;
        this.text(fact.title.toUpperCase(), 48, y + 32, { size: 17, mono: true, weight: 700, color: ENTITY_COLORS[fact.key] || HOLO.violet, max: 230 });
        this.text(fact.values.join(', '), 290, y + 32, { size: 21, mono: true, color: HOLO.body, max: W - 340 });
        y += 32;
      }
      if (!one.facts?.length && !one.highlights?.length) {
        const empty = one.error || one.note || one.hunts?.find((hunt) => hunt.empty)?.empty || 'Nothing found in the searched window.';
        this.wrapped(empty, 48, y + 34, { chars: 70, max: 4, size: 20, color: HOLO.dim, gap: 28 });
      }
    }
    // Alerts that name it.
    y = 590;
    const alerts = v.alerts || { list: [], open: 0 };
    section(`ALERTS WITH IT · ${alerts.list.length} (${alerts.open} open)`, y);
    if (!alerts.list.length) this.text('No alert on the wall names it.', 48, y + 40, { size: 21, color: HOLO.dim });
    alerts.list.slice(0, 2).forEach((alert, i) => {
      const top = y + 14 + i * 62;
      const tone = SEVERITY_COLORS[alert.severity] || HOLO.cyanCss;
      this.ctx.fillStyle = tone; this.ctx.fillRect(40, top + 6, 6, 46);
      this.text(alert.title, 60, top + 30, { size: 22, weight: 600, color: alert.status === 'closed' ? HOLO.dim : HOLO.ice, max: W - 330 });
      this.text(`${alert.severity} · ${alert.status} · ${String(alert.time).slice(5, 16).replace('T', ' ')}`, 60, top + 54, { size: 17, color: HOLO.dim, mono: true, max: W - 330 });
      this.regions.push({ x: 40, y: top, w: W - 80, h: 58, action: () => v.onAlert?.(alert) });
    });
    if (alerts.list.length > 2) this.text(`+${alerts.list.length - 2} more`, W - 40, y, { size: 19, color: HOLO.dim, mono: true, align: 'right', max: 200 });
    // What it is linked to in the graph.
    y = 744;
    section('LINKED IN THE GRAPH', y);
    const linked = (v.neighbours || []).map((group) => `${group.type} ${group.values.length > 2 ? `${group.values.length}` : group.values.join(', ')}`).join(' · ');
    this.text(linked || 'nothing yet', 48, y + 34, { size: 21, mono: true, color: linked ? HOLO.body : HOLO.dim, max: W - 96 });
    // The next questions to ask about it.
    y = 806;
    section('NEXT', y);
    (v.next || []).slice(0, 4).forEach((pivot, i) => {
      this.button(40 + (i % 2) * 476, y + 12 + Math.floor(i / 2) * 96, 468, 90, pivot.label, () => v.onRun?.(pivot),
        { sub: pivotSub(pivot), size: 23, disabled: !pivot.available, color: pivot.external ? HOLO.accent : color });
    });
    if (v.onBack) this.button(40, H - 120, 300, 84, v.backLabel || '◀ Back', () => v.onBack());
    this.button(W - 300, H - 120, 260, 84, '✕ Hide', () => v.onClose?.(), { color: HOLO.quiet });
  }

  playbooks(v) {
    this.header('// PLAYBOOKS', 'Pick one to start it', HOLO.accent); // not the button's words again: it read as a second button
    const repo = v.repository;
    const where = repo?.configured ? `repository ${repo.repo || '?'}@${repo.ref || '?'}${repo.lastSync ? ` · synced ${repo.lastSync.slice(0, 16).replace('T', ' ')}` : ' · not synced yet'}${repo.error ? ' · last sync failed' : ''}` : 'local playbooks (no repository set)';
    this.text(where, 40, 166, { size: 20, color: repo?.error ? SEVERITY_COLORS.high : HOLO.dim, mono: true });
    if (!v.playbooks?.length) this.text('No playbooks on the gateway yet (playbooks/ or the content repository).', 40, 220, { size: 24, color: HOLO.dim });
    (v.playbooks || []).slice(0, 8).forEach((entry, i) => {
      // "Start:" as on the suggested playbook's button: a bare name did not read as something to tap.
      this.button(40, 196 + i * 98, W - 80, 90, `Start: ${entry.title}`, () => v.onPick?.(entry), { sub: `${entry.id}${entry.version ? ` v${entry.version}` : ''} · ${entry.steps} steps · ${entry.origin}`, color: HOLO.accent, size: 26 });
    });
    this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
    if (v.onSync) this.button(W - 340, H - 120, 300, 84, 'Reload', () => v.onSync(), { color: HOLO.accent });
  }

  playbook(v) {
    const run = v.run;
    const step = v.step;
    const path = run?.path || [];
    this.header(`// PLAYBOOK · ${run?.done ? 'FINISHED' : `STEP ${path.length + 1}`}`, v.playbook?.title || 'Playbook', HOLO.accent);
    let y = 166;
    if (path.length > 3) { this.text(`… ${path.length - 3} earlier step(s) in the case journal`, 40, y, { size: 20, color: HOLO.disabled, mono: true }); y += 30; }
    for (const done of path.slice(-3)) { this.text(`✓ ${done.outcome} · ${done.title}`, 40, y, { size: 20, color: HOLO.dim, mono: true }); y += 30; }
    y += 20;
    if (!run || run.done || !step) {
      this.text(run?.abandoned ? 'This run was stopped: the playbook changed.' : 'Playbook finished.', 40, y + 20, { size: 32, weight: 700 });
      this.wrapped('Every step is in the case journal, the timeline and the report (Investigation steps).', 40, y + 76, { color: HOLO.dim });
      this.button(40, H - 214, W - 80, 84, 'Save the case report', () => v.onReport?.(), { color: HOLO.accent });
      this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
      return;
    }
    const kindLabel = { hunt: 'HUNT', ask: 'DECISION', action: 'ACTION (you do it; SIEM XR does not)', note: 'NOTE' }[step.kind];
    this.text(kindLabel, 40, y, { size: 20, color: HOLO.accent, weight: 700, mono: true });
    // A long question or prompt wraps onto a second line instead of being cut.
    y = this.wrapped(step.title, 40, y + 44, { chars: 50, max: 2, size: 32, weight: 700, color: HOLO.ice, gap: 40 }) + 4;
    if (step.text && step.text !== step.title) y = this.wrapped(step.text, 40, y, { max: 4 }) + 6;
    if (step.help) y = this.wrapped(step.help, 40, y, { max: 3, size: 22, color: HOLO.dim, gap: 30 }) + 6;
    y += 10;
    if (step.kind === 'ask') {
      // Up to six options: they shrink to stay above the Back button.
      const pitch = Math.max(56, Math.min(92, Math.floor((H - 136 - y) / step.options.length)));
      step.options.forEach((option, i) => this.button(40, y + i * pitch, W - 80, pitch - 8, option.label, () => v.onOption?.(i), { color: HOLO.accent, size: pitch < 80 ? 24 : 28 }));
    } else if (step.kind === 'hunt') {
      if (step.indicator) {
        this.text(v.choices.length ? `${step.indicator.toUpperCase()} TO SEARCH` : `needs a ${step.indicator}: none in the alert or the graph`, 40, y + 4, { size: 20, color: v.choices.length ? HOLO.violet : SEVERITY_COLORS.high, weight: 700, mono: true });
        y += 16;
        v.choices.forEach((entity, i) => this.button(40 + (i % 2) * 476, y + Math.floor(i / 2) * 64, 468, 58, entity.value, () => v.onChoose?.(entity), { size: 22, mono: true, active: v.indicator?.value === entity.value, color: HOLO.violet }));
        y += Math.ceil(v.choices.length / 2) * 64 + 10;
      }
      this.button(40, y, W - 80, 84, 'Run the hunt and continue', () => v.onRunHunt?.(), { color: HOLO.accent, size: 28, disabled: Boolean(step.indicator && !v.indicator), sub: `${step.hunt}${v.indicator ? ` · ${v.indicator.value}` : ''} · recorded in the case` });
    } else if (step.kind === 'action') {
      this.button(40, y, W - 80, 84, 'Done', () => v.onDone?.(), { color: HOLO.accent, size: 30 });
    } else if (step.kind === 'note') {
      const ctx = this.ctx;
      ctx.beginPath(); ctx.roundRect(40, y, W - 80, 58, 10);
      ctx.fillStyle = 'rgba(0, 0, 0, 0.45)'; ctx.fill();
      ctx.strokeStyle = HOLO.accent; ctx.lineWidth = 2; ctx.stroke();
      this.text(v.input ? `${v.input.slice(-60)}▏` : 'type the note with the keys below', 58, y + 40, { size: 24, mono: true, color: v.input ? HOLO.ice : HOLO.disabled, max: W - 120 });
      y += 68;
      KEYS.forEach((row, r) => [...row].forEach((raw, i) => {
        const char = v.shift ? raw.toUpperCase() : raw;
        this.button(40 + i * 94.4, y + r * 52, 94, 50, char, () => v.onKey?.(char), { size: 24, mono: true });
      }));
      y += 4 * 52;
      [['⇧', 'shift'], ['Space', ' '], [',', ','], ['⌫', 'Backspace'], ['Clear', 'Clear']].forEach(([label, key], i) => {
        this.button(40 + i * 132, y, 128, 52, label, () => v.onKey?.(key), { size: 22, active: key === 'shift' && v.shift });
      });
      this.button(40 + 5 * 132, y, W - 80 - 5 * 132, 52, step.conclusion ? 'Save conclusion' : 'Save note', () => v.onNote?.(), { size: 22, color: HOLO.accent, disabled: !v.input });
    }
    this.button(40, H - 120, 300, 84, '◀ Back', () => v.onBack?.());
    if (step.kind !== 'ask') this.button(W - 340, H - 120, 300, 84, 'Skip step', () => v.onSkip?.(), { size: 26 });
  }

  add(v) {
    this.header('// ADD INDICATOR', 'Add an indicator to the graph', HOLO.accent);
    this.text('Pick its type, type its value, then add it. It joins the graph; hunt it from its menu.', 40, 166, { size: 22, color: HOLO.dim });
    const after = this.lookupSection(v, 214, 'NEW INDICATOR', 'Add to graph ▶', v.onAdd);
    this.button(40, after + 24, W - 80, 76, 'Add and show hunt options', () => v.onAddHunt?.(), { size: 26, color: HOLO.accent, disabled: !v.input });
    this.button(40, H - 104, 300, 76, '◀ Back', () => v.onBack?.(), { size: 26 });
  }

  console(v) {
    this.header('// HUNT MODE', 'Searches and lookups', HOLO.violet);
    this.text('STANDARD SEARCHES · ATT&CK', 40, 168, { size: 20, color: HOLO.violet, weight: 700, mono: true });
    if (v.pages > 1) {
      this.text(`${v.page + 1}/${v.pages}`, W - 150, 168, { size: 18, color: HOLO.dim, mono: true, align: 'right', max: 80 });
      this.button(W - 140, 140, 48, 38, '◀', () => v.onPage?.(-1), { size: 20 });
      this.button(W - 88, 140, 48, 38, '▶', () => v.onPage?.(1), { size: 20 });
    }
    // Each search shows its ATT&CK tactic (TA0002 · Execution) under the name, or why it is off.
    // Desktop page (this.desk): no on-screen keyboard (the computer has one), so the searches get
    // its room and larger names, on two lines: they were 6 px on a 1280x720 laptop (QA, third pass).
    const desk = Boolean(this.desk), rowH = desk ? 96 : 62;
    (v.standard || []).slice(0, 10).forEach((search, i) => {
      const x = 40 + (i % 2) * 476, y = 182 + Math.floor(i / 2) * rowH, off = search.available === false;
      this.button(x, y, 468, rowH - 2, '', () => v.onSearch?.(search), { disabled: off });
      if (desk) this.wrapped(search.label, x + 16, y + 30, { chars: 30, max: 2, size: 26, gap: 28, weight: 600, color: off ? HOLO.disabled : HOLO.ice });
      else this.text(search.label, x + 16, y + 27, { size: 20, weight: 600, color: off ? HOLO.disabled : HOLO.ice, max: 436 });
      this.text(standardSub(search), x + 16, y + rowH - 13, { size: desk ? 18 : 15, mono: true, color: off ? HOLO.disabled : HOLO.dim, max: 436 });
    });
    const after = this.lookupSection(v, 182 + 5 * rowH + 18, v.noting ? 'NOTE FOR THE CASE' : 'LOOKUP', v.noting ? 'Save note' : 'Search ▶', v.onGo, { keys: !desk });
    // Case row: the open case (or none), and what to do with it. Note and a new case's title use the box above.
    const y = after + 30, open = Boolean(v.caseTitle);
    const counts = v.caseCounts ? `${v.caseCounts.hunts} hunts · ${v.caseCounts.notes} notes` : 'no case open';
    this.text(open ? `CASE · ${v.caseTitle}` : 'CASE', 40, y + 4, { size: 18, color: HOLO.accent, weight: 700, mono: true, max: 640 });
    this.text(counts, W - 40, y + 4, { size: 18, color: HOLO.dim, mono: true, align: 'right', max: 300 });
    const cy = y + 12, bw = (W - 80) / 5;
    [
      [open ? 'Close case…' : 'New case', open ? v.onCloseCase : v.onNewCase, false], // "…": it asks how (alerts, verdict)
      ['Cases…', v.onCases, false],
      ['+ Note', v.onNote, !open],
      ['Timeline', v.onTimeline, !open],
      ['Report', v.onReport, !open],
    ].forEach(([label, action, disabled], i) => this.button(40 + i * bw, cy, bw - 4, 58, label, () => action?.(), { size: 22, color: HOLO.accent, disabled }));
    this.button(40, H - 92, 360, 70, 'Exit Hunt mode', () => v.onExit?.(), { size: 26, color: HOLO.quiet });
    this.button(420, H - 92, 260, 70, 'Clear graph', () => v.onClear?.(), { size: 24 });
    this.text(v.status || '', 700, H - 50, { size: 20, color: HOLO.dim, mono: true, max: 290 });
  }

  // ---- Playbook workflow (2026-12-08) --------------------------------------------------------
  // The whole playbook as a flowchart on the wide panel: steps top to bottom, the path walked in
  // gold, the current step lit, the branches of each question labelled. Tap a step to read it;
  // the current step's buttons are on the right. Built from the playbook file alone
  // (workflow-math.js), with the run's state from the case.

  workflow(v) {
    const ctx = this.ctx;
    if (!v.playbook) {
      this.header('// PLAYBOOK WORKFLOW', 'No playbook in this investigation ▸', HOLO.accent);
      // The title reads like the way in, so it is one (P09 tapped it): it opens the playbook list.
      this.regions.push({ x: 40, y: 68, w: W - 80, h: 58, action: () => v.onChoose?.() });
      this.wrapped('A playbook is the step-by-step guide for this kind of alert. Start one and its steps appear here as a flowchart: what to search, what to decide, what to do and what to write.', 40, 190, { chars: 90, max: 4, color: HOLO.dim });
      if (v.suggestion) this.button(40, 360, 760, 92, `Start: ${v.suggestion.title}`, () => v.onStart?.(v.suggestion), { sub: v.suggestion.reason || v.suggestion.id, color: HOLO.accent, size: 28 });
      this.button(40, v.suggestion ? 470 : 360, 760, 84, 'Choose a playbook', () => v.onChoose?.(), { color: HOLO.accent, size: 28 });
      return;
    }
    const layout = layoutWorkflow(v.playbook, v.run);
    const run = v.run;
    const walked = run?.path?.length || 0;
    const status = !run ? 'PREVIEW' : run.abandoned ? 'STOPPED' : run.done ? 'FINISHED' : `STEP ${walked + 1}`;
    this.header(`// PLAYBOOK WORKFLOW · ${status} · ${walked} done`, v.playbook.title, HOLO.accent);

    // Legend: what the colours and marks mean.
    let lx = 40;
    for (const kind of ['hunt', 'ask', 'action', 'note']) {
      ctx.fillStyle = WF_KIND[kind].color;
      ctx.fillRect(lx, 150, 18, 18);
      this.text(WF_KIND[kind].label, lx + 26, 166, { size: 18, color: HOLO.dim, mono: true, max: 140 });
      lx += 36 + Math.min(140, WF_KIND[kind].label.length * 12);
    }
    this.text('✓ done  ↷ skipped  ● now  ○ ahead  · not on this path', lx + 20, 166, { size: 18, color: HOLO.dim, mono: true, max: W - lx - 600 });

    // Flow area (left) and step details (right).
    const detailW = 520, flowX = 40, flowTop = 196, flowBottom = H - 36;
    const flowW = W - 80 - detailW - 30;
    const gutter = 110; // right lane for arrows that jump over steps
    const laneW = flowW - gutter;
    const fit = Math.max(3, Math.floor((flowBottom - flowTop) / 112)); // rows tall enough for a box and a label row
    const focusLayer = layout.nodes.find((node) => node.id === (layout.current || v.selected))?.layer ?? 0;
    const win = visibleLayers(layout.layers, fit, focusLayer, v.scroll || 0);
    const pitch = Math.min(140, (flowBottom - flowTop) / win.count);
    const nodeH = Math.min(72, pitch - 36); // the gap between rows fits an arrow label
    const shown = (node) => node.layer >= win.first && node.layer < win.first + win.count;
    const box = new Map();
    for (const node of layout.nodes) {
      if (!shown(node)) continue;
      const w = Math.min(420, laneW / node.lanes - 24);
      const cx = flowX + (laneW * (node.lane + 0.5)) / node.lanes;
      const y = flowTop + (node.layer - win.first) * pitch + (pitch - nodeH) / 2;
      box.set(node.id, { x: cx - w / 2, y, w, h: nodeH, cx });
    }

    // Arrows first, under the steps. Options of one question that lead to the same step share
    // one arrow with both labels.
    const RANK = { taken: 3, next: 2, open: 1, closed: 0 };
    const merged = new Map();
    for (const edge of layout.edges) {
      const key = `${edge.from}>${edge.to}`;
      const seen = merged.get(key);
      if (!seen) merged.set(key, { ...edge });
      else {
        if (edge.label) seen.label = seen.label ? `${seen.label} · ${edge.label}` : edge.label;
        if (RANK[edge.state] > RANK[seen.state]) seen.state = edge.state;
      }
    }
    const edges = [...merged.values()];
    const labels = []; // arrow labels, drawn after the steps where nothing covers them
    const jumps = edges.filter((edge) => box.has(edge.from) && box.has(edge.to) && layout.nodes.find((n) => n.id === edge.to).layer - layout.nodes.find((n) => n.id === edge.from).layer > 1);
    for (const edge of edges) {
      const a = box.get(edge.from), b = box.get(edge.to);
      if (!a || !b) continue;
      const style = WF_EDGE[edge.state];
      ctx.strokeStyle = style.color; ctx.fillStyle = style.color; ctx.lineWidth = style.width;
      ctx.setLineDash?.(style.dash || []);
      const jump = jumps.indexOf(edge);
      let labelAt;
      if (jump >= 0) {
        // Jumps leave from the bottom of the step, cross in the gap under its row (never through
        // a neighbour), run down the right lane, each a little further out, and enter the
        // target from its right side.
        const gx = flowX + laneW + 14 + (jump % 6) * 15;
        const ax = a.cx + 12 + (jump % 3) * 10;
        const gapY = a.y + a.h + Math.max(8, (pitch - nodeH) / 2 - 6) + (jump % 3) * 4;
        const by = b.y + b.h / 2;
        ctx.beginPath(); ctx.moveTo(ax, a.y + a.h); ctx.lineTo(ax, gapY); ctx.lineTo(gx, gapY); ctx.lineTo(gx, by); ctx.lineTo(b.x + b.w + 10, by); ctx.stroke();
        ctx.setLineDash?.([]);
        arrowHead(ctx, b.x + b.w, by, Math.PI);
        labelAt = [Math.min(ax + 20, gx - 120), gapY];
      } else {
        const ax = a.cx + (edge.option === null ? 0 : (edge.option - 0.5 * ((v.playbook.steps.find((s) => s.id === edge.from)?.options?.length || 1) - 1)) * 18);
        const ay = a.y + a.h, by = b.y - 10, mid = (ay + by) / 2;
        ctx.beginPath(); ctx.moveTo(ax, ay); ctx.bezierCurveTo(ax, mid, b.cx, mid, b.cx, by); ctx.stroke();
        ctx.setLineDash?.([]);
        arrowHead(ctx, b.cx, b.y, Math.PI / 2);
        labelAt = [(ax + b.cx) / 2, mid];
      }
      if (edge.label) {
        const width = Math.min(jump >= 0 ? 300 : 240, 16 + edge.label.length * 10);
        const [lxl, lyl] = labelAt;
        labels.push({ edge, color: style.color, w: width, x: jump >= 0 ? lxl : lxl - width / 2, y: lyl - 14 });
      }
    }

    // Steps.
    for (const node of layout.nodes) {
      const b = box.get(node.id);
      if (!b) continue;
      const kind = WF_KIND[node.kind];
      const state = WF_STATE[node.state];
      const selected = node.id === (v.selected || layout.current);
      ctx.globalAlpha = state.alpha;
      ctx.beginPath();
      if (node.kind === 'ask') {
        const c = 18; // a question has cut corners
        ctx.moveTo(b.x + c, b.y); ctx.lineTo(b.x + b.w - c, b.y); ctx.lineTo(b.x + b.w, b.y + b.h / 2); ctx.lineTo(b.x + b.w - c, b.y + b.h); ctx.lineTo(b.x + c, b.y + b.h); ctx.lineTo(b.x, b.y + b.h / 2); ctx.closePath();
      } else ctx.roundRect(b.x, b.y, b.w, b.h, node.kind === 'end' ? b.h / 2 : 12);
      ctx.fillStyle = node.state === 'current' ? kind.fill : node.state === 'done' ? 'rgba(255, 201, 77, 0.14)' : SURFACE.buttonFill;
      ctx.fill();
      ctx.lineWidth = node.state === 'current' ? 5 : 2;
      ctx.setLineDash?.(node.state === 'skipped' ? [8, 6] : []);
      ctx.strokeStyle = node.state === 'bypassed' ? HOLO.disabled : node.state === 'done' ? HOLO.accent : kind.color;
      ctx.stroke();
      ctx.setLineDash?.([]);
      if (selected) {
        ctx.beginPath(); ctx.roundRect(b.x - 7, b.y - 7, b.w + 14, b.h + 14, 16);
        ctx.strokeStyle = HOLO.ice; ctx.lineWidth = 2; ctx.stroke();
      }
      ctx.globalAlpha = Math.max(state.alpha, 0.55);
      if (node.kind === 'end') {
        this.text(`${state.mark} END`, b.cx, b.y + b.h / 2 + 8, { size: 22, weight: 700, color: node.state === 'done' ? HOLO.accent : HOLO.dim, align: 'center', max: b.w - 20, mono: true });
      } else {
        this.text(`${state.mark} ${kind.label}`, b.x + 18, b.y + 24, { size: 16, weight: 700, color: node.state === 'current' ? HOLO.ice : kind.color, mono: true, max: b.w - 30 });
        this.text(node.title, b.x + 18, b.y + Math.min(b.h - 12, 54), { size: b.w < 220 ? 17 : 20, weight: 600, color: node.state === 'bypassed' ? HOLO.disabled : HOLO.ice, max: b.w - 30 });
      }
      ctx.globalAlpha = 1;
      this.regions.push({ x: b.x, y: b.y, w: b.w, h: b.h, action: () => v.onSelect?.(node.id) });
    }
    // Arrow labels: each nudged off the steps and the labels already placed (down, up, then aside).
    const taken = [...box.values()].map((b) => ({ x: b.x - 4, y: b.y - 4, w: b.w + 8, h: b.h + 8 }));
    if (win.more.up) taken.push({ x: flowX + laneW - 154, y: flowTop - 12, w: 148, h: 52 });
    if (win.more.down) taken.push({ x: flowX + laneW - 154, y: flowBottom - 48, w: 148, h: 52 });
    const hits = (r) => taken.some((o) => r.x < o.x + o.w && o.x < r.x + r.w && r.y < o.y + o.h && o.y < r.y + r.h);
    // Nearest free spot first; a crowded label shrinks (its text is cut with …) before giving up.
    // Candidate rows: the label's own place, then the middle of the gap under each row of steps.
    const gapMid = (k) => flowTop + k * pitch + (pitch - nodeH) / 2 + nodeH + (pitch - nodeH) / 2 - 13;
    const DX = [0, 60, -60, 120, -120, 180, -180, 260, -260, 340, -340, 440, -440];
    for (const label of labels) {
      let spot = null;
      const k = Math.round((label.y + 13 - gapMid(0) - 13) / pitch);
      const ys = [label.y, gapMid(k), gapMid(k - 1), gapMid(k + 1)];
      const tries = [];
      ys.forEach((y, yi) => DX.forEach((dx, xi) => tries.push({ dx, y, cost: xi + yi * 3 })));
      tries.sort((p, q) => p.cost - q.cost);
      for (const w of [label.w, Math.min(label.w, 120), Math.min(label.w, 70)]) {
        const cx = label.x + label.w / 2;
        for (const { dx, y } of tries) {
          const r = { x: cx - w / 2 + dx, y, w, h: 26 };
          if (r.x < flowX - 30 || r.x + r.w > flowX + flowW + 20 || r.y < flowTop - 20 || r.y + r.h > flowBottom + 10) continue;
          if (!hits(r)) { spot = r; break; }
        }
        if (spot) break;
      }
      spot ||= { x: label.x, y: label.y, w: label.w, h: 26 }; // nowhere free: keep its own place
      taken.push(spot);
      ctx.beginPath(); ctx.roundRect(spot.x, spot.y, spot.w, 26, 8);
      ctx.fillStyle = 'rgba(2, 10, 22, 0.92)'; ctx.fill();
      ctx.strokeStyle = label.color; ctx.lineWidth = 1.5; ctx.stroke();
      this.text(label.edge.label, spot.x + spot.w / 2, spot.y + 19, { size: 16, color: label.edge.state === 'closed' ? HOLO.disabled : HOLO.ice, mono: true, align: 'center', max: spot.w - 10 });
    }
    if (win.more.up) this.button(flowX + laneW - 150, flowTop - 8, 140, 44, '▲ earlier', () => v.onScroll?.(-1), { size: 18 });
    if (win.more.down) this.button(flowX + laneW - 150, flowBottom - 44, 140, 44, '▼ later', () => v.onScroll?.(1), { size: 18 });

    this.workflowDetail(v, layout, W - 40 - detailW, detailW);
  }

  /** The right column of the workflow: the selected step and, for the current one, its buttons. */
  workflowDetail(v, layout, x, w) {
    const ctx = this.ctx;
    ctx.fillStyle = SURFACE.divider;
    ctx.fillRect(x - 16, 196, 2, H - 232);
    const node = layout.nodes.find((one) => one.id === (v.selected || layout.current)) || null;
    const run = v.run;
    const bottom = H - 36;
    if (!node) {
      const finished = run?.done;
      this.text(finished ? (run.abandoned ? 'Run stopped' : 'Playbook finished') : 'Tap a step', x, 236, { size: 30, weight: 700, max: w });
      this.wrapped(finished ? 'Every step is in the case journal, the timeline and the report.' : 'Its details and, for the current step, its buttons show here.', x, 280, { chars: 34, max: 3, size: 22, color: HOLO.dim, gap: 30 });
      if (finished) this.button(x, 380, w, 80, 'Save the case report', () => v.onReport?.(), { color: HOLO.accent, size: 26 });
      if (!run) this.button(x, 380, w, 84, 'Start this playbook', () => v.onStart?.(v.playbook), { color: HOLO.accent, size: 28 });
      return;
    }
    const kind = WF_KIND[node.kind];
    const out = node.outcome;
    const stateLine = {
      current: 'NOW', done: `DONE · ${out?.outcome || ''}${out?.at ? ` · ${out.at.slice(11, 16)}` : ''}${out?.by ? ` · ${out.by}` : ''}`,
      skipped: `SKIPPED${out?.at ? ` · ${out.at.slice(11, 16)}` : ''}`, next: 'NEXT, if the path leads here', pending: 'AHEAD', bypassed: 'NOT ON THIS RUN\'S PATH', idle: 'STEP OF THE PLAYBOOK',
    }[node.state];
    this.text(node.kind === 'end' ? 'END' : kind.long, x, 232, { size: 18, weight: 700, color: kind.color, mono: true, max: w });
    this.text(stateLine, x, 260, { size: 18, color: node.state === 'current' ? HOLO.accent : HOLO.dim, mono: true, max: w });
    let y = this.wrapped(node.title, x, 304, { chars: 30, max: 3, size: 28, weight: 700, color: HOLO.ice, gap: 36 }) + 4;
    const step = node.step;
    // The current hunt step's title runs it, like "Run the hunt" below: analysts tapped the title
    // (the name of the search they wanted) and nothing happened (P05, P09).
    if (node.state === 'current' && step?.kind === 'hunt' && !(step.indicator && !v.indicator)) this.regions.push({ x, y: 270, w, h: y - 270, action: () => v.onRunHunt?.() });
    if (step?.text && step.text !== step.title) y = this.wrapped(step.text, x, y, { chars: 38, max: 3, size: 22, gap: 30 }) + 4;
    if (node.help) y = this.wrapped(node.help, x, y, { chars: 40, max: 3, size: 20, color: HOLO.dim, gap: 28 }) + 4;
    if (step?.kind === 'hunt') { this.text(`hunt ${step.hunt}${step.indicator ? ` · takes a ${step.indicator}` : ''}`, x, y + 18, { size: 18, color: HOLO.violet, mono: true, max: w }); y += 34; }
    const current = node.state === 'current';
    if (step?.kind === 'ask' && !current) {
      for (const option of step.options.slice(0, 6)) {
        const target = layout.nodes.find((one) => one.id === option.next);
        this.text(`${option.label} → ${option.next === END ? 'end' : target?.title || option.next}`, x, y + 18, { size: 18, color: HOLO.dim, mono: true, max: w });
        y += 28;
      }
    }
    y += 16;
    if (current && step) {
      if (step.kind === 'ask') {
        const pitch = Math.max(52, Math.min(80, Math.floor((bottom - 70 - y) / step.options.length)));
        step.options.forEach((option, i) => this.button(x, y + i * pitch, w, pitch - 8, option.label, () => v.onOption?.(i), { color: HOLO.accent, size: pitch < 70 ? 22 : 26 }));
      } else if (step.kind === 'hunt') {
        if (step.indicator) {
          this.text(v.choices?.length ? `${step.indicator.toUpperCase()} TO SEARCH` : `needs a ${step.indicator}: none in the alert or graph`, x, y + 2, { size: 18, color: v.choices?.length ? HOLO.violet : SEVERITY_COLORS.high, weight: 700, mono: true, max: w });
          y += 14;
          (v.choices || []).forEach((entity, i) => this.button(x + (i % 2) * (w / 2), y + Math.floor(i / 2) * 56, w / 2 - 6, 50, entity.value, () => v.onChoose?.(entity), { size: 18, mono: true, active: v.indicator?.value === entity.value, color: HOLO.violet }));
          y += Math.ceil((v.choices?.length || 0) / 2) * 56 + 8;
        }
        this.button(x, y, w, 80, 'Run the hunt', () => v.onRunHunt?.(), { color: HOLO.accent, size: 26, disabled: Boolean(step.indicator && !v.indicator), sub: `${v.indicator ? `${v.indicator.value} · ` : ''}results on the right · recorded` });
      } else if (step.kind === 'action') {
        this.button(x, y, w, 80, 'Done', () => v.onDone?.(), { color: HOLO.accent, size: 28, sub: 'you do it; SIEM XR does not' });
      } else if (step.kind === 'note') {
        this.button(x, y, w, 80, step.conclusion ? 'Write the conclusion…' : 'Write the note…', () => v.onOpenStep?.(), { color: HOLO.accent, size: 26, sub: 'keyboard on the results panel' });
      }
      if (step.kind !== 'ask') this.button(x, bottom - 64, w / 2 - 6, 60, 'Skip step', () => v.onSkip?.(), { size: 22 });
      this.button(x + w / 2 + 6, bottom - 64, w / 2 - 6, 60, 'Step panel', () => v.onOpenStep?.(), { size: 22 });
    } else if (run && !run.done) {
      this.button(x, bottom - 64, w, 60, 'Back to the current step', () => v.onSelect?.(null), { size: 22 });
    } else if (run?.done) {
      this.button(x, bottom - 64, w, 60, 'Save the case report', () => v.onReport?.(), { size: 22, color: HOLO.accent });
    }
  }
}
