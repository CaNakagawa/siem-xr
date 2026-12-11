// Hunt controller: what the hunt panels show and what tapping them does.
//
// Normal room: one panel. Selecting an alert lists its indicators; an indicator (or a graph
// node) lists its hunt options; an option runs on the gateway and shows the rows; a row pivots
// to the indicators it holds. Hunt mode: the same panel becomes a console (standard searches and
// a lookup keyboard), a second panel shows results, and every result grows the entity graph.
//
// Playbooks (2026-12): an alert's indicators view offers the playbook its rule names or whose
// triggers match (or the list of all playbooks). Starting one opens a case if needed; each step
// is completed on the gateway, which records it in the case journal. A hunt step runs the hunt in
// the case and moves on when it succeeds; Back from its results returns to the playbook.
//
// Workflow (2026-12-08): in Hunt mode a third, wide window shows the whole playbook as a
// flowchart (scene/workflow-math.js): the path walked, the current step and its buttons, the
// branches ahead. Investigating an alert whose case has an unfinished run brings that run back;
// without one, the window offers the playbook that matches the alert.

import { api } from './api.js';
import { mergeHuntGraph, LOOKUPS } from './scene/hunt-graph.js';
import { openingHunts } from './scene/related.js';

export function createHuntController({ panel, results, graph, room, timeline, onAlert, onEnter, onExit, onAddIndicator, onGraph, chooseCase, finishCase = null, onDecide = null, message, onResult, canPlaybooks = () => true, training = () => false, workflow = null }) {
  let standard = [];
  let mode = false;
  let huntGraph = null;
  let lookupType = 'ip', input = '', shift = false, status = '';
  // Typing has started in this Hunt mode visit (a key typed into the box, or a tap on the console).
  // Until then, with the box empty, H closes Hunt mode like it opened it (h-not-toggle in the QA).
  let armed = false;
  let noting = false; // "+ Note" pressed with an empty box: the box takes the note, Enter saves it
  let stack = [];
  let caseItem = null; // the open investigation case (cases.mjs on the gateway), or null
  let enteredAlert = null;
  let focus = []; // investigation (0.8.0): the alerts under investigation, in the order added
  let opening = 0; // ticket of the running opening hunts, so a new investigation stops the old one
  let saveTimer = null;
  let caseRuns = []; // playbook runs of the open case
  let pb = null; // the playbook on screen: { playbook, runId, alert, chosen: Map stepId → entity }
  let wf = { selected: null, scroll: 0, suggestion: null, current: null }; // the workflow window
  // The alert the analyst is working from: indicator hunts search around its time, not "now".
  let anchorAlert = null;
  const anchorAt = () => (focus[0] || anchorAlert)?.time || null;
  const nav = () => (mode ? results : panel);
  // Every graph change also refreshes the related-alert markers and history (main.js).
  const showGraph = (value) => { graph.setGraph(value); onGraph?.(); };

  // Standard searches come from the gateway's hunt files, grouped by ATT&CK tactic, ten per page.
  const PAGE = 10;
  let page = 0;
  const pages = () => Math.max(1, Math.ceil(standard.length / PAGE));
  const standardView = () => ({
    standard: standard.slice(page * PAGE, page * PAGE + PAGE), page, pages: pages(),
    onPage: (delta) => { page = (page + delta + pages()) % pages(); if (mode) drawConsole(); else home(); },
  });
  function loadCatalog() {
    return api.huntInfo().then((info) => {
      standard = info.standard || [];
      page = Math.min(page, pages() - 1);
      const problems = info.huntFiles?.problems?.length || 0;
      status = `${info.sources?.length ? `sources: ${info.sources.join(', ')}` : 'no hunting source'}${problems ? ` · ${problems} hunt file problem(s)` : ''}`;
      if (mode) drawConsole(); else if (!stack.length || stack[stack.length - 1]?.kind === 'idle') home();
    }).catch(() => { status = 'hunting unavailable'; });
  }
  loadCatalog();

  function go(view, { reset = false } = {}) {
    if (reset) stack = [];
    stack.push(view);
    nav().show(view);
  }
  function back() {
    stack.pop();
    const top = stack[stack.length - 1];
    if (top?.refresh) top.refresh(); // live views (the playbook) redraw from the current state
    else if (top) nav().show(top);
    else home();
  }
  const transient = (view) => nav().show(view); // loading and error views are not kept

  function home() {
    stack = [];
    if (!mode) anchorAlert = null;
    if (mode) results.show({ kind: 'loading', title: 'Results', text: 'Run a standard search or a lookup from the console, or tap a node in the graph.' });
    else panel.show({ kind: 'idle', ...standardView(), onSearch: (search) => run(search.id, null, search.label), onHuntMode: () => enter() });
  }

  /** options.otherOpen: per entity, the other open alerts that name it (shown on its row). */
  function indicators(alert, { otherOpen = [] } = {}) {
    if (mode) return;
    anchorAlert = alert;
    const view = { kind: 'indicators', alert, entities: alert.entities, otherOpen, onPick: (entity) => pivots(entity), onHuntMode: () => investigate(alert), onTriage: () => triageRun({ alertId: alert.id }, `Triage: ${alert.title}`, alert) };
    go(view, { reset: true });
    if (!canPlaybooks()) return;
    // The playbook offer arrives after the view: the indicators never wait for it.
    api.playbookSuggest(alert.id).then(({ suggestions }) => {
      if (stack[stack.length - 1] !== view) return;
      view.playbook = suggestions[0] || null;
      view.onPlaybook = () => (view.playbook ? startPlaybook(view.playbook.id, alert) : choosePlaybook(alert));
      nav().show(view);
    }).catch(() => {});
  }

  async function pivots(entity, { reset = false } = {}) {
    transient({ kind: 'loading', title: entity.value, text: 'Finding hunt options…' });
    try {
      const catalog = await api.huntPivots(entity.type, entity.value);
      const scope = entity.type === 'ip' ? (catalog.pivots.some((p) => p.id === 'ip.devices') ? 'internal' : 'external') : '';
      go({ kind: 'pivots', subject: entity, scope, pivots: catalog.pivots, onRun: (pivot) => run(pivot.id, entity, pivot.label), onBack: back }, { reset });
    } catch (error) {
      transient({ kind: 'error', title: 'Not a valid indicator', text: error.message, onBack: back });
    }
  }

  /** Run a hunt and show its rows. Resolves to the result, or null when it failed. */
  async function run(id, entity, title) {
    if (id === 'triage') return triageRun({ indicators: [entity] }, title || `Triage of ${entity.value}`);
    transient({ kind: 'loading', title, text: entity ? `Searching for ${entity.value}…` : 'Running the search on the gateway…' });
    try {
      const result = await api.hunt(id, entity?.type || '', entity?.value || '', caseItem?.id, training(), entity ? anchorAt() : null);
      let graphNote = '';
      if (mode) {
        huntGraph = mergeHuntGraph(huntGraph, result);
        showGraph(huntGraph);
        // The banner names what is investigated (the case or alert), not the last value searched:
        // the results panel names that, and a hash cut to fit said nothing.
        room.setSubject(caseItem?.title || enteredAlert?.title || title);
        const { added = 0, skipped = 0 } = huntGraph.lastRun || {};
        if (skipped) graphNote = `graph: +${added} nearest the alert, ${skipped} more in this table (tap a row to add)`;
      }
      if (caseItem && result.case) { saveGraph(); refreshCase(); }
      const view = {
        kind: 'results', result, offset: 0, graphNote,
        onScroll: (delta) => { view.offset = Math.max(0, view.offset + delta); nav().show(view); },
        onRow: (row) => pick(row),
        onBack: back,
      };
      go(view);
      message?.(`${result.title}: ${result.rows.length} row(s)`);
      onResult?.(result);
      return result;
    } catch (error) {
      transient({ kind: 'error', title, text: error.message, onBack: () => { const top = stack[stack.length - 1]; if (top?.refresh) top.refresh(); else if (top) nav().show(top); else home(); } });
      return null;
    }
  }

  function pick(row) {
    // In Hunt mode a tapped row joins the graph (a hunt adds only the rows nearest the alert).
    if (mode && row.entities?.length) { huntGraph = mergeHuntGraph(huntGraph, { hunt: 'row', subject: null, rows: [row] }, 60, 99); showGraph(huntGraph); saveGraph(); }
    if (row.entities.length === 1 && !row.alertId) return pivots(row.entities[0]);
    go({ kind: 'row', row, onPick: (entity) => pivots(entity), onAlert: (id) => { if (mode) exit(); onAlert(id); }, onBack: back });
  }

  // ---- Hunt mode console -------------------------------------------------------------------

  function clearGraph() { huntGraph = null; showGraph({ nodes: [], edges: [] }); room.setSubject(caseItem?.title || ''); if (caseItem) saveGraph(); }
  function drawConsole() {
    panel.show({
      kind: 'console', ...standardView(), lookupType, input, shift, status, noting,
      onSearch: (search) => run(search.id, null, search.label),
      onType: (type) => { lookupType = type; drawConsole(); },
      onKey: key,
      onGo: () => (noting ? addNote() : lookup()),
      onExit: exit,
      onClear: clearGraph,
      caseTitle: caseItem?.title || '', caseCounts: caseItem?.counts || null,
      onNewCase: newCase, onCases: listCases, onNote: addNote,
      onTimeline: () => { if (!caseItem) return message?.('Open or create a case first'); timeline.show(!timeline.opened); },
      onReport: saveReport, onCloseCase: closeCase,
    });
  }

  // ---- Cases ---------------------------------------------------------------------------------

  const countsOf = (item) => ({ alerts: item.alerts.length, hunts: item.hunts.length, notes: item.notes.length, indicators: item.indicators.length });
  function useCase(item) {
    caseItem = { id: item.id, title: item.title, revision: item.revision, counts: item.counts || countsOf(item), alertIds: (item.alerts || []).map((alert) => alert.id) };
    if (item.playbooks) caseRuns = item.playbooks;
    if (pb && !caseRuns.some((entry) => entry.runId === pb.runId)) pb = null; // another case
    timeline.setEvents(item.timeline || [], item.title);
    if (mode) drawConsole();
    drawWorkflow();
  }
  async function refreshCase() {
    if (!caseItem) return;
    try { useCase((await api.caseGet(caseItem.id)).case); } catch (error) { message?.(`Case: ${error.message}`); }
  }
  // The hunt graph is saved to the case shortly after it changes (one request per burst of hunts).
  function saveGraph() {
    if (!caseItem) return;
    clearTimeout(saveTimer);
    const id = caseItem.id;
    saveTimer = setTimeout(() => {
      api.caseUpdate(id, { graph: huntGraph || { nodes: [], edges: [] } }).then(({ case: item }) => { if (caseItem?.id === id) caseItem.revision = item.revision; })
        .catch((error) => message?.(`Case graph not saved: ${error.message}`));
    }, 800);
  }
  async function newCase() {
    try {
      const title = input.trim();
      const { case: item } = await api.caseCreate({ ...(title ? { title } : {}), ...(enteredAlert ? { alertId: enteredAlert.id } : {}) });
      input = '';
      useCase(item);
      saveGraph(); // the graph already on screen becomes the case's starting graph
      message?.(`Case opened: ${item.title}`);
    } catch (error) { message?.(`Case: ${error.message}`); }
  }
  async function openCase(id) {
    try {
      const { case: item } = await api.caseGet(id);
      useCase(item);
      const unfinished = (item.playbooks || []).find((entry) => !entry.done);
      if (unfinished) message?.(`Playbook in progress: ${unfinished.title} (Resume from the alert or the case)`);
      huntGraph = item.graph?.nodes?.length ? item.graph : huntGraph;
      if (mode && huntGraph) showGraph(huntGraph);
      room.setSubject(item.title);
      timeline.show(true);
      message?.(`Case: ${item.title} · ${item.hunts.length} hunt(s), ${item.notes.length} note(s)`);
    } catch (error) { message?.(`Case: ${error.message}`); }
  }
  async function listCases() {
    try {
      const { cases } = await api.cases();
      if (!cases.length) return message?.('No cases yet: type a title in the box (optional) and tap New case');
      chooseCase?.(cases.slice(0, 9), openCase);
    } catch (error) { message?.(`Cases: ${error.message}`); }
  }
  async function addNote() {
    const text = input.trim();
    if (!caseItem) return message?.('Open or create a case first, then type the note in the box');
    // Pressed with an empty box: the box is now for the note (type it, then Enter or Save note).
    if (!text) { noting = true; drawConsole(); return message?.('Type the note, then press Enter or Save note (start with "Conclusion:" for the report summary)'); }
    try { useCase((await api.caseNote(caseItem.id, text)).case); input = ''; noting = false; drawConsole(); message?.('Note added to the case'); } catch (error) { message?.(`Note: ${error.message}`); }
  }
  async function saveReport() {
    if (!caseItem) return message?.('Open or create a case first');
    try {
      const { file } = await api.caseReport(caseItem.id);
      message?.(`Report saved on the gateway: ${file}`);
      return file;
    } catch (error) { message?.(`Report: ${error.message}`); }
  }
  /** Put the case away on this headset (it stays on the gateway as it is). */
  function putAway(text = 'Case put away on this headset (it stays open on the gateway)') {
    caseItem = null;
    caseRuns = [];
    pb = null;
    drawWorkflow();
    timeline.setEvents([], '');
    timeline.show(false);
    if (mode) drawConsole();
    message?.(text);
  }
  /**
   * Close the case: `finishCase` (main.js) asks whether to close it on the gateway, and its open
   * alerts with a verdict, or only put it away. It closes the alerts itself, while the case is
   * still open here, so each change is journaled in the case.
   */
  async function closeCase() {
    if (!caseItem || !finishCase) return putAway();
    const item = { ...caseItem };
    const choice = await finishCase(item);
    if (!choice) return;
    if (choice.action === 'away') return putAway();
    try {
      await api.caseUpdate(item.id, { status: 'closed' });
      putAway(choice.closed ? `Case closed with ${choice.closed} alert${choice.closed === 1 ? '' : 's'}` : 'Case closed');
    } catch (error) {
      message?.(`Close case: ${error.message}`);
    }
  }

  function key(value) {
    const top = stack[stack.length - 1];
    if (top?.kind === 'playbook') {
      if (value === 'shift') shift = !shift;
      else if (value === 'Backspace') input = input.slice(0, -1);
      else if (value === 'Clear') input = '';
      else if (value === 'Enter') return top.step?.kind === 'note' ? top.onNote?.() : undefined;
      else if (value.length === 1 && input.length < 600) input += value;
      return showPlaybook();
    }
    const adding = top?.kind === 'add';
    if (value === 'shift') shift = !shift;
    else if (value === 'Backspace') input = input.slice(0, -1);
    else if (value === 'Clear') input = '';
    else if (value === 'Enter') return adding ? addIt(false) : noting ? addNote() : lookup();
    else if (value.length === 1 && input.length < 120) input += value;
    if (adding) { stack.pop(); addView(); } else if (mode) drawConsole();
  }

  // ---- Triage ------------------------------------------------------------------------------

  /** Context of an alert's indicators, or of one indicator, in one request (gateway triage.mjs). */
  async function triageRun(body, title, alert = null) {
    transient({ kind: 'loading', title, text: 'Collecting the device, user and indicator context…' });
    try {
      const result = await api.triage({ ...body, ...(caseItem ? { caseId: caseItem.id } : {}), ...(training() ? { training: true } : {}), ...(!body.alertId && anchorAt() ? { at: anchorAt() } : {}) });
      if (result.case) refreshCase();
      const view = {
        kind: 'triage', title, result, offset: 0,
        // Triage of an alert ends with the first decision, here where the analyst is reading:
        // Close and Escalate open the verdict and reason menus; Investigate opens Hunt mode.
        ...(alert && onDecide && !mode ? { decide: {
          close: () => onDecide(alert, 'closed'),
          escalate: () => onDecide(alert, 'escalated'),
          investigate: () => investigate(alert),
        } } : {}),
        onPick: (entity) => pivots(entity),
        onScroll: (delta) => { view.offset = Math.max(0, Math.min(result.indicators.length - 1, view.offset + delta)); nav().show(view); },
        onBack: back,
      };
      go(view);
      message?.(`${title}: ${result.indicators.length} indicator(s), ${result.ran} hunt(s)${result.case ? ' · saved in the case' : ''}`);
      return result;
    } catch (error) {
      transient({ kind: 'error', title, text: error.message, onBack: back });
      return null;
    }
  }

  // ---- Playbooks -----------------------------------------------------------------------------

  /** All playbooks, to pick one when none matches the alert. */
  async function choosePlaybook(alert) {
    transient({ kind: 'loading', title: 'Playbooks', text: 'Loading the playbooks from the gateway…' });
    try {
      const { playbooks, repository } = await api.playbooks();
      go({
        kind: 'playbooks', playbooks, repository,
        onPick: (entry) => startPlaybook(entry.id, alert),
        onSync: repository?.configured ? async () => {
          try { const { playbooks: count } = await api.playbookSync(); message?.(`Playbooks reloaded: ${count}`); stack.pop(); choosePlaybook(alert); } catch (error) { message?.(`Reload: ${error.message}`); }
        } : null,
        onBack: back,
      });
    } catch (error) { transient({ kind: 'error', title: 'Playbooks', text: error.message, onBack: back }); }
  }

  /** Start (or resume) a playbook for `alert`: a case is opened for the alert when none holds it. */
  async function startPlaybook(id, alert) {
    transient({ kind: 'loading', title: 'Playbook', text: 'Opening the playbook…' });
    try {
      const { playbook } = await api.playbook(id);
      if (!caseItem || (alert && !caseItem.alertIds?.includes(alert.id))) {
        // The alert may already be in an open case (a reload, another headset): carry on there.
        const { cases: open = [] } = alert ? await api.cases() : {};
        // Prefer the case where this playbook is still running, then the latest open case with the alert.
        const holding = open.filter((one) => one.status !== 'closed' && one.alertIds?.includes(alert.id));
        const earlier = holding.find((one) => one.openPlaybooks?.includes(id)) || holding[0];
        if (earlier) {
          useCase((await api.caseGet(earlier.id)).case);
          message?.(`Case resumed: ${earlier.title}`);
        } else {
          const { case: created } = await api.caseCreate(alert ? { alertId: alert.id } : {});
          useCase(created);
          message?.(`Case opened: ${created.title}`);
        }
      }
      const { case: item } = await api.playbookStart(caseItem.id, id);
      useCase(item);
      const runs = (item.playbooks || []).filter((entry) => entry.id === id);
      const current = runs.find((entry) => !entry.done) || runs[runs.length - 1];
      pb = { playbook, runId: current.runId, alert: alert || null, chosen: new Map() };
      input = '';
      showPlaybook();
    } catch (error) { transient({ kind: 'error', title: 'Playbook', text: error.message, onBack: back }); }
  }

  /** Indicators a hunt step can use: the alert's, then the graph's (Hunt mode), of the step's type. */
  function candidates(type) {
    const all = [...(pb.alert?.entities || []), ...focus.flatMap((alert) => alert.entities), ...(huntGraph?.nodes || []).map((node) => ({ type: node.type, value: node.value }))];
    const seen = new Set();
    return all.filter((entity) => entity.type === type && !seen.has(entity.value) && seen.add(entity.value)).slice(0, 4);
  }

  function showPlaybook() {
    if (!pb) return home();
    const runEntry = caseRuns.find((entry) => entry.runId === pb.runId);
    const step = runEntry && !runEntry.done ? pb.playbook.steps.find((entry) => entry.id === runEntry.current) : null;
    const choices = step?.indicator ? candidates(step.indicator) : [];
    const indicator = step ? pb.chosen.get(step.id) || choices[0] || null : null;
    const view = {
      kind: 'playbook', playbook: pb.playbook, run: runEntry, step, choices, indicator, input, shift,
      onOption: (option) => advance(step, { option }),
      onDone: () => advance(step, {}),
      onSkip: () => advance(step, { skip: true }),
      onNote: () => (input.trim() ? advance(step, { text: input.trim() }) : message?.('Type the note with the keyboard first')),
      onChoose: (entity) => { pb.chosen.set(step.id, entity); showPlaybook(); },
      onRunHunt: () => huntStep(step, indicator),
      onKey: key,
      onReport: saveReport,
      onBack: back,
      refresh: showPlaybook,
    };
    if (stack[stack.length - 1]?.kind === 'playbook') { stack[stack.length - 1] = view; nav().show(view); } else go(view);
    drawWorkflow();
  }

  async function advance(step, body) {
    if (!step || !caseItem) return;
    try {
      const { case: item } = await api.playbookStep(caseItem.id, pb.runId, { step: step.id, ...body });
      useCase(item);
      if (body.text) input = '';
      const runEntry = caseRuns.find((entry) => entry.runId === pb.runId);
      if (runEntry?.done) message?.(`Playbook finished: ${pb.playbook.title}`);
    } catch (error) {
      message?.(`Playbook: ${error.message}`);
      if (error.code === 'playbook_step' || error.code === 'playbook_changed') await refreshCase();
    }
    if (stack[stack.length - 1]?.kind === 'playbook') showPlaybook();
  }

  /** A hunt step: run the hunt in the case; when it succeeds, the step is done (Back returns here). */
  async function huntStep(step, indicator) {
    if (step.indicator && !indicator) return message?.(`This step needs a ${step.indicator}: add it to the graph or skip the step`);
    const result = await run(step.hunt, step.indicator ? indicator : null, step.title);
    if (!result || !caseItem) return;
    try {
      const { case: item } = await api.playbookStep(caseItem.id, pb.runId, { step: step.id });
      useCase(item);
    } catch (error) { message?.(`Playbook: ${error.message}`); }
  }

  // ---- Workflow window (Hunt mode) ------------------------------------------------------------

  /** The playbook of an investigation: its unfinished run in the case, else the one that matches the alert. */
  async function workflowFor(alert) {
    if (!canPlaybooks() || !workflow) return;
    wf.suggestion = null;
    const unfinished = caseRuns.filter((entry) => !entry.done).pop();
    if (unfinished && pb?.runId !== unfinished.runId) {
      try {
        const { playbook } = await api.playbook(unfinished.id);
        pb = { playbook, runId: unfinished.runId, alert, chosen: new Map() };
        message?.(`Playbook resumed: ${playbook.title}`);
      } catch (error) { message?.(`Playbook: ${error.message}`); }
    }
    if (!pb && alert) {
      try { wf.suggestion = (await api.playbookSuggest(alert.id)).suggestions[0] || null; } catch { /* the window still offers the list */ }
    }
    drawWorkflow();
  }

  function drawWorkflow() {
    if (!workflow) return;
    // Only in an investigation (an alert in focus) or while a playbook runs: plain Hunt mode stays as it was.
    if (!mode || !canPlaybooks() || (!pb && !focus.length)) return workflow.hide?.();
    const alert = enteredAlert || focus[0] || null;
    if (!pb) {
      workflow.show({
        kind: 'workflow', playbook: null, suggestion: wf.suggestion,
        onStart: (entry) => startPlaybook(entry.id, alert),
        onChoose: () => choosePlaybook(alert),
      });
      return;
    }
    const run = caseRuns.find((entry) => entry.runId === pb.runId) || null;
    const current = run && !run.done ? run.current : null;
    if (current !== wf.current) { wf.current = current; wf.selected = null; wf.scroll = 0; } // moved on: follow it
    const step = current ? pb.playbook.steps.find((entry) => entry.id === current) : null;
    const choices = step?.indicator ? candidates(step.indicator) : [];
    const indicator = step ? pb.chosen.get(step.id) || choices[0] || null : null;
    workflow.show({
      kind: 'workflow', playbook: pb.playbook, run, step, choices, indicator,
      selected: wf.selected, scroll: wf.scroll,
      onSelect: (id) => { wf.selected = id === current ? null : id; drawWorkflow(); },
      onScroll: (delta) => { wf.scroll += delta; drawWorkflow(); },
      onOption: (option) => advance(step, { option }),
      onDone: () => advance(step, {}),
      onSkip: () => advance(step, { skip: true }),
      onChoose: (entity) => { pb.chosen.set(step.id, entity); drawWorkflow(); },
      onRunHunt: () => huntStep(step, indicator),
      onOpenStep: () => showPlaybook(),
      onReport: saveReport,
      onStart: (entry) => startPlaybook(entry.id, alert),
    });
  }

  // ---- Adding an indicator by hand -----------------------------------------------------------

  function addView() {
    go({
      kind: 'add', lookupType, input, shift,
      onType: (type) => { lookupType = type; stack.pop(); addView(); },
      onKey: key,
      onAdd: () => addIt(false),
      onAddHunt: () => addIt(true),
      onBack: back,
    });
  }

  async function addIt(thenHunt) {
    const entity = { type: lookupType, value: input.trim() };
    if (!entity.value) return;
    try {
      await api.huntPivots(entity.type, entity.value); // the gateway validates the indicator
    } catch (error) {
      return transient({ kind: 'error', title: 'Not a valid indicator', text: error.message, onBack: () => nav().show(stack[stack.length - 1]) });
    }
    input = '';
    onAddIndicator?.(entity);
    if (caseItem) api.caseIndicator(caseItem.id, entity).then(() => refreshCase()).catch((error) => message?.(`Case: ${error.message}`));
    message?.(`Added ${entity.type} ${entity.value} to the graph`);
    if (thenHunt) pivots(entity, { reset: true }); else back();
  }

  function lookup() {
    const value = input.trim();
    if (!value) return;
    pivots({ type: lookupType, value }, { reset: true });
  }

  function enter(alert) {
    if (mode) return;
    mode = true;
    armed = false;
    stack = [];
    enteredAlert = alert || null;
    if (alert && caseItem) api.caseAlert(caseItem.id, alert.id).then(({ case: item }) => useCase(item)).catch(() => {});
    huntGraph = alert ? mergeHuntGraph(null, { hunt: 'alert', subject: null, rows: [{ entities: alert.entities }] }) : { nodes: [], edges: [], runs: 0 };
    if (alert?.entities.some((entity) => entity.type === 'host')) lookupType = 'host';
    onEnter();
    showGraph(huntGraph);
    room.setSubject(alert ? alert.title : '');
    drawConsole();
    home();
    drawWorkflow();
  }

  function exit() {
    if (!mode) return;
    mode = false;
    noting = false;
    stack = [];
    focus = [];
    opening += 1;
    onExit();
    home();
    drawWorkflow();
  }

  // ---- Investigation (0.8.0) -----------------------------------------------------------------

  /**
   * Focus the room on one alert: Hunt mode with only the investigation windows, a case for the
   * alert (a new one unless the open case already holds it), the alert's indicators in the graph,
   * and the first hunts run on their own (process activity, process tree, sign-ins, connections).
   */
  async function investigate(alert) {
    if (!alert) return;
    if (mode) exit();
    focus = [alert];
    enter(alert);
    const ticket = ++opening;
    try {
      if (!caseItem || !caseItem.alertIds?.includes(alert.id)) {
        // After a reload: an open case with this alert and an unfinished playbook carries on.
        const { cases: open = [] } = canPlaybooks() ? await api.cases().catch(() => ({})) : {};
        const running = open.find((one) => one.status !== 'closed' && one.alertIds?.includes(alert.id) && one.openPlaybooks?.length);
        if (running) {
          const { case: item } = await api.caseGet(running.id);
          useCase(item);
          huntGraph = item.graph?.nodes?.length ? mergeHuntGraph(item.graph, { hunt: 'alert', subject: null, rows: [{ entities: alert.entities }] }) : huntGraph;
          if (huntGraph) showGraph(huntGraph);
          message?.(`Investigation continues in ${item.title}`);
        } else {
          const { case: item } = await api.caseCreate({ alertId: alert.id });
          useCase(item);
          saveGraph();
          message?.(`Investigation started · ${item.title}`);
        }
      } else {
        message?.(`Investigation continues in ${caseItem.title}`);
      }
      timeline.show(true);
    } catch (error) { message?.(`Case: ${error.message}`); }
    if (ticket === opening) await workflowFor(alert);
    for (const hunt of openingHunts(alert)) {
      if (ticket !== opening || !mode) return;
      await run(hunt.id, hunt.entity, hunt.label);
    }
  }

  /** Bring another alert into the investigation: its indicators join the graph and it joins the case. */
  async function addAlert(alert) {
    if (!alert) return;
    if (!mode) return investigate(alert);
    if (focus.some((item) => item.id === alert.id)) return message?.('That alert is already in this investigation');
    focus.push(alert);
    huntGraph = mergeHuntGraph(huntGraph, { hunt: `alert:${alert.id}`, subject: null, rows: [{ entities: alert.entities }] });
    showGraph(huntGraph);
    if (caseItem) {
      try { useCase((await api.caseAlert(caseItem.id, alert.id)).case); saveGraph(); } catch (error) { message?.(`Case: ${error.message}`); }
    }
    message?.(`Added to the investigation: ${alert.title}`);
  }

  return {
    get mode() { return mode; },
    get focus() { return focus; },
    investigate, addAlert,
    get caseId() { return caseItem?.id || null; },
    openCase, refreshCase, listCases, saveReport, closeCase, clearGraph,
    startPlaybook, choosePlaybook,
    /** The playbook files changed on the gateway: an open playbook keeps its run (the gateway refuses a changed one). */
    reloadPlaybooks: () => message?.('Playbooks updated on the gateway'),
    addAlertToCase: async (alertId) => { if (!caseItem) return false; useCase((await api.caseAlert(caseItem.id, alertId)).case); return true; },
    home, indicators, enter, exit, addView, run, back,
    /** The time indicator hunts are anchored on: the alert under investigation, or the one worked from. */
    get anchorAt() { return anchorAt(); },
    setAnchor: (alert) => { anchorAlert = alert || null; },
    pickRow: (row) => pick(row),
    /** The gateway's hunt files changed: reload the standard searches (pivots load on demand). */
    reloadCatalog: () => loadCatalog().then(() => message?.('Hunt catalogue updated')),
    get canBack() { return stack.length > 1; },
    /** Desktop Hunt-mode bar (main.js): "+ Note" opens the console's note field, as its own button does. */
    note: () => { if (!mode) return; armed = true; stack = []; addNote(); },
    /** Desktop Hunt-mode bar: show the case timeline (there is one once a case is open). */
    showTimeline: () => { if (!caseItem) return message?.('Open or create a case first'); timeline.show(true); return true; },
    /** A tap on the console: what the keyboard types next goes to its box, H included. */
    arm: () => { armed = true; },
    /**
     * H closes Hunt mode only before typing starts: box empty, no note or playbook note open, nothing
     * typed and no tap on the console since Hunt mode opened. A host name starting with H typed
     * straight away needs a tap on the box first (the help says so).
     */
    get hCloses() { const top = stack[stack.length - 1]; return mode && !armed && !input && !noting && top?.kind !== 'add' && !this.typing; },
    /** What the console shows now (its kind, ':note' while a case note is being typed): for tests. */
    get screen() { const top = stack[stack.length - 1]; if (!mode && !top) return ''; return `${top?.kind || 'console'}${noting ? ':note' : ''}`; },
    toggle: () => (mode ? exit() : enter()),
    node: (node) => pivots({ type: node.type, value: node.value }, { reset: true }),
    /** A key from the floating keyboard, for the lookup box. */
    keyInput: (value) => { armed = true; key(value); },
    /** A playbook note is on screen: the physical keyboard types into it, in Hunt mode or not. */
    get typing() { const top = stack[stack.length - 1]; return top?.kind === 'playbook' && top.step?.kind === 'note'; },
    /** Physical keyboard on the desktop, while the console or a playbook note is up. */
    type(event) {
      if (!mode && !this.typing) return false;
      if (event.key === 'Enter' || event.key === 'Backspace' || event.key.length === 1) armed = true; // not Shift or arrows
      if (event.key === 'Enter') key('Enter');
      else if (event.key === 'Backspace') key('Backspace');
      else if (event.key.length === 1) key(event.key);
      else return false;
      return true;
    },
    lookups: LOOKUPS,
  };
}
