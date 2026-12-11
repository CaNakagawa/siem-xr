// Browser dialogs for triage: the verdict asked when closing or escalating from the desktop page,
// and the triage log, where every status change (most made quickly in the headset) can be
// completed with a verdict, a reason and a note. Everything is built with textContent: alert
// titles and notes come from SIEMs and analysts, never as HTML.

import { api } from './api.js';
import { VERDICTS, VERDICT_LABEL, reasonsFor } from './triage-reasons.js';

const $ = (id) => document.getElementById(id);
const OTHER = '__other__';
const STATUS_LABEL = { open: 'Open', acknowledged: 'Acknowledged', escalated: 'Escalated', closed: 'Closed' };

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === 'text') node.textContent = value;
    else if (key === 'className') node.className = value;
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  for (const child of [].concat(children)) if (child) node.append(child);
  return node;
}

/** The verdict, reason and note controls, filled from `current`. Returns { root, read() }. */
function triageFields(status, current = {}) {
  const root = el('div', { className: 'triage-fields' });
  let verdictSelect = null;
  if (status === 'closed') {
    verdictSelect = el('select', { name: 'verdict', 'aria-label': 'Verdict' }, [
      el('option', { value: '', text: 'Verdict: decide later' }),
      ...VERDICTS.map((verdict) => el('option', { value: verdict.id, text: `${verdict.label}: ${verdict.sub}` })),
    ]);
    verdictSelect.value = current.verdict || '';
    root.append(el('label', { text: 'Verdict' }, verdictSelect));
  }
  const reasonSelect = el('select', { name: 'reason', 'aria-label': 'Reason' });
  const otherInput = el('input', { type: 'text', maxLength: 200, placeholder: 'Your reason', 'aria-label': 'Other reason' });
  const fillReasons = () => {
    const list = reasonsFor(status, verdictSelect?.value || null);
    const chosen = current.reason || '';
    reasonSelect.replaceChildren(
      el('option', { value: '', text: 'Reason: none yet' }),
      ...list.map((reason) => el('option', { value: reason, text: reason })),
      el('option', { value: OTHER, text: 'Other (type it)' }),
    );
    if (!chosen) reasonSelect.value = '';
    else if (list.includes(chosen)) reasonSelect.value = chosen;
    else { reasonSelect.value = OTHER; otherInput.value = chosen; }
    otherInput.hidden = reasonSelect.value !== OTHER;
  };
  fillReasons();
  verdictSelect?.addEventListener('change', () => { current = { ...current, reason: '' }; fillReasons(); });
  reasonSelect.addEventListener('change', () => { otherInput.hidden = reasonSelect.value !== OTHER; if (!otherInput.hidden) otherInput.focus(); });
  const note = el('textarea', { rows: 3, maxLength: 2000, placeholder: 'Note (what you checked, who confirmed, ticket number)', 'aria-label': 'Note' });
  note.value = current.note || '';
  root.append(el('label', { text: 'Reason' }, [reasonSelect, otherInput]), el('label', { text: 'Note' }, note));
  return {
    root,
    read: () => ({
      ...(verdictSelect ? { verdict: verdictSelect.value } : {}),
      reason: reasonSelect.value === OTHER ? otherInput.value.trim() : reasonSelect.value,
      note: note.value.trim(),
    }),
  };
}

/**
 * Ask for the verdict and reason of a Close or Escalate on the desktop page. Resolves to
 * { verdict?, reason?, note? } (empty fields left out), or null when cancelled.
 */
export function askVerdict(alert, status) {
  const dialog = $('verdict');
  if (!dialog?.showModal) return Promise.resolve({});
  $('verdict-title').textContent = status === 'closed' ? 'Close this alert' : 'Escalate this alert';
  // The button says what it does (with the group size), not "Confirm".
  const many = alert.groupCount > 1 ? ` ${alert.groupCount} alerts` : '';
  $('verdict-save').textContent = status === 'closed' ? `Close${many || ' alert'}` : `Escalate${many || ' alert'}`;
  $('verdict-alert').textContent = alert.title;
  const fields = triageFields(status);
  $('verdict-fields').replaceChildren(fields.root);
  $('verdict-error').textContent = '';
  dialog.showModal();
  return new Promise((resolve) => {
    const done = (value) => { dialog.close(); cleanup(); resolve(value); };
    const confirm = (event) => {
      event.preventDefault();
      const read = fields.read();
      done(Object.fromEntries(Object.entries(read).filter(([, value]) => value)));
    };
    const cancel = () => done(null);
    const onClose = () => { cleanup(); resolve(null); };
    const cleanup = () => {
      $('verdict-form').removeEventListener('submit', confirm);
      $('verdict-cancel').removeEventListener('click', cancel);
      dialog.removeEventListener('close', onClose);
    };
    $('verdict-form').addEventListener('submit', confirm);
    $('verdict-cancel').addEventListener('click', cancel);
    dialog.addEventListener('close', onClose, { once: true });
  });
}

/** An entry still needs completing: closed without a verdict, or closed/escalated without a reason. */
export const needsCompletion = (entry) => (entry.status === 'closed' && !entry.verdict) || ((entry.status === 'closed' || entry.status === 'escalated') && !entry.reason);

/** Which entries a filter shows. */
export function filterEntries(entries, filter) {
  if (filter === 'todo') return entries.filter(needsCompletion);
  if (filter === 'headset') return entries.filter((entry) => entry.via === 'headset');
  return entries;
}

let log = { entries: [], you: '', lead: false };

function when(iso) { return String(iso || '').slice(0, 16).replace('T', ' '); }

function row(entry) {
  const tr = el('tr', { className: needsCompletion(entry) ? 'todo' : '' });
  const alert = entry.alert || {};
  tr.append(
    el('td', { text: when(entry.at) }),
    el('td', {}, [el('strong', { text: alert.title || entry.alertId }), el('small', { text: [alert.severity, alert.source, alert.host].filter(Boolean).join(' · ') })]),
    el('td', { text: `${STATUS_LABEL[entry.previous] || entry.previous || ''} → ${STATUS_LABEL[entry.status] || entry.status}` }),
    el('td', { text: VERDICT_LABEL[entry.verdict] || (entry.status === 'closed' ? 'pending' : '') }),
    el('td', { text: entry.reason || '' }),
    el('td', { className: 'note', text: entry.note || '' }),
    el('td', { text: `${entry.by}${entry.via === 'headset' ? ' (headset)' : entry.via === 'browser' ? ' (browser)' : ''}` }),
  );
  const canEdit = entry.by === log.you || log.lead;
  const action = el('td');
  if (canEdit && (entry.status === 'closed' || entry.status === 'escalated')) {
    const button = el('button', { type: 'button', className: 'secondary', text: needsCompletion(entry) ? 'Complete' : 'Edit' });
    button.addEventListener('click', () => editRow(tr, entry));
    action.append(button);
  }
  tr.append(action);
  return tr;
}

function editRow(tr, entry) {
  const fields = triageFields(entry.status, entry);
  const status = el('p', { className: 'error', role: 'alert' });
  const save = el('button', { type: 'button', text: 'Save' });
  const cancel = el('button', { type: 'button', className: 'secondary', text: 'Cancel' });
  const editor = el('tr', { className: 'editor' }, el('td', { colSpan: 8 }, [fields.root, el('div', { className: 'settings-actions' }, [cancel, save]), status]));
  tr.after(editor);
  tr.hidden = true;
  cancel.addEventListener('click', () => { editor.remove(); tr.hidden = false; });
  save.addEventListener('click', async () => {
    save.disabled = true;
    try {
      const { entry: updated } = await api.editTriage(entry.id, fields.read());
      log.entries = log.entries.map((item) => (item.id === updated.id ? updated : item));
      render();
    } catch (error) {
      status.textContent = error.message;
      save.disabled = false;
    }
  });
}

function render() {
  const filter = $('triage-filter').value;
  const shown = filterEntries(log.entries, filter);
  const todo = log.entries.filter(needsCompletion).length;
  const hiddenRows = log.entries.length - shown.length; // say what the filter hides: the analysts missed their own decisions behind it
  $('triage-summary').textContent = `${shown.length} shown · ${todo} to complete · ${log.entries.length} in the log${hiddenRows ? ` · ${hiddenRows} hidden by "Show" (choose Everything to see them)` : ''}`;
  $('triage-rows').replaceChildren(...shown.map(row));
  $('triage-empty').hidden = shown.length > 0;
  $('triage-empty').textContent = !log.entries.length ? 'Nothing here yet. Status changes made in the headset or on this page appear in this list.'
    : filter === 'todo' ? 'Nothing to complete: every close has a verdict and every close or escalation a reason.'
    : filter === 'headset' ? 'No changes made in the headset yet.' : 'Nothing here.';
}

/** Open the triage log dialog (toolbar button). */
export async function openTriageLog() {
  const dialog = $('triage-log');
  if (!dialog) return;
  if (!dialog.open) dialog.showModal();
  $('triage-summary').textContent = 'Loading…';
  try {
    log = await api.triageLog(500);
    render();
  } catch (error) {
    $('triage-summary').textContent = `Could not load the triage log: ${error.message}`;
  }
}

export function setupTriageLog() {
  $('open-triage')?.addEventListener('click', (event) => { event.currentTarget.blur(); openTriageLog(); });
  $('triage-filter')?.addEventListener('change', render);
  $('triage-refresh')?.addEventListener('click', openTriageLog);
  $('triage-close')?.addEventListener('click', () => $('triage-log').close());
}
