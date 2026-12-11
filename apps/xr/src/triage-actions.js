// Client-side undo history. Every write uses the exact status and revision the analyst saw.
const STATUS_WORD = { acknowledged: 'Acknowledged', escalated: 'Escalated', closed: 'Closed', open: 'Reopened' };
const version = (alert) => ({ status: alert.status, revision: alert.statusRevision ?? 0 });

export function createTriageActions({ write, apply, notify }) {
  const history = [];
  let busy = false;

  async function change(alert, status, entry, details = {}) {
    if (busy) {
      notify('A status change is pending. Wait for confirmation.');
      return;
    }
    if (!alert || alert.status === status) return;
    busy = true;
    const expected = version(alert);
    try {
      const { alert: updated } = await write(alert.id, status, expected, details);
      if (entry) {
        history.pop();
        // A successful undo restores the previous local edit at a new server revision.
        const previous = history.findLast((item) => item.alert?.id === alert.id);
        if (previous && previous.alert.statusRevision === entry.previous.revision) previous.alert = updated;
      } else {
        history.push({ alert: updated, previous: expected });
        if (history.length > 20) history.shift();
      }
      apply(updated, { effect:entry ? alert.status : status, reverse:Boolean(entry) });
      const pending = !entry && (status === 'closed' && !details.verdict) ? ' · verdict pending (add it in the triage log)' : '';
      notify(entry ? `Undone just now: ${alert.title} is ${status} again` : `${STATUS_WORD[status]}: ${alert.title}${pending} · Undo reverts it`);
    } catch (error) {
      if (error.code === 'status_conflict' && error.alert) {
        apply(error.alert);
        // This alert's earlier edits have been superseded. Other alerts remain undoable.
        for (let i = history.length - 1; i >= 0; i--) {
          if (history[i].alert?.id === alert.id && history[i].alert.statusRevision < error.alert.statusRevision) history.splice(i, 1);
        }
      }
      notify(`${entry ? 'Undo' : 'Status change'} failed: ${error.message}`);
    } finally {
      busy = false;
    }
  }

  /** One status for a group of repeats: one history entry, so one Undo restores them all. */
  async function changeMany(alerts, status, details = {}) {
    const todo = alerts.filter((alert) => alert && alert.status !== status);
    if (!todo.length) return;
    if (todo.length === 1) return change(todo[0], status, undefined, details);
    if (busy) { notify('A status change is pending. Wait for confirmation.'); return; }
    busy = true;
    const batch = [];
    let failed = 0;
    try {
      for (const alert of todo) {
        const expected = version(alert);
        try {
          const { alert: updated } = await write(alert.id, status, expected, details);
          batch.push({ alert: updated, previous: expected });
          apply(updated, batch.length === 1 ? { effect: status, reverse: false } : undefined);
        } catch (error) {
          failed++;
          if (error.code === 'status_conflict' && error.alert) apply(error.alert);
        }
      }
      if (batch.length) { history.push({ batch }); if (history.length > 20) history.shift(); }
      const pending = status === 'closed' && !details.verdict ? ' · verdict pending' : '';
      notify(`${STATUS_WORD[status]}: ${batch.length} repeat${batch.length === 1 ? '' : 's'} of ${todo[0].title}${pending}${failed ? ` · ${failed} changed elsewhere, left as they are` : ''} · Undo reverts it`);
    } finally {
      busy = false;
    }
  }

  async function undoBatch(entry) {
    if (busy) { notify('A status change is pending. Wait for confirmation.'); return; }
    busy = true;
    let restored = 0;
    try {
      for (const { alert, previous } of entry.batch) {
        try {
          const { alert: updated } = await write(alert.id, previous.status, { status: alert.status, revision: alert.statusRevision ?? 0 });
          apply(updated, restored === 0 ? { effect: alert.status, reverse: true } : undefined);
          restored++;
        } catch (error) {
          if (error.code === 'status_conflict' && error.alert) apply(error.alert);
        }
      }
      history.splice(history.indexOf(entry), 1);
      notify(`Undone just now: ${restored} of ${entry.batch.length} alerts restored`);
    } finally {
      busy = false;
    }
  }

  return {
    get canUndo() { return history.length > 0; },
    /** The same status (and verdict) for every alert of a group of repeats. */
    setStatusMany(alerts, status, details) { return changeMany(alerts, status, details); },
    /** details: { verdict, reason, note } (triage-reasons.js), optional. */
    setStatus(alert, status, details) { return change(alert, status, undefined, details); },
    undo() {
      const entry = history.at(-1);
      if (entry?.batch) return undoBatch(entry);
      if (entry) return change(entry.alert, entry.previous.status, entry);
    },
  };
}
