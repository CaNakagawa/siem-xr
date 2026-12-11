// Verdicts and ready-made reasons for closing and escalating an alert. Typing is slow in a
// headset, so the analyst picks one; the triage log page (browser) can add a note or change it
// later. Shared by the headset, the browser page and the gateway (which validates them).

export const VERDICTS = [
  { id: 'false_positive', label: 'False positive', sub: 'the rule fired on something harmless' },
  { id: 'benign', label: 'Benign', sub: 'real activity, expected or authorised' },
  { id: 'true_positive', label: 'True positive', sub: 'malicious or unwanted, already handled' },
];

export const CLOSE_REASONS = {
  false_positive: ['Rule too broad', 'Known admin or IT tool', 'Test or lab activity', 'Duplicate of another alert', 'Bad or incomplete data'],
  benign: ['Authorised admin work', 'Scheduled task or maintenance', 'Approved software or update', 'User confirmed the activity'],
  true_positive: ['Contained', 'Blocked by a security control', 'Handed to incident response'],
};

export const ESCALATE_REASONS = ['Needs tier 2 review', 'Possible compromise', 'Critical asset or VIP user', 'Outside my access', 'Needs more data'];

export const VERDICT_LABEL = Object.fromEntries(VERDICTS.map((verdict) => [verdict.id, verdict.label]));

/** Ready-made reasons for a status (and verdict, when closing). */
export function reasonsFor(status, verdict) {
  if (status === 'closed') return CLOSE_REASONS[verdict] || [];
  if (status === 'escalated') return ESCALATE_REASONS;
  return [];
}

/** A short line for cards and panels: "False positive · Rule too broad". */
export function verdictLine({ verdict, reason } = {}) {
  return [VERDICT_LABEL[verdict], reason].filter(Boolean).join(' · ');
}

/**
 * Checks the triage details sent with a status change or a later edit. Returns
 * { verdict, reason, note } with only the fields given, or throws an Error with a message.
 * The reason may be one of the ready-made ones or a short text written in the browser.
 */
export function cleanTriage(status, input = {}) {
  const out = {};
  if (input.verdict !== undefined && input.verdict !== null && input.verdict !== '') {
    if (status !== 'closed') throw new Error('A verdict goes with Close only.');
    if (!VERDICTS.some((verdict) => verdict.id === input.verdict)) throw new Error(`Verdict must be one of ${VERDICTS.map((verdict) => verdict.id).join(', ')}.`);
    out.verdict = input.verdict;
  }
  if (input.reason !== undefined && input.reason !== null && input.reason !== '') {
    const reason = String(input.reason).replace(/\s+/g, ' ').trim();
    if (!reason || reason.length > 200) throw new Error('Reason: 1 to 200 characters.');
    out.reason = reason;
  }
  if (input.note !== undefined && input.note !== null) {
    const note = String(input.note).replace(/\r\n/g, '\n').trim();
    if (note.length > 2000) throw new Error('Note: up to 2000 characters.');
    out.note = note;
  }
  return out;
}
