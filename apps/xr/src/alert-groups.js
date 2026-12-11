// Repeats on the wall: the same rule firing again and again on the same host (154 "Registry value
// added" alerts on one desktop) becomes one card with "x154", so the queue shows decisions, not
// noise. A group is the same source, rule (or title), main host or user, and status. The newest
// alert represents the group; a status change on the card applies to every alert in it.

const mainEntity = (alert) => alert.entities?.find((entity) => entity.type === 'host') || alert.entities?.find((entity) => entity.type === 'user') || null;

/** The key that makes two alerts repeats of each other. */
export function repeatKey(alert) {
  const entity = mainEntity(alert);
  return [alert.source, alert.rule || alert.title, entity ? `${entity.type}:${String(entity.value).toLowerCase()}` : '', alert.status || 'open'].join('\u0000');
}

/**
 * Group repeats, keeping the order of `alerts` (the first, newest alert of each group stays where
 * it was). A group of one is the alert itself; a bigger group is a copy of its first alert with
 * groupCount, groupIds and groupOldest.
 */
export function groupRepeats(alerts) {
  const groups = new Map();
  const order = [];
  for (const alert of alerts) {
    const key = repeatKey(alert);
    if (!groups.has(key)) { groups.set(key, []); order.push(key); }
    groups.get(key).push(alert);
  }
  return order.map((key) => {
    const members = groups.get(key);
    if (members.length === 1) return members[0];
    const oldest = members.reduce((min, alert) => (String(alert.time) < String(min) ? alert.time : min), members[0].time);
    return { ...members[0], groupCount: members.length, groupIds: members.map((alert) => alert.id), groupOldest: oldest };
  });
}

/** The alerts a card stands for: its group, or itself. */
export function membersOf(card, alerts) {
  if (!card?.groupIds?.length) return card ? [card] : [];
  const byId = new Map(alerts.map((alert) => [alert.id, alert]));
  return card.groupIds.map((id) => byId.get(id)).filter(Boolean);
}
