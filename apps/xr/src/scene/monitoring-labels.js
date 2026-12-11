// Compact wall cards use one entity as an investigation pivot. The detail panel retains the full list.
export function cardEntity(entities) {
  const primary = entities.find(entity => entity.type === 'host')
    ?? entities.find(entity => entity.type === 'user')
    ?? entities[0];
  return primary ? `${primary.type.toUpperCase()}  ${primary.value}` : '';
}

export function updateGraphLabels(labels, selection, hoveredId, opacity) {
  for (const label of labels) {
    const id = label.userData.nodeId;
    label.visible = selection === null || selection.has(id) || id === hoveredId;
    label.material.opacity = opacity;
  }
}
