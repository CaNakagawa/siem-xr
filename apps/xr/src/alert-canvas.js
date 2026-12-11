// Draw projected SIEM fields on a high-resolution canvas in the desktop inspector and 2D fallback.
import { HOLO, FONT, SEVERITY_COLORS } from './scene/theme.js';
import { detailRows } from './alert-facts.js';
import { t } from './i18n.js';

export function paintAlert(canvas, alert, compact = false, feedback = '', context = {}) {
  const ctx = canvas.getContext('2d');
  // context.width: the drawing width in CSS px of text, so the text keeps the page's Text size however
  // wide the panel is (the canvas is stretched to the panel's width).
  const width = compact ? 640 : Math.round(context.width || 320);
  const rows = [];
  const paragraph = (text, size, weight, color, mono = false, gap = 7) => {
    const font = weight + ' ' + size + 'px ' + (mono ? HOLO.mono : FONT);
    ctx.font = font;
    let line = '';
    for (const word of String(text || '').split(/\s+/)) {
      if (line && ctx.measureText(line + ' ' + word).width > width - 20) {
        rows.push({ line, font, size, color, gap }); line = '';
      }
      for (const char of word) {
        if (line && ctx.measureText(line + char).width > width - 18) {
          rows.push({ line, font, size, color, gap }); line = '';
        }
        line += char;
      }
      line += ' ';
    }
    rows.push({ line: line.trimEnd(), font, size, color, gap });
  };
  const section = (title) => { rows.push({ line: '', font: '400 4px ' + FONT, size: 4, color: HOLO.dim, gap: 4 }); paragraph(t(title), 11, 700, HOLO.cyanCss, true, 4); };
  paragraph(t(alert.severity.toUpperCase() + (alert.riskScore != null ? '  ·  RISK ' + alert.riskScore : '')), 14, 700, SEVERITY_COLORS[alert.severity], true);
  paragraph(alert.title, 19, 700, HOLO.ice);
  if (!compact && alert.description) paragraph(alert.description, 14, 400, HOLO.body);
  // The same labelled rows as the headset panel: time, repeats, status and verdict, evidence, rule, techniques.
  for (const row of detailRows(alert)) {
    if (compact && !['TIME', 'STATUS', 'REPEATS', 'SOURCE'].includes(row.label)) continue;
    if (row.label) section(row.label);
    paragraph(t(row.value), 14, row.strong ? 600 : 400, row.strong ? HOLO.ice : HOLO.body);
  }
  if (alert.entities.length) { // the read-only snapshot (compact) keeps them too
    section('ENTITIES');
    for (const entity of alert.entities) paragraph(entity.type + '  ' + entity.value, 14, 500, HOLO.body);
  }
  if (!compact && context.alsoOn?.length) {
    section('ALSO OPEN ON');
    for (const item of context.alsoOn) paragraph(t(item.type + ' ' + item.value + ': ' + item.open + ' other open alert' + (item.open === 1 ? '' : 's')), 14, 600, HOLO.ice);
  }
  if (feedback) { section('LAST ACTION'); paragraph(t(feedback), 14, 600, HOLO.cyanCss); }
  const height = rows.reduce((sum,row) => sum + row.size + (row.gap ?? 7), 12);
  canvas.width = width * 2;
  canvas.height = height * 2;
  ctx.setTransform(2,0,0,2,0,0);
  let y = 4;
  for (const row of rows) {
    ctx.font = row.font; ctx.fillStyle = row.color;
    y += row.size; ctx.fillText(row.line, 6, y); y += row.gap ?? 7;
  }
}
