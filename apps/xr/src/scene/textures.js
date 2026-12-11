// Text in WebXR is drawn on 2D canvases and used as textures: no font files, no extra
// libraries. Pixel density is about 1,100 px per metre, readable at arm's length on Quest 3.
//
// Style: holographic glass. Panels keep a dark, mostly opaque backing so text stays readable
// over a bright room in passthrough; the glow comes from halos drawn separately (holo.js).

import { t } from '../i18n.js';
import { cardEntity } from './monitoring-labels.js';
import { QUEUE_ROWS } from './link-math.js';
import { drawIcon } from './icons.js';
import { iconKind } from './icon-kind.js';
import { detailRows } from '../alert-facts.js';
import { legendSpans } from './icon-kind.js';
import * as THREE from '../three.js';
import { SURFACE, HOLO, FONT, FRAME, TYPE, SEVERITY_COLORS, ENTITY_COLORS, STATUS_COLORS, severityMark } from './theme.js';
export { SEVERITY_COLORS, ENTITY_COLORS, STATUS_COLORS };
const MONO = HOLO.mono;

function canvasTexture(width, height, draw) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  draw(ctx, width, height);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = 4;
  return texture;
}

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.roundRect(x, y, w, h, r);
}

/** Wrap text into at most maxLines lines that fit maxWidth, adding an ellipsis when cut. */
function wrap(ctx, text, maxWidth, maxLines) {
  const words = String(text || '').split(/\s+/);
  const lines = [];
  let line = '';
  for (const word of words) {
    const test = line ? `${line} ${word}` : word;
    if (ctx.measureText(test).width <= maxWidth) { line = test; continue; }
    if (line) lines.push(line);
    line = word;
    if (lines.length === maxLines) break;
  }
  if (lines.length < maxLines && line) lines.push(line);
  if (lines.length === maxLines && words.join(' ') !== lines.join(' ')) {
    let last = lines[maxLines - 1];
    while (last && ctx.measureText(`${last}…`).width > maxWidth) last = last.slice(0, -1);
    lines[maxLines - 1] = `${last}…`;
  }
  return lines.slice(0, maxLines).map((text) => {
    if (ctx.measureText(text).width <= maxWidth) return text;
    let cut = text;
    while (cut && ctx.measureText(`${cut}…`).width > maxWidth) cut = cut.slice(0, -1);
    return `${cut}…`;
  });
}

export function timeAgo(iso) {
  const minutes = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  if (minutes < 1) return 'now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
}

/** Glass panel: dark fill, faint scan lines, thin cyan edge, and corner brackets. */
function glassPanel(ctx, w, h, { radius = FRAME.radius, fill = HOLO.glass, edge = HOLO.edge, bracket = HOLO.cyanCss, edgeWidth = FRAME.stroke, bracketLength = FRAME.bracket } = {}) {
  roundRect(ctx, 4, 4, w - 8, h - 8, radius);
  ctx.fillStyle = fill;
  ctx.fill();
  ctx.save();
  ctx.clip();
  const sheen = ctx.createLinearGradient(0, 0, 0, h * 0.45);
  sheen.addColorStop(0, SURFACE.sheen);
  sheen.addColorStop(1, SURFACE.clearSheen);
  ctx.fillStyle = sheen;
  ctx.fillRect(0, 0, w, h * 0.45);
  ctx.restore();
  roundRect(ctx, 4, 4, w - 8, h - 8, radius);
  ctx.lineWidth = edgeWidth;
  ctx.strokeStyle = edge;
  ctx.stroke();

  const l = bracketLength;
  const m = 10;
  ctx.lineWidth = 4;
  ctx.strokeStyle = bracket;
  ctx.shadowColor = bracket;
  ctx.shadowBlur = FRAME.glow;
  ctx.beginPath();
  for (const [x, y, dx, dy] of [[m, m, 1, 1], [w - m, m, -1, 1], [m, h - m, 1, -1], [w - m, h - m, -1, -1]]) {
    ctx.moveTo(x, y + dy * l);
    ctx.lineTo(x, y);
    ctx.lineTo(x + dx * l, y);
  }
  ctx.stroke();
  ctx.shadowBlur = 0;
}

/** Text with a soft glow in its own colour. */
function glowText(ctx, text, x, y, color, blur = 12) {
  ctx.fillStyle = color;
  ctx.shadowColor = color;
  ctx.shadowBlur = blur;
  ctx.fillText(text, x, y);
  ctx.shadowBlur = 0;
}

function spaced(text, spacing = 3) {
  return text.split('').join(' '.repeat(spacing));
}

// The card's smaller lines (severity, age and source, host, user) a size up from the theme's: on a
// laptop screen they read at 5 to 7 px (small-card-text in the analyst QA). Titles keep TYPE.cardTitle.
const CARD_TYPE = { severity: 30, metadata: 24, entity: 30 }; // severity and host read from a 1366x768 laptop (QA fixes, third pass)

export function alertCardTexture(alert, { selected = false, dimmed = false } = {}) {
  return canvasTexture(512, 288, (ctx, w, h) => {
    ctx.globalAlpha = dimmed ? 0.35 : 1;
    const color = SEVERITY_COLORS[alert.severity];
    glassPanel(ctx, w, h, {
      fill: selected ? HOLO.glassSelected : HOLO.glass,
      edge: selected ? SURFACE.activeEdge : HOLO.edge,
      edgeWidth: selected ? 5 : 2,
      bracket: color,
    });
    // Severity rail with glow.
    ctx.fillStyle = color;
    ctx.shadowColor = color;
    ctx.shadowBlur = 16;
    ctx.fillRect(24, 30, 5, h - 60);
    ctx.shadowBlur = 0;

    ctx.font = `700 ${CARD_TYPE.severity}px ${MONO}`;
    const severity = alert.severity.toUpperCase();
    ctx.fillStyle = color;
    severityMark(ctx, alert.severity, 54, 37, 11);
    ctx.fillText(severity, 76, 44);
    const metaStart = 76 + ctx.measureText(severity).width + 20;
    ctx.font = `500 ${CARD_TYPE.metadata}px ${MONO}`;
    ctx.fillStyle = HOLO.middle;
    const meta = wrap(ctx, t(`${timeAgo(alert.time)} · ${alert.source}`), w - 28 - metaStart, 1)[0] || '';
    ctx.fillText(meta, w - 28 - ctx.measureText(meta).width, 44);

    // The small connector glyph and host glyph are vector paths at texture resolution.
    ctx.strokeStyle = HOLO.middle;
    ctx.lineWidth = 2;
    ctx.strokeRect(w - 44 - ctx.measureText(meta).width, 30, 10, 13);
    ctx.font = `700 ${TYPE.cardTitle}px ${FONT}`;
    ctx.fillStyle = HOLO.ice;
    // Repeats of one rule on one host share a card: "x154" before the title.
    let titleLeft = 44;
    if (alert.groupCount > 1) {
      const count = `\u00d7${alert.groupCount}`;
      ctx.font = `800 ${TYPE.cardTitle}px ${MONO}`;
      const cw = ctx.measureText(count).width + 18;
      roundRect(ctx, 40, 62, cw, 38, 8);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.fillStyle = '#02060f';
      ctx.fillText(count, 49, 91);
      titleLeft = 52 + cw;
      ctx.font = `700 ${TYPE.cardTitle}px ${FONT}`;
      ctx.fillStyle = HOLO.ice;
    }
    wrap(ctx, alert.title, w - 28 - titleLeft, 2).forEach((line, i) => ctx.fillText(line, titleLeft, 90 + i * 37));

    ctx.fillStyle = HOLO.body;
    ctx.strokeStyle = HOLO.cyanCss;
    ctx.strokeRect(44, 153, 17, 12);
    ctx.fillRect(50, 167, 6, 3);
    ctx.font = `600 ${CARD_TYPE.entity}px ${MONO}`;
    ctx.fillText(wrap(ctx, cardEntity(alert.entities), w - 112, 1)[0] || '', 72, 172);
    const user = alert.entities.find(entity => entity.type === 'user');
    if (user) {
      ctx.font = `500 ${CARD_TYPE.metadata}px ${MONO}`;
      ctx.fillStyle = HOLO.middle;
      ctx.fillText(wrap(ctx, user.value, w - 112, 1)[0], 72, 206);
    }
    // Bottom line: who took it and its status. An untaken card shows no badge (every card in the
    // queue would read OPEN); ATT&CK ids wait for the detail panel (step 2, not step 1).
    const status = alert.status || 'open';
    const statusColor = STATUS_COLORS[status] || HOLO.dim;
    let leftEnd = w - 28;
    if (status !== 'open') {
      ctx.font = `700 ${TYPE.status}px ${MONO}`;
      const label = t(status.toUpperCase());
      const badge = ctx.measureText(label).width + 24;
      const badgeLeft = w - 28 - badge;
      roundRect(ctx, badgeLeft, h - 65, badge, 38, 10);
      ctx.fillStyle = SURFACE.chipFill;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = statusColor;
      ctx.stroke();
      ctx.fillStyle = HOLO.ice;
      ctx.fillText(label, badgeLeft + 12, h - 38);
      leftEnd = badgeLeft - 16;
      if (alert.statusBy) {
        // Who took it, so two analysts do not work the same alert.
        ctx.font = `600 22px ${MONO}`;
        ctx.fillStyle = HOLO.body; // the name stays readable whatever the status
        const owner = wrap(ctx, `\u25cf ${alert.statusBy}`, 240, 1)[0] || '';
        const ow = ctx.measureText(owner).width;
        ctx.fillText(owner, badgeLeft - 14 - ow, h - 38);
        leftEnd = badgeLeft - 28 - ow;
      }
    }
    if (alert.groupCount > 1 && alert.groupOldest) {
      ctx.font = `500 21px ${MONO}`;
      ctx.fillStyle = HOLO.middle;
      ctx.fillText(wrap(ctx, t(`first ${timeAgo(alert.groupOldest)}`), leftEnd - 44, 1)[0] || '', 44, h - 38);
    }
  });
}

/** Idle detail panel: the open alerts that most need attention, so the panel is never blank. */
function priorityList(ctx, w, h, queue) {
  if (!queue.length) {
    ctx.font = `500 34px ${FONT}`;
    ctx.fillStyle = HOLO.dim;
    ctx.fillText(t('No open alerts. Select an alert to see its details.'), 56, 150, w - 112);
    return;
  }
  ctx.font = `400 28px ${FONT}`;
  ctx.fillStyle = HOLO.dim;
  ctx.fillText(t('Select an alert to see its details.'), 56, 128, w - 112);
  let y = QUEUE_ROWS.top;
  const rowH = QUEUE_ROWS.step;
  for (const [index, alert] of queue.entries()) {
    const color = SEVERITY_COLORS[alert.severity];
    roundRect(ctx, 48, y, w - 96, QUEUE_ROWS.height, 18);
    ctx.fillStyle = index === 0 ? SURFACE.chipFill : 'rgba(0, 0, 0, 0.28)';
    ctx.fill();
    ctx.fillStyle = color;
    ctx.fillRect(48, y + 14, 6, rowH - 46);
    ctx.shadowColor = color;
    ctx.shadowBlur = 12;
    severityMark(ctx, alert.severity, 96, y + 44, 15);
    ctx.shadowBlur = 0;
    ctx.font = `700 22px ${MONO}`;
    glowText(ctx, spaced(alert.severity.toUpperCase(), 2), 128, y + 52, color, 6);
    ctx.font = `500 22px ${MONO}`;
    ctx.fillStyle = HOLO.dim;
    const age = t(`${timeAgo(alert.time)} · ${alert.status}`);
    ctx.fillText(age, w - 72 - ctx.measureText(age).width, y + 52);
    ctx.font = `600 34px ${FONT}`;
    ctx.fillStyle = HOLO.ice;
    ctx.fillText(wrap(ctx, alert.title, w - 200, 1)[0] || '', 128, y + 96);
    const host = alert.entities.find((entity) => entity.type === 'host');
    if (host) {
      ctx.font = `500 22px ${MONO}`;
      ctx.fillStyle = ENTITY_COLORS.host;
      ctx.fillText(wrap(ctx, `HOST ${host.value}`, w - 200, 1)[0] || '', 128, y + 124);
    }
    y += rowH;
  }
}

/**
 * The alert detail (step 2: what fired, on what, why it is suspicious): severity, title, a short
 * description, then labelled rows (alert-facts.js), the entities, and the other open alerts on
 * the same host or user. Everything fits the panel: rows that do not fit are counted, not cut.
 * `context.alsoOn` comes from alsoOn().
 */
export function detailTexture(alert, queue = [], context = {}) {
  return canvasTexture(1024, 1152, (ctx, w, h) => {
    const color = alert ? SEVERITY_COLORS[alert.severity] : HOLO.cyanCss;
    glassPanel(ctx, w, h, { radius: 28, bracket: color, bracketLength: 48 });
    ctx.font = `600 24px ${MONO}`;
    glowText(ctx, spaced(t(alert ? '// ALERT DETAIL' : '// PRIORITY QUEUE')), 56, 64, HOLO.cyanCss, 8);
    ctx.fillStyle = SURFACE.divider;
    ctx.fillRect(56, 80, w - 112, 2);
    if (!alert) {
      priorityList(ctx, w, h, queue);
      return;
    }
    const bottom = h - 48;
    ctx.font = `700 28px ${MONO}`;
    glowText(ctx, spaced(`${alert.severity.toUpperCase()}${alert.riskScore != null ? `  RISK ${alert.riskScore}` : ''}`, 2), 56, 132, color);
    ctx.font = `700 44px ${FONT}`;
    ctx.fillStyle = HOLO.ice;
    let y = 192;
    for (const line of wrap(ctx, alert.title, w - 112, 2)) { ctx.fillText(line, 56, y); y += 52; }

    // The description is context; with evidence, two lines are enough.
    ctx.font = `400 28px ${FONT}`;
    ctx.fillStyle = HOLO.body;
    for (const line of wrap(ctx, alert.description || '', w - 112, alert.evidence?.length ? 2 : 3)) { ctx.fillText(line, 56, y); y += 38; }

    y += 24;
    const rows = detailRows(alert);
    const entities = alert.entities || [];
    const also = context.alsoOn || [];
    // Room kept for the entities (up to 4) and the "also on" lines below the rows.
    const reserve = 70 + Math.min(entities.length, 4) * 40 + (also.length ? 56 + also.length * 38 : 0);
    let hidden = 0;
    for (const row of rows) {
      ctx.font = `400 28px ${FONT}`;
      const lines = wrap(ctx, t(row.value), w - 300, row.lines || 1);
      if (y + lines.length * 36 > bottom - reserve) { hidden++; continue; }
      ctx.font = `600 ${TYPE.entity}px ${MONO}`;
      ctx.fillStyle = HOLO.cyanCss;
      if (row.label) ctx.fillText(t(row.label), 56, y);
      ctx.font = `${row.strong ? 500 : 400} 28px ${FONT}`;
      ctx.fillStyle = row.strong ? HOLO.ice : HOLO.body;
      lines.forEach((line, i) => ctx.fillText(line, 240, y + i * 34));
      y += 8 + lines.length * 36;
    }
    if (hidden) {
      ctx.font = `500 22px ${MONO}`;
      ctx.fillStyle = HOLO.dim;
      ctx.fillText(t(`+${hidden} more in the desktop inspector`), 240, y);
      y += 34;
    }

    y += 18;
    ctx.fillStyle = SURFACE.thinDivider;
    ctx.fillRect(56, y - 30, w - 112, 1);
    ctx.font = `600 ${TYPE.entity}px ${MONO}`;
    ctx.fillStyle = HOLO.cyanCss;
    ctx.fillText(t('ENTITIES'), 56, y + 6);
    y += 48;
    const room = Math.max(1, Math.floor((bottom - y - (also.length ? 56 + also.length * 38 : 0)) / 40));
    for (const entity of entities.slice(0, room)) {
      const entityColor = ENTITY_COLORS[entity.type];
      drawIcon(ctx, iconKind(entity.type, entity.value), 72, y - 9, 30, entityColor);
      ctx.fillStyle = entityColor;
      ctx.font = `600 ${TYPE.entity}px ${MONO}`;
      ctx.fillText(entity.type, 94, y);
      ctx.font = `400 28px ${FONT}`;
      ctx.fillStyle = HOLO.ice;
      ctx.fillText(wrap(ctx, entity.value, w - 340, 1)[0] || '', 240, y);
      y += 40;
    }
    if (entities.length > room) {
      ctx.font = `500 22px ${MONO}`;
      ctx.fillStyle = HOLO.dim;
      ctx.fillText(`+${entities.length - room} more`, 240, y - 6);
      y += 28;
    }
    // Not alone: other open alerts on the same host or user, before any triage.
    if (also.length && y + 40 < bottom) {
      y += 16;
      ctx.font = `600 ${TYPE.entity}px ${MONO}`;
      ctx.fillStyle = HOLO.cyanCss;
      ctx.fillText(t('ALSO OPEN ON'), 56, y);
      y += 40;
      for (const item of also) {
        if (y > bottom) break;
        ctx.font = `500 28px ${FONT}`;
        ctx.fillStyle = HOLO.ice;
        ctx.fillText(wrap(ctx, t(`${item.type} ${item.value}: ${item.open} other open alert${item.open === 1 ? '' : 's'}`), w - 112, 1)[0] || '', 56, y);
        y += 38;
      }
    }
  });
}

/** Outlined holographic button: glowing border and text in `color`, filled when `active`. */
export function buttonTexture(label, color, { active = false, width = 320, height = 96, size = 30 } = {}) {
  return canvasTexture(width, height, (ctx, w, h) => {
    roundRect(ctx, 6, 6, w - 12, h - 12, 18);
    ctx.fillStyle = active ? color : SURFACE.buttonFill;
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = color;
    ctx.shadowColor = color;
    ctx.shadowBlur = 14;
    ctx.stroke();
    ctx.shadowBlur = 0;
    ctx.font = `700 ${size}px ${MONO}`;
    const text = wrap(ctx, t(label).toUpperCase(), w - 28, 1)[0] || '';
    const textWidth = ctx.measureText(text).width;
    if (active) {
      ctx.fillStyle = HOLO.ink;
      ctx.fillText(text, (w - textWidth) / 2, h / 2 + size * 0.36);
    } else {
      glowText(ctx, text, (w - textWidth) / 2, h / 2 + size * 0.36, color, 10);
    }
  });
}

export function labelTexture(text, { color = HOLO.ice, size = 40, background = SURFACE.labelFill, width = 512, mono = false, bar } = {}) {
  return canvasTexture(width, Math.round(size * 1.6), (ctx, w, h) => {
    ctx.font = `600 ${size}px ${mono ? MONO : FONT}`;
    const content = wrap(ctx, t(text), w - 28, 1)[0] || '';
    const textWidth = Math.min(w - 4, ctx.measureText(content).width + 28);
    const x = (w - textWidth) / 2;
    if (background) {
      roundRect(ctx, x, 2, textWidth, h - 4, (h - 4) / 2);
      ctx.fillStyle = background;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = `${color}88`;
      ctx.stroke();
    }
    if (bar !== undefined) {
      ctx.fillStyle=HOLO.disabled;ctx.fillRect(10,h-9,w-20,4);
      ctx.fillStyle=HOLO.cyanCss;ctx.fillRect(10,h-9,(w-20)*bar,4);
    }
    glowText(ctx, content, x + 14, h / 2 + size * 0.35, color, 8);
  });
}

/**
 * One-line key of the indicator icons above the graph, which is also its filter: `selected` (an
 * icon kind) is outlined in its colour and the other items dim. texture.userData.spans holds each
 * item's horizontal span in canvas pixels, for the tap targets laid over it.
 */
export function legendTexture(selected = null) {
  const colorOf = { person: 'user', email: 'user', monitor: 'host', server: 'host', process: 'process', file: 'file', hash: 'hash', ip: 'ip', domain: 'domain' };
  let spans = [];
  const texture = canvasTexture(1280, 64, (ctx, w, h) => {
    ctx.font = `600 21px ${MONO}`;
    spans = legendSpans((label) => ctx.measureText(label).width, w);
    for (const { kind, label, x0, x1 } of spans) {
      const color = ENTITY_COLORS[colorOf[kind]];
      const active = kind === selected;
      ctx.globalAlpha = selected && !active ? 0.38 : 1;
      if (active) {
        roundRect(ctx, x0 + 2, 6, x1 - x0 - 8, h - 12, 10);
        ctx.fillStyle = HOLO.glassSelected;
        ctx.fill();
        ctx.lineWidth = 3;
        ctx.strokeStyle = color;
        ctx.stroke();
      }
      drawIcon(ctx, kind, x0 + 14, h / 2, 26, color);
      ctx.fillStyle = active ? HOLO.ice : HOLO.dim;
      ctx.fillText(label, x0 + 34, h / 2 + 7);
    }
    ctx.globalAlpha = 1;
  });
  texture.userData.spans = spans;
  return texture;
}

/** Small title for the wrist menu and floating group titles. */
export function titleTexture(text, { width = 512, size = 32 } = {}) {
  return canvasTexture(width, Math.round(size * 1.8), (ctx, w, h) => {
    ctx.font = `700 ${size}px ${MONO}`;
    glowText(ctx, spaced(text.toUpperCase(), 2), 10, h / 2 + size * 0.3, HOLO.cyanCss, 12);
    ctx.fillStyle = SURFACE.titleLine;
    ctx.fillRect(10, h - 6, w - 20, 2);
  });
}
