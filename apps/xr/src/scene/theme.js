// Palette and drawing dimensions shared by canvas and WebXR.
export const HOLO = {
  panel: '#020a16',
  grid: '#0a3550',
  disabled: '#4a6275',
  // Playbooks, Add indicator, a pinned window: mint, not amber (amber is medium severity).
  accent: '#7be0a8',
  violet: '#b07cff',
  middle: '#b9d4e5',
  body: '#c4def0',
  ink: '#02101c',
  clear: '#000000',
  sky: '#01040b',
  horizon: '#0a2140',
  cyan: 0x3fd8ff,
  cyanCss: '#3fd8ff',
  ice: '#eaf8ff',
  dim: '#7fa9c4',
  // Hide, Cancel, Disconnect: leaving something is not an alarm, so not red (red is severity).
  quiet: '#9fb7cc',
  glass: 'rgba(4, 16, 32, 0.86)',
  glassSelected: 'rgba(8, 38, 66, 0.92)',
  edge: 'rgba(63, 216, 255, 0.55)',
  deep: 0x02060f,
  mono: 'ui-monospace, "SF Mono", "Cascadia Mono", Consolas, "Liberation Mono", monospace',
};

export const SEVERITY_COLORS = { critical: '#ff7989', high: '#ff8a3d', medium: '#ffc94d', low: '#79bdff' };
// Colour means severity only (display rule 4). Entity types are told
// apart by their icon and a muted tint; statuses by a badge and lightness (escalated brightest,
// closed dimmest). Before 2026-12-10 "process" was nearly the high orange, "escalated" was the
// high orange, "ip" the low blue and "domain" near critical. test/theme.test.mjs keeps it so.
export const ENTITY_COLORS = {
  user: '#b3a6d9', host: '#8cc7c0', process: '#c9bb9f', file: '#a0aec0', hash: '#a7adbb', ip: '#9db6cc', domain: '#c8a9c0',
};
export const STATUS_COLORS = { open: '#7fa9c4', acknowledged: '#b9d4e5', escalated: '#eaf8ff', closed: '#61788c' };
const FONT_STACKS = {
  Sans: 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif',
  // Wide, open letterforms that stay readable when small or blurred in a headset.
  Legible: '"Atkinson Hyperlegible", Verdana, "DejaVu Sans", "Noto Sans", Roboto, sans-serif',
  Mono: 'ui-monospace, "SF Mono", "Cascadia Mono", Consolas, "Liberation Mono", "Droid Sans Mono", monospace',
};
// A live binding: canvases drawn after setFont use the new typeface.
export let FONT = FONT_STACKS.Sans;
export function setFont(name) { FONT = FONT_STACKS[name] || FONT_STACKS.Sans; }
export const ease = {
  linear: (k) => k,
  outCubic: (k) => 1 - (1 - k) ** 3,
  inOutCubic: (k) => (k < 0.5 ? 4 * k * k * k : 1 - (-2 * k + 2) ** 3 / 2),
  outBack: (k) => 1 + 2.2 * (k - 1) ** 3 + 1.2 * (k - 1) ** 2,
};

export const FRAME = { radius: 22, stroke: 2, bracket: 30, glow: 10 };
export const SIZES = { cardWidth: 0.5, graphRadius: 0.5, menuGap: 0.008, panelGap: 0.007 };
export const MOTION = { arrival: 0.6, move: 0.45, throw: 0.35 };
export const SEVERITY_SIDES = { critical: 6, high: 3, medium: 4, low: 0 };

export function contrast(a, b) {
  const luminance = hex => {
    const channels = [1, 3, 5].map(offset => {
      const value = parseInt(hex.slice(offset, offset + 2), 16) / 255;
      return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    });
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  };
  const x = luminance(a), y = luminance(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

export function severityMark(ctx, level, x, y, radius) {
  ctx.beginPath();
  const sides = SEVERITY_SIDES[level];
  if (!sides) ctx.arc(x, y, radius, 0, Math.PI * 2);
  else {
    for (let i = 0; i < sides; i++) {
      const angle = i * Math.PI * 2 / sides - Math.PI / 2;
      const px = x + radius * Math.cos(angle), py = y + radius * Math.sin(angle);
      if (i) ctx.lineTo(px, py); else ctx.moveTo(px, py);
    }
    ctx.closePath();
  }
  ctx.fill();
}

export const SURFACE = {
  glowMiddle: 'rgba(255,255,255,0.6)',
  glowEdge: 'rgba(255,255,255,0.15)',
  transparentWhite: 'rgba(255,255,255,0)',
  glassLine: 'rgba(120, 220, 255, 0.045)',
  sheen: 'rgba(120, 220, 255, 0.10)',
  clearSheen: 'rgba(120, 220, 255, 0)',
  activeEdge: 'rgba(234, 248, 255, 0.95)',
  chipFill: 'rgba(0, 0, 0, 0.48)',
  divider: 'rgba(63, 216, 255, 0.35)',
  thinDivider: 'rgba(63, 216, 255, 0.25)',
  buttonFill: 'rgba(4, 16, 32, 0.88)',
  labelFill: 'rgba(2, 10, 22, 0.78)',
  ribbonLine: 'rgba(63, 216, 255, 0.6)',
  titleLine: 'rgba(63, 216, 255, 0.5)',
};

export const TYPE = { cardTitle:34, severity:23, metadata:19, entity:22, status:22 };
