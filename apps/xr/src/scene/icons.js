// Indicator icons, drawn as vector paths on a 2D canvas (no image files): a person for users,
// an envelope for e-mail addresses, a monitor for workstations, a rack for servers, a terminal
// prompt for processes, a page for files, a fingerprint-like hash mark for hashes, linked nodes
// for IP addresses, and a globe for domains.

import { iconKind } from './icon-kind.js';
export { iconKind };

/** Draw icon `kind` centred at (x, y), fitting a square of side `size`, stroked in `color`. */
export function drawIcon(ctx, kind, x, y, size, color) {
  const s = size / 100; // icons are designed on a 100 × 100 grid centred on (0, 0)
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(s, s);
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = 8;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  const path = (fn) => { ctx.beginPath(); fn(); ctx.stroke(); };
  switch (kind) {
    case 'person':
      ctx.beginPath(); ctx.arc(0, -18, 17, 0, Math.PI * 2); ctx.fill();
      ctx.beginPath(); ctx.moveTo(-34, 40); ctx.quadraticCurveTo(-34, 4, 0, 4); ctx.quadraticCurveTo(34, 4, 34, 40); ctx.closePath(); ctx.fill();
      break;
    case 'email':
      path(() => { ctx.rect(-38, -26, 76, 52); });
      path(() => { ctx.moveTo(-38, -26); ctx.lineTo(0, 6); ctx.lineTo(38, -26); });
      break;
    case 'monitor':
      path(() => { ctx.rect(-38, -32, 76, 48); });
      path(() => { ctx.moveTo(0, 16); ctx.lineTo(0, 30); ctx.moveTo(-18, 32); ctx.lineTo(18, 32); });
      break;
    case 'server':
      for (const top of [-38, -10, 18]) {
        path(() => { ctx.rect(-32, top, 64, 22); });
        ctx.beginPath(); ctx.arc(20, top + 11, 4, 0, Math.PI * 2); ctx.fill();
      }
      break;
    case 'process':
      path(() => { ctx.rect(-40, -30, 80, 60); });
      path(() => { ctx.moveTo(-24, -12); ctx.lineTo(-10, 0); ctx.lineTo(-24, 12); ctx.moveTo(-2, 14); ctx.lineTo(20, 14); });
      break;
    case 'file':
      path(() => { ctx.moveTo(-26, -38); ctx.lineTo(10, -38); ctx.lineTo(28, -20); ctx.lineTo(28, 38); ctx.lineTo(-26, 38); ctx.closePath(); });
      path(() => { ctx.moveTo(10, -38); ctx.lineTo(10, -20); ctx.lineTo(28, -20); ctx.moveTo(-14, 2); ctx.lineTo(16, 2); ctx.moveTo(-14, 18); ctx.lineTo(16, 18); });
      break;
    case 'hash':
      path(() => { ctx.moveTo(-10, -36); ctx.lineTo(-18, 36); ctx.moveTo(18, -36); ctx.lineTo(10, 36); ctx.moveTo(-32, -12); ctx.lineTo(34, -12); ctx.moveTo(-36, 14); ctx.lineTo(30, 14); });
      break;
    case 'ip':
      for (const [a, b] of [[[0, -28], [-28, 22]], [[0, -28], [28, 22]], [[-28, 22], [28, 22]]]) path(() => { ctx.moveTo(...a); ctx.lineTo(...b); });
      for (const [px, py] of [[0, -28], [-28, 22], [28, 22]]) { ctx.beginPath(); ctx.arc(px, py, 11, 0, Math.PI * 2); ctx.fill(); }
      break;
    case 'domain':
      path(() => { ctx.arc(0, 0, 36, 0, Math.PI * 2); });
      path(() => { ctx.ellipse(0, 0, 15, 36, 0, 0, Math.PI * 2); });
      path(() => { ctx.moveTo(-36, 0); ctx.lineTo(36, 0); ctx.moveTo(-30, -18); ctx.lineTo(30, -18); ctx.moveTo(-30, 18); ctx.lineTo(30, 18); });
      break;
    default:
      ctx.beginPath(); ctx.arc(0, 0, 22, 0, Math.PI * 2); ctx.fill();
  }
  ctx.restore();
}

/** A round badge with the icon: dark disc, coloured ring, coloured icon. For sprites and chips. */
export function drawBadge(ctx, kind, x, y, radius, color) {
  ctx.save();
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(2, 10, 22, 0.88)';
  ctx.fill();
  ctx.lineWidth = Math.max(2, radius * 0.12);
  ctx.strokeStyle = color;
  ctx.shadowColor = color;
  ctx.shadowBlur = radius * 0.4;
  ctx.stroke();
  ctx.shadowBlur = 0;
  ctx.restore();
  drawIcon(ctx, kind, x, y, radius * 1.15, color);
}
