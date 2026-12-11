// Draws the app icons (PNG) with no image libraries: a small rasterizer with 4x4 supersampling
// and node:zlib for the PNG encoding. Run once after changing the design: npm run icons
//
// Design: deep blue tile, a cyan ring (the room), and three alert cards on a curved row, the
// middle one red (critical).

import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const OUT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'apps', 'xr', 'icons');

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buffer) {
  let c = 0xffffffff;
  for (const byte of buffer) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
}
function png(size, rgba) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8; // bit depth
  header[9] = 6; // RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y += 1) {
    raw[y * (size * 4 + 1)] = 0; // no filter
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const hex = (value) => [parseInt(value.slice(1, 3), 16), parseInt(value.slice(3, 5), 16), parseInt(value.slice(5, 7), 16)];
const BG_TOP = hex('#0a2140');
const BG_BOTTOM = hex('#02060f');
const CYAN = hex('#3fd8ff');
const RED = hex('#ff4d5e');
const ORANGE = hex('#ff8a3d');
const GLASS = hex('#06182e');

/** Colour of point (u, v) in [0, 1]^2, or null for transparent. `inset` shrinks the art (maskable safe zone). */
function shade(u, v, { rounded, inset }) {
  const x = (u - 0.5) / (1 - 2 * inset) + 0.5;
  const y = (v - 0.5) / (1 - 2 * inset) + 0.5;
  if (rounded) {
    const r = 0.2;
    const dx = Math.max(r - u, 0, u - (1 - r));
    const dy = Math.max(r - v, 0, v - (1 - r));
    if (dx * dx + dy * dy > r * r) return null;
  }
  let color = BG_TOP.map((c, i) => c + (BG_BOTTOM[i] - c) * v);
  const mix = (target, alpha) => { color = color.map((c, i) => c + (target[i] - c) * alpha); };

  // Soft glow and ring.
  const d = Math.hypot(x - 0.5, y - 0.52);
  mix(CYAN, Math.max(0, 0.18 - Math.abs(d - 0.36)) * 1.2);
  if (Math.abs(d - 0.36) < 0.018) mix(CYAN, 0.95);

  // Three cards on a slight curve; the middle one is critical.
  const cards = [[0.27, 0.5, ORANGE], [0.5, 0.46, RED], [0.73, 0.5, ORANGE]];
  for (const [cx, cy, accent] of cards) {
    const w = 0.17;
    const h = 0.2;
    const inX = Math.abs(x - cx) < w / 2;
    const inY = Math.abs(y - cy) < h / 2;
    const edge = inX && inY && (Math.abs(x - cx) > w / 2 - 0.012 || Math.abs(y - cy) > h / 2 - 0.012);
    if (inX && inY) mix(GLASS, 0.92);
    if (edge) mix(accent, 0.95);
    if (inY && x > cx - w / 2 + 0.025 && x < cx - w / 2 + 0.04) mix(accent, 1); // severity rail
    for (const [ly, lw] of [[-0.04, 0.09], [0, 0.07], [0.045, 0.05]]) {
      if (Math.abs(y - (cy + ly)) < 0.008 && x > cx - w / 2 + 0.055 && x < cx - w / 2 + 0.055 + lw) mix(CYAN, 0.85);
    }
  }
  return color;
}

function render(size, options) {
  const samples = 4;
  const rgba = Buffer.alloc(size * size * 4);
  for (let py = 0; py < size; py += 1) {
    for (let px = 0; px < size; px += 1) {
      let r = 0; let g = 0; let b = 0; let a = 0;
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const color = shade((px + (sx + 0.5) / samples) / size, (py + (sy + 0.5) / samples) / size, options);
          if (!color) continue;
          r += color[0]; g += color[1]; b += color[2]; a += 1;
        }
      }
      const i = (py * size + px) * 4;
      const n = samples * samples;
      rgba[i] = a ? Math.round(r / a) : 0;
      rgba[i + 1] = a ? Math.round(g / a) : 0;
      rgba[i + 2] = a ? Math.round(b / a) : 0;
      rgba[i + 3] = Math.round((a / n) * 255);
    }
  }
  return png(size, rgba);
}

mkdirSync(OUT, { recursive: true });
const files = [
  ['icon-192.png', 192, { rounded: true, inset: 0 }],
  ['icon-512.png', 512, { rounded: true, inset: 0 }],
  ['icon-maskable-512.png', 512, { rounded: false, inset: 0.1 }], // full bleed; art inside the 80% safe zone
];
for (const [name, size, options] of files) {
  writeFileSync(path.join(OUT, name), render(size, options));
  console.log(`wrote apps/xr/icons/${name}`);
}
