// A small terminal emulator for the shell panel: enough of VT100/xterm for bash, readline,
// colours, and common tools (no three.js import, so node:test can load it). Unknown escape
// sequences are skipped. Output from the gateway is drawn as text, never as HTML.

const ANSI = ['#1b2733', '#ff6b7a', '#5be38a', '#ffd166', '#5fb3ff', '#c792ea', '#4fd1c5', '#d8e6f0'];
const BRIGHT = ['#5c7080', '#ff8a98', '#7dffa8', '#ffe08a', '#8ccaff', '#dcb0ff', '#7ff0e6', '#ffffff'];
export const DEFAULT_FG = '#c4def0';

export class Terminal {
  constructor(cols = 96, rows = 28) {
    this.cols = cols;
    this.rows = rows;
    this.reset();
  }

  reset() {
    this.grid = Array.from({ length: this.rows }, () => this.blankLine());
    this.x = 0;
    this.y = 0;
    this.fg = DEFAULT_FG;
    this.bold = false;
    this.pending = '';
    this.dirty = true;
  }

  blankLine() { return Array.from({ length: this.cols }, () => ({ ch: ' ', fg: DEFAULT_FG, bold: false })); }

  scroll() {
    this.grid.shift();
    this.grid.push(this.blankLine());
  }

  newline() {
    this.y += 1;
    if (this.y >= this.rows) { this.scroll(); this.y = this.rows - 1; }
  }

  put(ch) {
    if (this.x >= this.cols) { this.x = 0; this.newline(); }
    this.grid[this.y][this.x] = { ch, fg: this.fg, bold: this.bold };
    this.x += 1;
  }

  /** Feed output text (may end in the middle of an escape sequence). */
  write(text) {
    let s = this.pending + text;
    this.pending = '';
    let i = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === '\x1b') {
        const rest = s.slice(i);
        const csi = /^\x1b\[([?>=!]?)([\d;]*)([ -/]*)([@-~])/.exec(rest);
        if (csi) { this.csi(csi[1], csi[2], csi[4]); i += csi[0].length; continue; }
        const osc = /^\x1b\][^\x07\x1b]*(\x07|\x1b\\)/.exec(rest);
        if (osc) { i += osc[0].length; continue; }
        if (/^\x1b[()#][\w]/.test(rest)) { i += 3; continue; }
        if (/^\x1b[=>78DMEc]/.test(rest)) {
          if (rest[1] === 'c') this.reset();
          else if (rest[1] === 'M') this.y = Math.max(0, this.y - 1);
          else if (rest[1] === 'D') this.newline();
          i += 2; continue;
        }
        if (rest.length < 64 && /^\x1b(\[[?>=!]?[\d;]*[ -/]*|\][^\x07]*|[()#]?)$/.test(rest)) { this.pending = rest; break; } // incomplete: wait
        i += 1; continue; // unknown: drop the ESC
      }
      if (c === '\r') this.x = 0;
      else if (c === '\n') this.newline();
      else if (c === '\b') this.x = Math.max(0, this.x - 1);
      else if (c === '\t') this.x = Math.min(this.cols - 1, (Math.floor(this.x / 8) + 1) * 8);
      else if (c >= ' ' && c !== '\x7f') this.put(c);
      i += 1;
    }
    this.dirty = true;
  }

  csi(prefix, params, final) {
    const n = params.split(';').map((p) => (p === '' ? NaN : Number(p)));
    const a = Number.isNaN(n[0]) ? 1 : n[0];
    const clampX = () => { this.x = Math.max(0, Math.min(this.cols - 1, this.x)); };
    const clampY = () => { this.y = Math.max(0, Math.min(this.rows - 1, this.y)); };
    if (prefix) return; // private modes (bracketed paste, cursor, alternate screen): nothing to draw
    switch (final) {
      case 'm': this.sgr(n); break;
      case 'A': this.y -= a; clampY(); break;
      case 'B': this.y += a; clampY(); break;
      case 'C': this.x += a; clampX(); break;
      case 'D': this.x -= a; clampX(); break;
      case 'G': this.x = a - 1; clampX(); break;
      case 'd': this.y = a - 1; clampY(); break;
      case 'H': case 'f': this.y = (Number.isFinite(n[0]) ? n[0] : 1) - 1; this.x = (Number.isFinite(n[1]) ? n[1] : 1) - 1; clampX(); clampY(); break;
      case 'K': {
        const mode = Number.isNaN(n[0]) ? 0 : n[0];
        const line = this.grid[this.y];
        for (let x = mode === 1 ? 0 : mode === 2 ? 0 : this.x; x < (mode === 1 ? this.x + 1 : this.cols); x++) line[x] = { ch: ' ', fg: DEFAULT_FG, bold: false };
        break;
      }
      case 'J': {
        const mode = Number.isNaN(n[0]) ? 0 : n[0];
        if (mode === 2 || mode === 3) { this.grid = Array.from({ length: this.rows }, () => this.blankLine()); break; }
        if (mode === 0) { this.csi('', '0', 'K'); for (let y = this.y + 1; y < this.rows; y++) this.grid[y] = this.blankLine(); }
        else { for (let y = 0; y < this.y; y++) this.grid[y] = this.blankLine(); this.csi('', '1', 'K'); }
        break;
      }
      case 'P': { const line = this.grid[this.y]; line.splice(this.x, Math.min(a, this.cols - this.x)); while (line.length < this.cols) line.push({ ch: ' ', fg: DEFAULT_FG, bold: false }); break; }
      case '@': { const line = this.grid[this.y]; line.splice(this.x, 0, ...Array.from({ length: a }, () => ({ ch: ' ', fg: DEFAULT_FG, bold: false }))); line.length = this.cols; break; }
      case 'X': for (let x = this.x; x < Math.min(this.cols, this.x + a); x++) this.grid[this.y][x] = { ch: ' ', fg: DEFAULT_FG, bold: false }; break;
      default: break; // scroll regions, tabs, device reports: not needed here
    }
  }

  sgr(codes) {
    for (let i = 0; i < codes.length; i++) {
      const code = Number.isNaN(codes[i]) ? 0 : codes[i];
      if (code === 0) { this.fg = DEFAULT_FG; this.bold = false; }
      else if (code === 1) this.bold = true;
      else if (code === 22) this.bold = false;
      else if (code >= 30 && code <= 37) this.fg = (this.bold ? BRIGHT : ANSI)[code - 30];
      else if (code >= 90 && code <= 97) this.fg = BRIGHT[code - 90];
      else if (code === 39) this.fg = DEFAULT_FG;
      else if (code === 38 && codes[i + 1] === 5) { const c = codes[i + 2]; this.fg = c < 8 ? ANSI[c] : c < 16 ? BRIGHT[c - 8] : DEFAULT_FG; i += 2; }
      else if (code === 38 && codes[i + 1] === 2) { this.fg = `rgb(${codes[i + 2]},${codes[i + 3]},${codes[i + 4]})`; i += 4; }
      else if (code === 48 && (codes[i + 1] === 5 || codes[i + 1] === 2)) i += codes[i + 1] === 5 ? 2 : 4; // backgrounds: ignored
    }
  }

  /** Plain text of one row (for tests and accessibility). */
  line(y) { return this.grid[y].map((cell) => cell.ch).join('').replace(/\s+$/, ''); }
}

/** Bytes to send for a key on the panel keyboard (or a desktop key event's `key`). */
export function keyBytes(key, { ctrl = false } = {}) {
  const special = { Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b', ArrowUp: '\x1b[A', ArrowDown: '\x1b[B', ArrowRight: '\x1b[C', ArrowLeft: '\x1b[D', Home: '\x1b[H', End: '\x1b[F', Delete: '\x1b[3~' };
  if (special[key]) return special[key];
  if (key.length !== 1) return '';
  if (ctrl) {
    const code = key.toLowerCase().charCodeAt(0);
    if (code >= 97 && code <= 122) return String.fromCharCode(code - 96);
    return '';
  }
  return key;
}
