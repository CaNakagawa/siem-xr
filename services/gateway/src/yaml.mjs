// A small YAML reader for the files SIEM XR loads: playbooks now, Sigma rules next. The gateway
// has no dependencies, so this reads the part of YAML those files use and refuses the rest with
// the line number, instead of guessing:
//
//   read:    block mappings and lists (lists of mappings too), flow [a, b] and {a: b}, plain,
//            'single' and "double" quoted text, | and > block text (with - and + chomping),
//            comments, one leading "---".
//   refused: anchors (&), aliases (*), tags (!), complex keys (?), merge keys (<<), tabs in
//            indentation, duplicate keys, more than one document, keys such as __proto__.
//
// Plain values: null, ~ and empty are null; true and false are booleans; whole and decimal
// numbers are numbers; everything else (yes, no, dates, versions with two dots) stays text.

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class YamlError extends Error {
  constructor(line, message) { super(`line ${line}: ${message}`); this.line = line; }
}

/** Cut a trailing "# comment" that is outside quotes. */
function stripComment(text) {
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote === '"') { if (c === '\\') i++; else if (c === '"') quote = null; continue; }
    if (quote === "'") { if (c === "'") { if (text[i + 1] === "'") i++; else quote = null; } continue; }
    if (c === '"' || c === "'") { if (i === 0 || /[\s[{,:]/.test(text[i - 1])) quote = c; continue; }
    if (c === '#' && (i === 0 || /\s/.test(text[i - 1]))) return text.slice(0, i).trimEnd();
  }
  return text.trimEnd();
}

function plain(value) {
  const v = value.trim();
  if (v === '' || v === '~' || /^(null|Null|NULL)$/.test(v)) return null;
  if (/^(true|True|TRUE)$/.test(v)) return true;
  if (/^(false|False|FALSE)$/.test(v)) return false;
  if (/^[-+]?\d+$/.test(v)) { const n = Number(v); return Number.isSafeInteger(n) ? n : v; }
  if (/^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(v)) return Number(v);
  return v;
}

/** A quoted scalar starting at text[pos]; returns [value, next position]. */
function quoted(text, pos, line) {
  const q = text[pos];
  let out = '';
  for (let i = pos + 1; i < text.length; i++) {
    const c = text[i];
    if (q === "'") {
      if (c === "'") { if (text[i + 1] === "'") { out += "'"; i++; continue; } return [out, i + 1]; }
      out += c;
      continue;
    }
    if (c === '"') return [out, i + 1];
    if (c !== '\\') { out += c; continue; }
    const e = text[++i];
    const simple = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', '/': '/', 0: '\0', ' ': ' ' };
    if (e in simple) out += simple[e];
    else if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(text.slice(i + 1, i + 5))) { out += String.fromCharCode(parseInt(text.slice(i + 1, i + 5), 16)); i += 4; }
    else if (e === 'x' && /^[0-9a-fA-F]{2}$/.test(text.slice(i + 1, i + 3))) { out += String.fromCharCode(parseInt(text.slice(i + 1, i + 3), 16)); i += 2; }
    else throw new YamlError(line, `unknown escape \\${e ?? ''} in a double-quoted value`);
  }
  throw new YamlError(line, 'quote not closed (multi-line quoted text is not read; use | or >)');
}

function refuseSpecial(text, line) {
  const c = text[0];
  if (c === '&') throw new YamlError(line, 'anchors (&) are not supported');
  if (c === '*') throw new YamlError(line, 'aliases (*) are not supported');
  if (c === '!') throw new YamlError(line, 'tags (!) are not supported');
  if (c === '?' && (text.length === 1 || text[1] === ' ')) throw new YamlError(line, 'complex keys (?) are not supported');
  if (c === '%' || c === '@' || c === '`') throw new YamlError(line, `a value cannot start with ${c}; quote it`);
}

class Parser {
  constructor(source, { maxDepth, maxNodes }) {
    this.rows = source.split(/\r?\n/);
    this.i = 0;
    this.virtual = null;
    this.maxDepth = maxDepth;
    this.maxNodes = maxNodes;
    this.nodes = 0;
    this.ended = false;
  }

  count(line) { if (++this.nodes > this.maxNodes) throw new YamlError(line, `more than ${this.maxNodes} values`); }

  /** The next significant line ({ indent, text, line }) without consuming it, or null. */
  peek() {
    if (this.virtual) return this.virtual;
    while (!this.ended && this.i < this.rows.length) {
      const raw = this.rows[this.i];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) { this.i++; continue; }
      if (raw === '...' || raw.startsWith('... ')) { this.ended = true; break; }
      if (raw === '---' || raw.startsWith('--- ')) {
        if (this.started) throw new YamlError(this.i + 1, 'only one document per file');
        this.started = true; this.i++; continue;
      }
      const indent = raw.length - raw.trimStart().length;
      if (raw.slice(0, indent).includes('\t')) throw new YamlError(this.i + 1, 'tabs are not allowed in indentation; use spaces');
      this.started = true;
      return { indent, text: stripComment(raw.slice(indent)), line: this.i + 1 };
    }
    return null;
  }

  take() { if (this.virtual) { const v = this.virtual; this.virtual = null; return v; } const row = this.peek(); this.i++; return row; }

  static isItem(text) { return text === '-' || text.startsWith('- '); }

  static isMapStart(text) {
    if (text.startsWith('"') || text.startsWith("'")) {
      try { const [, end] = quoted(text, 0, 0); return /^\s*:(\s|$)/.test(text.slice(end)); } catch { return false; }
    }
    if (/^[[{]/.test(text)) return false;
    return /^[^\s#][^#]*?:(\s|$)/.test(text);
  }

  block(indent, depth) {
    if (depth > this.maxDepth) throw new YamlError(this.peek()?.line ?? 0, `nested more than ${this.maxDepth} levels`);
    const first = this.peek();
    return Parser.isItem(first.text) ? this.list(indent, depth) : this.map(indent, depth);
  }

  list(indent, depth) {
    const out = [];
    for (;;) {
      const row = this.peek();
      if (!row || row.indent < indent || !Parser.isItem(row.text)) break;
      if (row.indent > indent) throw new YamlError(row.line, 'bad indentation in a list');
      this.take();
      this.count(row.line);
      const rest = row.text.slice(1).replace(/^ +/, '');
      if (rest === '') {
        const next = this.peek();
        out.push(next && next.indent > indent ? this.block(next.indent, depth + 1) : null);
      } else if (Parser.isItem(rest) || Parser.isMapStart(rest)) {
        const childIndent = indent + (row.text.length - rest.length);
        this.virtual = { indent: childIndent, text: rest, line: row.line };
        out.push(this.block(childIndent, depth + 1));
      } else out.push(this.inline(rest, row.line, indent, depth));
    }
    return out;
  }

  key(text, line) {
    let key, rest;
    if (text.startsWith('"') || text.startsWith("'")) {
      const [value, end] = quoted(text, 0, line);
      const after = text.slice(end);
      if (!/^\s*:(\s|$)/.test(after)) throw new YamlError(line, 'expected ":" after the quoted key');
      key = value; rest = after.replace(/^\s*:/, '').trim();
    } else {
      const at = text.search(/:(\s|$)/);
      if (at < 0) throw new YamlError(line, 'expected "key: value" (multi-line plain text is not read; use | or >)');
      key = text.slice(0, at).trim(); rest = text.slice(at + 1).trim();
      refuseSpecial(key, line);
      if (key === '<<') throw new YamlError(line, 'merge keys (<<) are not supported');
      if (/^[[{]/.test(key)) throw new YamlError(line, 'flow keys are not supported');
    }
    if (FORBIDDEN_KEYS.has(key)) throw new YamlError(line, `key "${key}" is not allowed`);
    return { key, rest };
  }

  map(indent, depth) {
    const out = {};
    for (;;) {
      const row = this.peek();
      if (!row || row.indent < indent) break;
      if (row.indent > indent) throw new YamlError(row.line, 'bad indentation');
      if (Parser.isItem(row.text)) throw new YamlError(row.line, 'a list item where a key was expected');
      this.take();
      this.count(row.line);
      const { key, rest } = this.key(row.text, row.line);
      if (Object.prototype.hasOwnProperty.call(out, key)) throw new YamlError(row.line, `duplicate key "${key}"`);
      if (rest === '') {
        const next = this.peek();
        out[key] = next && (next.indent > indent || (next.indent === indent && Parser.isItem(next.text))) ? this.block(next.indent, depth + 1) : null;
      } else out[key] = this.inline(rest, row.line, indent, depth);
    }
    return out;
  }

  inline(text, line, parentIndent, depth) {
    refuseSpecial(text, line);
    if (text[0] === '|' || text[0] === '>') return this.blockText(text, line, parentIndent);
    if (text[0] === '[' || text[0] === '{') {
      const [value, end] = this.flow(text, 0, line, depth + 1);
      if (text.slice(end).trim()) throw new YamlError(line, 'text after the closing bracket');
      return value;
    }
    if (text[0] === '"' || text[0] === "'") {
      const [value, end] = quoted(text, 0, line);
      if (text.slice(end).trim()) throw new YamlError(line, 'text after the closing quote');
      return value;
    }
    return plain(text);
  }

  blockText(header, line, parentIndent) {
    const match = header.match(/^([|>])([+-]?)([1-9]?)([+-]?)$/);
    if (!match) throw new YamlError(line, `bad block text header "${header}"`);
    const folded = match[1] === '>';
    const chomp = match[2] || match[4] || '';
    const rows = [];
    let contentIndent = match[3] ? parentIndent + Number(match[3]) : null;
    while (this.i < this.rows.length) {
      const raw = this.rows[this.i];
      if (!raw.trim()) { rows.push(''); this.i++; continue; }
      const indent = raw.length - raw.trimStart().length;
      if (contentIndent === null) {
        if (indent <= parentIndent) break;
        contentIndent = indent;
      }
      if (indent < contentIndent) break;
      rows.push(raw.slice(contentIndent));
      this.i++;
    }
    let trailing = 0;
    while (rows.length && rows[rows.length - 1] === '') { rows.pop(); trailing++; }
    let text;
    if (!folded) text = rows.join('\n');
    else {
      // Folding: lines join with a space; a blank line is a line break; more-indented lines keep theirs.
      text = '';
      rows.forEach((row, index) => {
        const prev = rows[index - 1];
        if (index === 0) text = row;
        else if (row === '') text += '\n';
        else if (prev === '') text += row;
        else if (/^\s/.test(row) || /^\s/.test(prev)) text += `\n${row}`;
        else text += ` ${row}`;
      });
    }
    if (!rows.length) return '';
    if (chomp === '-') return text;
    if (chomp === '+') return `${text}\n${'\n'.repeat(trailing)}`;
    return `${text}\n`;
  }

  flow(text, pos, line, depth) {
    if (depth > this.maxDepth) throw new YamlError(line, `nested more than ${this.maxDepth} levels`);
    const skip = (p) => { while (p < text.length && text[p] === ' ') p++; return p; };
    // `isKey`: a flow-map key also ends at ":" followed by a space, "," or "}".
    const scalar = (p, stops, isKey = false) => {
      p = skip(p);
      if (text[p] === '"' || text[p] === "'") return quoted(text, p, line);
      if (text[p] === '[' || text[p] === '{') return this.flow(text, p, line, depth + 1);
      refuseSpecial(text.slice(p), line);
      let end = p;
      while (end < text.length && !stops.test(text[end]) && !(isKey && text[end] === ':' && /[\s,}]/.test(text[end + 1] ?? ' '))) end++;
      return [plain(text.slice(p, end)), end];
    };
    const open = text[pos];
    const close = open === '[' ? ']' : '}';
    const out = open === '[' ? [] : {};
    let p = skip(pos + 1);
    while (p < text.length && text[p] !== close) {
      this.count(line);
      if (open === '[') {
        const [value, end] = scalar(p, /[,\]]/);
        out.push(value); p = skip(end);
      } else {
        const [key, end] = scalar(p, /[,}]/, true);
        if (typeof key === 'object' && key !== null) throw new YamlError(line, 'flow keys must be text');
        const name = String(key);
        if (FORBIDDEN_KEYS.has(name)) throw new YamlError(line, `key "${name}" is not allowed`);
        if (Object.prototype.hasOwnProperty.call(out, name)) throw new YamlError(line, `duplicate key "${name}"`);
        p = skip(end);
        if (text[p] === ':') { const [value, after] = scalar(p + 1, /[,}]/); out[name] = value; p = skip(after); } else out[name] = null;
      }
      if (text[p] === ',') p = skip(p + 1);
      else if (text[p] !== close) throw new YamlError(line, `expected "," or "${close}"`);
    }
    if (text[p] !== close) throw new YamlError(line, `"${open}" not closed (flow values must fit on one line)`);
    return [out, p + 1];
  }
}

/** Parse one YAML document (the subset above). Throws an Error naming the line. */
export function parseYaml(source, { maxBytes = 256 * 1024, maxDepth = 20, maxNodes = 20_000 } = {}) {
  const text = String(source ?? '').replace(/^﻿/, '');
  if (Buffer.byteLength(text) > maxBytes) throw new Error(`file larger than ${maxBytes} bytes`);
  const parser = new Parser(text, { maxDepth, maxNodes });
  const first = parser.peek();
  if (!first) return null;
  if (first.indent !== 0) throw new YamlError(first.line, 'the document must start at column 1');
  const value = Parser.isItem(first.text) || Parser.isMapStart(first.text) ? parser.block(0, 0) : parser.inline(parser.take().text, first.line, -1, 0);
  const rest = parser.peek();
  if (rest) throw new YamlError(rest.line, 'unexpected text (check the indentation)');
  return value;
}
