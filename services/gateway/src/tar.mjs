// A small reader for the .tar.gz archives that GitHub and Forgejo/Gitea serve for one commit
// (content.mjs). No dependency: gzip through node:zlib, then the ustar format (with the pax and
// GNU long-name headers those archives use). Absolute paths, ".." and anything past the size
// limits refuse the whole archive; links and special files are returned marked, never followed,
// so the caller refuses them where they matter (inside the content folders).

import { gunzipSync } from 'node:zlib';
import path from 'node:path';

const BLOCK = 512;
const text = (buf, start, length) => {
  const slice = buf.subarray(start, start + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end < 0 ? slice.length : end).toString('utf8');
};
const octal = (buf, start, length) => {
  const value = text(buf, start, length).trim();
  if (!/^[0-7]*$/.test(value)) throw new Error('the archive has a damaged header');
  return value ? parseInt(value, 8) : 0;
};

/** Records of a pax extended header ("<length> key=value\n" ...). */
function paxRecords(data) {
  const out = {};
  let at = 0;
  while (at < data.length) {
    const space = data.indexOf(0x20, at);
    if (space < 0) break;
    const length = Number(data.subarray(at, space).toString('ascii'));
    if (!Number.isInteger(length) || length <= 0 || at + length > data.length) throw new Error('the archive has a damaged pax header');
    const record = data.subarray(space + 1, at + length - 1).toString('utf8');
    const eq = record.indexOf('=');
    if (eq > 0) out[record.slice(0, eq)] = record.slice(eq + 1);
    at += length;
  }
  return out;
}

/**
 * The entries of a gzip'd tar archive, as [{ path, body, size }] with the archive's single top
 * folder removed (GitHub: "<owner>-<repo>-<sha>/", Forgejo: "<repo>/"). A file larger than
 * `maxFileBytes` has body null; a link or special file has { link: true } or { special: true }
 * and no body. Absolute paths and ".." throw; so do more than `maxFiles` entries or more than
 * `maxBytes` unpacked.
 */
export function readTarGz(archive, { maxBytes = 50 * 1024 * 1024, maxFiles = 20000, maxFileBytes = 1024 * 1024 } = {}) {
  let buf;
  try { buf = gunzipSync(archive, { maxOutputLength: maxBytes }); } catch (error) {
    throw new Error(error.code === 'ERR_BUFFER_TOO_LARGE' || error instanceof RangeError ? `the archive unpacks to more than ${maxBytes} bytes` : 'the download is not a gzip archive');
  }
  const files = [];
  let top = null;
  let next = {}; // pax "x" or GNU "L" values for the next entry
  for (let at = 0; at + BLOCK <= buf.length;) {
    const header = buf.subarray(at, at + BLOCK);
    if (header.every((byte) => byte === 0)) break; // end of archive
    let sum = 0;
    for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i];
    if (sum !== octal(header, 148, 8)) throw new Error('the archive has a damaged header (checksum)');
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156] || 0x30);
    const dataStart = at + BLOCK;
    if (dataStart + size > buf.length) throw new Error('the archive is cut short');
    const data = buf.subarray(dataStart, dataStart + size);
    at = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (type === 'g') continue; // global pax header (GitHub puts the commit id there)
    if (type === 'x') { next = { ...next, ...paxRecords(data) }; continue; }
    if (type === 'L') { next.path = text(data, 0, data.length); continue; }
    if (type === 'K') continue; // GNU long link name: links are never followed anyway
    const prefix = text(header, 345, 155);
    const name = next.path || (prefix ? `${prefix}/${text(header, 0, 100)}` : text(header, 0, 100));
    next = {};
    if (!name || name.startsWith('/') || name.includes('\\') || name.split('/').includes('..')) throw new Error(`the archive holds an unsafe path: ${name.slice(0, 120)}`);
    const parts = path.posix.normalize(name).split('/').filter(Boolean);
    top ??= parts[0];
    if (parts[0] !== top) throw new Error('the archive has more than one top folder');
    const inner = parts.slice(1).join('/');
    if (type === '5' || !inner) continue; // directory, or the top folder itself
    if (files.length >= maxFiles) throw new Error(`the archive holds more than ${maxFiles} entries`);
    if (type === '1' || type === '2') files.push({ path: inner, link: true, body: null, size: 0 });
    else if (type !== '0' && type !== '7') files.push({ path: inner, special: true, body: null, size: 0 });
    else files.push({ path: inner, body: size > maxFileBytes ? null : Buffer.from(data), size });
  }
  return files;
}
