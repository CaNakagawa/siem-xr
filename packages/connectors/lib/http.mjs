// Small HTTP client for the connectors: node:https with a per-source CA file, a timeout,
// and a response size limit. TLS verification is never turned off; plain HTTP is only
// accepted for loopback addresses (local test servers, a Splunk or Elastic on the same host).

import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { checkServerIdentity } from 'node:tls';

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export class UpstreamError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'UpstreamError';
    this.status = status;
  }
}

/** Validate a base URL from configuration and return it without a trailing slash. */
export function checkBaseUrl(raw, label) {
  let url;
  try { url = new URL(raw); } catch { throw new Error(`${label}: not a valid URL`); }
  if (url.protocol === 'http:' && !LOOPBACK.has(url.hostname)) {
    throw new Error(`${label}: plain HTTP is only allowed to loopback; use https://`);
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error(`${label}: unsupported scheme`);
  if (url.username || url.password) throw new Error(`${label}: put credentials in the token settings, not in the URL`);
  return url.href.replace(/\/+$/, '');
}

export function loadCa(path) {
  return path ? readFileSync(path) : undefined;
}

/**
 * Send one request and return {status, body, raw}. Rejects on network errors, timeouts,
 * oversized responses, and non-2xx answers. With `redirect: 'return'` a 3xx answer with a
 * Location resolves to {status, location} instead, so the caller decides whether to follow it.
 * The error message never includes request headers, so tokens do not reach logs.
 */
export function request(url, { method = 'GET', headers = {}, body, ca, servername, timeoutMs = 15000, maxBytes = 20 * 1024 * 1024, redirect = 'error' } = {}) {
  const target = new URL(url);
  const client = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    // servername: name to verify the certificate against when it differs from the URL host
    // (Splunk's default certificate is issued to SplunkServerDefaultCert).
    // An IP address may not be sent as the TLS server name (RFC 6066, Node DEP0123): send no SNI
    // and check the certificate against that address instead.
    const name = servername && isIP(servername)
      ? { checkServerIdentity: (_host, cert) => checkServerIdentity(servername, cert) }
      : { servername };
    const req = client.request(target, { method, headers, ca, ...name, timeout: timeoutMs }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          req.destroy(new UpstreamError(`${target.host}: response larger than ${maxBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text = raw.toString('utf8');
        if (redirect === 'return' && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          resolve({ status: res.statusCode, location: new URL(res.headers.location, target).href });
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new UpstreamError(`${target.host}${target.pathname}: HTTP ${res.statusCode} ${text.slice(0, 200).replace(/\s+/g, ' ')}`, res.statusCode));
          return;
        }
        resolve({ status: res.statusCode, body: text, raw });
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new UpstreamError(`${target.host}: no answer within ${timeoutMs} ms`)));
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}
