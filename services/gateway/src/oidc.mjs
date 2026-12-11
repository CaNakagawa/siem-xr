// Single sign-on with OpenID Connect (0.9.7). Optional: on when SIEMXR_OIDC_ISSUER is set.
//
// The headset browser signs in at the organisation's identity provider (Entra ID, Okta,
// Keycloak, Authentik...), so the gateway knows who is wearing the headset instead of trusting
// the name the owner typed at pairing. Authorization code flow with PKCE (S256), a state value
// bound to a short cookie, and a nonce. The ID token is verified here: signature against the
// provider's JWKS (RS256, PS256 or ES256), issuer, audience, expiry and nonce. Zero dependencies.
//
// Settings (.env):
//   SIEMXR_OIDC_ISSUER         https://login.example.com/realms/soc   (discovery document under it)
//   SIEMXR_OIDC_CLIENT_ID      siem-xr
//   SIEMXR_OIDC_CLIENT_SECRET  (confidential client; omit for a public client with PKCE only)
//   SIEMXR_OIDC_REDIRECT       https://gateway.example.com:8780/api/oidc/callback (must match the provider)
//   SIEMXR_OIDC_USER_CLAIM     preferred_username (default; falls back to email, then sub)
//   SIEMXR_OIDC_GROUPS_CLAIM   groups (default)
//   SIEMXR_OIDC_ALLOWED_GROUP  only members may sign in (optional, recommended)
//   SIEMXR_OIDC_LEAD_GROUP     members get the lead role (optional)
//   SIEMXR_OIDC_CA_FILE        CA for a provider with a private certificate (optional)
//
// A signed-in device never gets host access (remote desktop, shell): those stay pairing grants.

import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { checkBaseUrl, loadCa, request } from '../../../packages/connectors/lib/http.mjs';

const FLOW_TTL = 10 * 60_000;
const SKEW = 60; // seconds of clock skew accepted on exp, nbf and iat
const b64url = (buffer) => Buffer.from(buffer).toString('base64url');
const fail = (message, statusCode = 401) => Object.assign(new Error(message), { statusCode, code: 'sso_failed' });

export function oidcSettings(env) {
  if (!env.SIEMXR_OIDC_ISSUER) return null;
  const settings = {
    issuer: checkBaseUrl(env.SIEMXR_OIDC_ISSUER, 'SIEMXR_OIDC_ISSUER'),
    clientId: env.SIEMXR_OIDC_CLIENT_ID || '',
    clientSecret: env.SIEMXR_OIDC_CLIENT_SECRET || '',
    redirect: env.SIEMXR_OIDC_REDIRECT || '',
    userClaim: env.SIEMXR_OIDC_USER_CLAIM || 'preferred_username',
    groupsClaim: env.SIEMXR_OIDC_GROUPS_CLAIM || 'groups',
    allowedGroup: env.SIEMXR_OIDC_ALLOWED_GROUP || '',
    leadGroup: env.SIEMXR_OIDC_LEAD_GROUP || '',
    caFile: env.SIEMXR_OIDC_CA_FILE || '',
  };
  if (!settings.clientId) throw new Error('SIEMXR_OIDC_CLIENT_ID is required with SIEMXR_OIDC_ISSUER');
  if (!settings.redirect || !/\/api\/oidc\/callback$/.test(new URL(settings.redirect).pathname)) throw new Error('SIEMXR_OIDC_REDIRECT must be the gateway URL ending in /api/oidc/callback');
  checkBaseUrl(settings.redirect, 'SIEMXR_OIDC_REDIRECT');
  return settings;
}

/** Verify a compact JWS against a JWKS. Returns the payload or throws. */
export function verifyIdToken(token, jwks, { issuer, audience, nonce, now = Math.floor(Date.now() / 1000) }) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw fail('The ID token is malformed.');
  let header, payload;
  try { header = JSON.parse(Buffer.from(parts[0], 'base64url')); payload = JSON.parse(Buffer.from(parts[1], 'base64url')); } catch { throw fail('The ID token is malformed.'); }
  const algs = { RS256: 'RSA', PS256: 'RSA', ES256: 'EC' };
  if (!algs[header.alg]) throw fail(`ID token algorithm ${String(header.alg).slice(0, 10)} is not accepted.`);
  const candidates = (jwks.keys || []).filter((key) => key.kty === algs[header.alg] && (!header.kid || key.kid === header.kid) && (!key.use || key.use === 'sig'));
  const data = Buffer.from(`${parts[0]}.${parts[1]}`);
  const signature = Buffer.from(parts[2], 'base64url');
  const ok = candidates.some((jwk) => {
    try {
      const key = createPublicKey({ key: jwk, format: 'jwk' });
      if (header.alg === 'ES256') return verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, signature);
      if (header.alg === 'PS256') return verify('sha256', data, { key, padding: 6, saltLength: 32 }, signature);
      return verify('sha256', data, key, signature);
    } catch { return false; }
  });
  if (!ok) throw fail('The ID token signature is not valid.');
  if (payload.iss !== issuer) throw fail('The ID token comes from another issuer.');
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(audience)) throw fail('The ID token is for another client.');
  if (aud.length > 1 && payload.azp !== audience) throw fail('The ID token is for another client.');
  if (!(Number(payload.exp) > now - SKEW)) throw fail('The ID token has expired.');
  if (payload.nbf !== undefined && Number(payload.nbf) > now + SKEW) throw fail('The ID token is not valid yet.');
  if (payload.iat !== undefined && Number(payload.iat) > now + SKEW) throw fail('The ID token is from the future.');
  if (payload.nonce !== nonce) throw fail('The sign-in response does not match this request.');
  return payload;
}

/**
 * Analyst name and role from verified claims, or an error when the person may not sign in.
 * An email address is used only when the provider says it is verified (email_verified: true) when
 * it is the fallback, and never when the provider says it is not (false) when it is the configured
 * claim: otherwise someone could take another analyst's name by typing their address.
 */
export function identityFrom(claims, settings) {
  if (typeof claims.sub !== 'string' || !claims.sub) throw fail('The identity provider did not say who signed in (no sub claim).', 403);
  const configured = settings.userClaim === 'email' && claims.email_verified === false ? undefined : claims[settings.userClaim];
  const raw = configured || (claims.email_verified === true ? claims.email : undefined) || claims.sub;
  const analyst = String(raw || '').trim().slice(0, 64);
  if (!/^[\w .@-]{1,64}$/.test(analyst)) throw fail('The identity provider returned a user name SIEM XR cannot use.', 403);
  const groups = Array.isArray(claims[settings.groupsClaim]) ? claims[settings.groupsClaim].map(String) : [];
  if (settings.allowedGroup && !groups.includes(settings.allowedGroup)) throw fail('This account is not allowed to use SIEM XR.', 403);
  return { analyst, role: settings.leadGroup && groups.includes(settings.leadGroup) ? 'lead' : 'analyst' };
}

export function createOidc(settings, { send = request } = {}) {
  if (!settings) return null;
  const ca = settings.caFile ? loadCa(settings.caFile) : undefined;
  const flows = new Map(); // state -> { verifier, nonce, at }
  let discovery = null;
  let jwks = null;
  let jwksAt = 0;

  const getJson = async (url) => JSON.parse((await send(url, { ca, timeoutMs: 10_000, maxBytes: 512 * 1024 })).body);
  async function config() {
    if (discovery) return discovery;
    const doc = await getJson(`${settings.issuer}/.well-known/openid-configuration`);
    if (doc.issuer !== settings.issuer) throw fail('The identity provider reports a different issuer.', 502);
    for (const key of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) checkBaseUrl(doc[key], `OIDC ${key}`);
    discovery = doc;
    return doc;
  }
  async function keys(force = false) {
    if (!force && jwks && Date.now() - jwksAt < 3_600_000) return jwks;
    jwks = await getJson((await config()).jwks_uri);
    jwksAt = Date.now();
    return jwks;
  }
  const prune = () => { for (const [state, flow] of flows) if (Date.now() - flow.at > FLOW_TTL) flows.delete(state); };

  return {
    /** Where to send the browser, and the state to bind in a cookie. */
    async begin() {
      prune();
      if (flows.size > 1000) throw fail('Too many sign-ins in progress. Try again in a few minutes.', 429);
      const doc = await config();
      const state = b64url(randomBytes(24));
      const verifier = b64url(randomBytes(32));
      const nonce = b64url(randomBytes(24));
      flows.set(state, { verifier, nonce, at: Date.now() });
      const url = new URL(doc.authorization_endpoint);
      url.search = new URLSearchParams({
        response_type: 'code', client_id: settings.clientId, redirect_uri: settings.redirect, scope: 'openid profile email',
        state, nonce, code_challenge: b64url(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
      }).toString();
      return { url: url.href, state };
    },

    /** Finish the sign-in: check state, exchange the code, verify the ID token. Returns { analyst, role, subject }. */
    async finish({ code, state, cookieState }) {
      prune();
      if (!state || !cookieState || state !== cookieState) throw fail('The sign-in response does not belong to this browser. Start again.');
      const flow = flows.get(state);
      flows.delete(state); // one use
      if (!flow) throw fail('The sign-in expired. Start again.');
      if (!code || typeof code !== 'string' || code.length > 4096) throw fail('The identity provider returned no code.');
      const doc = await config();
      const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: settings.redirect, client_id: settings.clientId, code_verifier: flow.verifier });
      const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
      if (settings.clientSecret) headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(settings.clientId)}:${encodeURIComponent(settings.clientSecret)}`).toString('base64')}`;
      let tokens;
      try {
        const body = form.toString();
        tokens = JSON.parse((await send(doc.token_endpoint, { method: 'POST', headers: { ...headers, 'content-length': Buffer.byteLength(body) }, body, ca, timeoutMs: 15_000, maxBytes: 512 * 1024 })).body);
      } catch (error) {
        throw fail(`The identity provider refused the sign-in (${error.status || 'network'}).`, 502);
      }
      const check = (set) => verifyIdToken(tokens.id_token, set, { issuer: settings.issuer, audience: settings.clientId, nonce: flow.nonce });
      let claims;
      try { claims = check(await keys()); } catch (error) {
        if (!/signature/.test(error.message)) throw error;
        claims = check(await keys(true)); // the provider may have rotated its keys
      }
      // The account is the issuer and its subject: names can change at the provider, these do not.
      return { ...identityFrom(claims, settings), subject: `${claims.iss}\n${claims.sub}`.slice(0, 600) };
    },
  };
}
