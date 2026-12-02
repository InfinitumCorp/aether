// "Sign in with Cumulus ID" for ÆTHER Web (same flow as the Android app's cid/CumulusId.kt).
//
// OpenID Connect authorization code + PKCE S256 + state + nonce against
// https://id.cumuluscloud.app/realms/cumulus with the public client "aether" (no secret anywhere).
// People without a Cumulus ID choose "Create a Cumulus ID": the same flow opens the IdP's
// registration page first and returns here signed in. There is no app-local passcode, PIN or
// password. The ID token is verified in the browser (ES256 against the realm's certs, iss, aud, exp,
// nonce); access and refresh tokens are not kept (the code exchange result is read once, then dropped).
//
// Reachable in Russia without a VPN: if the main host does not answer, the same realm is read from
// the mirror (ru.id.cumuluscloud.app); the token's `iss` is always the main issuer.
//
// The IdP must have this page's address registered as a redirect URI of the "aether" client.
// Never logs a token or code. window.CumulusID.token() hands the verified ID token to the HRVST
// collector (see usage.js) and a "cumulus-id" event is fired on every sign-in or sign-out.

export const CID = Object.freeze({
  host: 'https://id.cumuluscloud.app',
  mirror: 'https://ru.id.cumuluscloud.app',
  realm: '/realms/cumulus',
  issuer: 'https://id.cumuluscloud.app/realms/cumulus',
  clientId: 'aether',
  scope: 'openid profile email',
});

const SKEW = 60;
const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const rand = (n, crypto) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const endpoints = (host) => `${host}${CID.realm}/protocol/openid-connect`;

export class CidError extends Error {}
const fail = (why) => { throw new CidError(why); };

/** Verifies an ID token (compact JWS, ES256) and returns its claims. */
export async function verifyIdToken(idToken, { nonce, jwks, now = Date.now() / 1000, subtle = globalThis.crypto.subtle }) {
  const parts = String(idToken ?? '').split('.');
  if (parts.length !== 3) fail('malformed token');
  let header, claims;
  try { header = JSON.parse(new TextDecoder().decode(unb64u(parts[0]))); claims = JSON.parse(new TextDecoder().decode(unb64u(parts[1]))); }
  catch { fail('malformed token'); }
  if (header.alg !== 'ES256') fail('unexpected algorithm');
  const jwk = (jwks?.keys ?? []).find((k) => k.kid === header.kid && k.kty === 'EC' && k.crv === 'P-256' && (!k.use || k.use === 'sig'));
  if (!jwk) fail('unknown signing key');
  const key = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, unb64u(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  if (!ok) fail('bad signature');
  if (claims.iss !== CID.issuer) fail('wrong issuer');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(CID.clientId) || (aud.length > 1 && claims.azp !== CID.clientId)) fail('wrong audience');
  if (typeof claims.exp !== 'number' || claims.exp + SKEW <= now) fail('expired');
  if (typeof claims.iat === 'number' && claims.iat - SKEW > now) fail('issued in the future');
  if (!nonce || claims.nonce !== nonce) fail('nonce mismatch');
  if (!claims.sub) fail('no subject');
  return claims;
}

/** The profile ÆTHER shows and uses to suggest a call sign. */
export function profileOf(claims) {
  const handle = String(claims.preferred_username ?? '');
  const email = String(claims.email ?? '');
  const name = String(claims.name ?? '');
  return {
    cid: claims.sub,
    email,
    handle,
    name,
    display: email || handle || 'Cumulus ID',
    callSign: (name || handle || email.split('@')[0]).trim().slice(0, 40),
  };
}

export function createCumulusId({
  win = globalThis,
  fetchFn = (...a) => globalThis.fetch(...a),
  crypto = globalThis.crypto,
  now = () => Date.now() / 1000,
  storage = (() => { try { return globalThis.sessionStorage; } catch { return null; } })(),
} = {}) {
  let idToken = null;
  let profile = null;
  const redirectUri = () => `${win.location.origin}${win.location.pathname}`;
  const save = (k, v) => { try { storage?.setItem(k, v); } catch { /* */ } };
  const load = (k) => { try { return storage?.getItem(k) ?? null; } catch { return null; } };
  const drop = (k) => { try { storage?.removeItem(k); } catch { /* */ } };
  const announce = () => { try { win.dispatchEvent(new CustomEvent('cumulus-id')); } catch { /* */ } };

  async function reachable(host) {
    try {
      const r = await fetchFn(`${endpoints(host)}/certs`, { cache: 'no-store', credentials: 'omit', signal: AbortSignal.timeout(6000) });
      return r.ok ? host : null;
    } catch { return null; }
  }
  const pickHost = async () => (await reachable(CID.host)) ?? (await reachable(CID.mirror)) ?? CID.host;

  /** Leaves for the Cumulus ID sign-in page. `create` opens registration first. */
  async function signIn({ create = false } = {}) {
    const host = await pickHost();
    const verifier = rand(48, crypto);
    const state = rand(24, crypto);
    const nonce = rand(24, crypto);
    const challenge = b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
    save('aether.cid.pending', JSON.stringify({ verifier, state, nonce, host }));
    const q = new URLSearchParams({
      client_id: CID.clientId, redirect_uri: redirectUri(), response_type: 'code', scope: CID.scope,
      state, nonce, code_challenge: challenge, code_challenge_method: 'S256',
    });
    if (create) q.set('prompt', 'create');
    win.location.assign(`${endpoints(host)}/auth?${q}`);
  }

  /** Call once at start: finishes a sign-in when the page was opened by the IdP's redirect. */
  async function completeReturn() {
    const u = new URL(win.location.href);
    const code = u.searchParams.get('code');
    const state = u.searchParams.get('state');
    const error = u.searchParams.get('error');
    if (!code && !error) return null;
    // Strip the one-time parameters from the address bar at once.
    try { win.history.replaceState(null, '', redirectUri()); } catch { /* */ }
    const raw = load('aether.cid.pending');
    drop('aether.cid.pending');
    if (error) fail(`sign-in refused (${error})`);
    let p;
    try { p = JSON.parse(raw ?? ''); } catch { fail('no sign-in in progress'); }
    if (!state || state !== p.state) fail('state mismatch');
    const host = p.host === CID.mirror ? CID.mirror : CID.host;
    const body = new URLSearchParams({
      grant_type: 'authorization_code', code, client_id: CID.clientId, redirect_uri: redirectUri(), code_verifier: p.verifier,
    });
    const r = await fetchFn(`${endpoints(host)}/token`, {
      method: 'POST', body, credentials: 'omit', cache: 'no-store',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    if (!r.ok) fail(`token request refused (${r.status})`);
    const tok = await r.json();
    const jr = await fetchFn(`${endpoints(host)}/certs`, { credentials: 'omit', cache: 'no-store' });
    if (!jr.ok) fail('signing keys unavailable');
    const claims = await verifyIdToken(tok.id_token, { nonce: p.nonce, jwks: await jr.json(), now: now(), subtle: crypto.subtle });
    // Access and refresh tokens are not kept: revoke the refresh token and move on.
    if (tok.refresh_token) {
      fetchFn(`${endpoints(host)}/logout`, {
        method: 'POST', credentials: 'omit',
        body: new URLSearchParams({ client_id: CID.clientId, refresh_token: tok.refresh_token }),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      }).catch(() => {});
    }
    idToken = tok.id_token;
    profile = profileOf(claims);
    save('aether.cid.session', JSON.stringify({ idToken, exp: claims.exp }));
    announce();
    return profile;
  }

  /** Restores a verified session for this tab (the token stays until it expires). */
  function restore() {
    try {
      const s = JSON.parse(load('aether.cid.session') ?? 'null');
      if (!s || s.exp + SKEW <= now()) { drop('aether.cid.session'); return null; }
      const claims = JSON.parse(new TextDecoder().decode(unb64u(s.idToken.split('.')[1])));
      idToken = s.idToken;
      profile = profileOf(claims);
      return profile;
    } catch { drop('aether.cid.session'); return null; }
  }

  function signOut() { idToken = null; profile = null; drop('aether.cid.session'); announce(); }

  return {
    signIn, completeReturn, restore, signOut,
    token: () => idToken,
    profile: () => profile,
  };
}
