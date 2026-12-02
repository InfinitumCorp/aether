// Sign in with Cumulus ID (web/app/cumulus-id.js) against a fake IdP.
// Run: node web/test/cumulus-id.test.mjs
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createCumulusId, verifyIdToken, profileOf, CID } from '../app/cumulus-id.js';

const crypto = webcrypto;
const b64u = (b) => Buffer.from(b).toString('base64url');
const NOW = 1_800_000_000;

const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
const jwks = { keys: [{ kty: 'EC', crv: 'P-256', use: 'sig', kid: 'k1', x: pub.x, y: pub.y }] };

async function mint(claims, { kid = 'k1', alg = 'ES256', key = kp.privateKey } = {}) {
  const h = b64u(JSON.stringify({ alg, kid, typ: 'JWT' }));
  const p = b64u(JSON.stringify(claims));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(`${h}.${p}`));
  return `${h}.${p}.${b64u(new Uint8Array(sig))}`;
}
const good = (extra = {}) => ({ iss: CID.issuer, aud: CID.clientId, sub: 'u-1', exp: NOW + 300, iat: NOW, nonce: 'n1', email: 'a@b.test', preferred_username: 'ann', name: 'Ann B', ...extra });
const rejects = async (p, re) => assert.rejects(p, re);

// ---- ID token verification ----
const ok = await verifyIdToken(await mint(good()), { nonce: 'n1', jwks, now: NOW, subtle: crypto.subtle });
assert.equal(ok.sub, 'u-1');
assert.deepEqual(profileOf(ok), { cid: 'u-1', email: 'a@b.test', handle: 'ann', name: 'Ann B', display: 'a@b.test', callSign: 'Ann B' });
const v = async (t, nonce = 'n1') => verifyIdToken(t, { nonce, jwks, now: NOW, subtle: crypto.subtle });
await rejects(v(await mint(good()), 'other'), /nonce/);
await rejects(v(await mint(good({ exp: NOW - 120 }))), /expired/);
await rejects(v(await mint(good({ iss: 'https://evil.test' }))), /issuer/);
await rejects(v(await mint(good({ aud: 'someone-else' }))), /audience/);
await rejects(v(await mint(good({ aud: ['aether', 'x'] }))), /audience/); // several audiences need azp
await rejects(v(await mint(good(), { kid: 'nope' })), /signing key/);
await rejects(v(await mint(good(), { alg: 'none' })), /algorithm/);
await rejects(v(await mint(good({ sub: '' }))), /subject/);
const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
await rejects(v(await mint(good(), { key: other.privateKey })), /signature/);
const t = await mint(good());
await rejects(v(t.slice(0, -4) + 'AAAA'), /signature/);
await rejects(v('a.b'), /malformed/);

// ---- the whole flow with a fake browser ----
function browser(href) {
  const events = [];
  const store = new Map();
  const win = {
    location: { href, origin: 'https://aether.test', pathname: '/', assign(u) { this.href = u; } },
    history: { replaceState(_s, _t, u) { win.location.href = u; } },
    dispatchEvent(e) { events.push(e.type); return true; },
  };
  const storage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  return { win, storage, events };
}
globalThis.CustomEvent ??= class { constructor(type) { this.type = type; } };

const calls = [];
let nonceSeen = '';
const fetchFn = (hostDown) => async (url, init = {}) => {
  calls.push(url);
  if (hostDown && url.startsWith(CID.host)) throw new Error('unreachable');
  if (url.endsWith('/certs')) return { ok: true, json: async () => jwks };
  if (url.endsWith('/token')) {
    const body = new URLSearchParams(init.body);
    assert.equal(body.get('grant_type'), 'authorization_code');
    assert.equal(body.get('client_id'), 'aether');
    assert.ok(body.get('code_verifier').length >= 43);
    return { ok: true, json: async () => ({ id_token: await mint(good({ nonce: nonceSeen })), access_token: 'A', refresh_token: 'R' }) };
  }
  return { ok: true, json: async () => ({}) };
};

for (const [label, create, down] of [['sign in', false, false], ['create account via the mirror', true, true]]) {
  const b = browser('https://aether.test/');
  const cid = createCumulusId({ win: b.win, fetchFn: fetchFn(down), crypto, now: () => NOW, storage: b.storage });
  await cid.signIn({ create });
  const auth = new URL(b.win.location.href);
  assert.equal(auth.origin, down ? CID.mirror : CID.host, label);
  assert.equal(auth.pathname, `${CID.realm}/protocol/openid-connect/auth`);
  assert.equal(auth.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(auth.searchParams.get('client_id'), 'aether');
  assert.equal(auth.searchParams.get('prompt'), create ? 'create' : null, 'create opens registration in the same flow');
  nonceSeen = auth.searchParams.get('nonce');
  const state = auth.searchParams.get('state');

  // wrong state is refused
  const bad = browser(`https://aether.test/?code=c&state=wrong`);
  bad.storage.setItem('aether.cid.pending', b.storage.getItem('aether.cid.pending'));
  const cidBad = createCumulusId({ win: bad.win, fetchFn: fetchFn(down), crypto, now: () => NOW, storage: bad.storage });
  await rejects(cidBad.completeReturn(), /state/);
  assert.equal(cidBad.token(), null);

  // the real return: signed in, code stripped from the address bar, no tokens kept but the ID token
  b.win.location.href = `https://aether.test/?code=abc&state=${state}`;
  const profile = await cid.completeReturn();
  assert.equal(profile.cid, 'u-1');
  assert.equal(b.win.location.href, 'https://aether.test/');
  assert.ok(cid.token());
  assert.deepEqual(b.events, ['cumulus-id']);
  assert.equal(b.storage.getItem('aether.cid.pending'), null);
  assert.ok(!JSON.stringify([...Object.values(b.storage)]).includes('"R"'));

  // restore in the same tab, then sign out
  const again = createCumulusId({ win: b.win, fetchFn: fetchFn(down), crypto, now: () => NOW, storage: b.storage });
  assert.equal(again.restore().cid, 'u-1');
  again.signOut();
  assert.equal(again.token(), null);
  assert.equal(createCumulusId({ win: b.win, fetchFn: fetchFn(down), crypto, now: () => NOW, storage: b.storage }).restore(), null);
}
assert.ok(calls.some((u) => u.startsWith(CID.mirror)), 'the Russia mirror is used when the main host is down');

// an expired stored session is dropped
const e = browser('https://aether.test/');
e.storage.setItem('aether.cid.session', JSON.stringify({ idToken: await mint(good()), exp: NOW - 1000 }));
assert.equal(createCumulusId({ win: e.win, crypto, now: () => NOW, storage: e.storage }).restore(), null);

console.log('cumulus-id: all checks passed');
