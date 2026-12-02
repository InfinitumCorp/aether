// HRVST usage hook for ÆTHER MIL Web: runs the official collector (web/app/hrvst-usage.js) against a
// fake HRVST server and checks what ÆTHER would send.
// Run: node web/test/usage.test.mjs
import fs from 'node:fs';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { usageEndpoint, createUsage, cumulusToken } from '../app/usage.js';

// ---- the endpoint config hook -----------------------------------------------------------------
assert.equal(usageEndpoint(''), null, 'empty endpoint: idle');
assert.equal(usageEndpoint(undefined), null);
assert.equal(usageEndpoint('http://hrvst.test/v1/usage'), null, 'plain http is refused');
assert.equal(usageEndpoint('https://hrvst.test/v1/captures'), null, 'must end in /v1/usage');
assert.equal(usageEndpoint('https://u:p@hrvst.test/v1/usage'), null, 'no credentials in the URL');
assert.equal(usageEndpoint('https://hrvst.test/v1/usage?x=1'), null, 'no query');
assert.equal(usageEndpoint('not a url'), null);
assert.equal(usageEndpoint(' https://hrvst.test/v1/usage/ '), 'https://hrvst.test/v1/usage');
assert.equal(usageEndpoint('https://hrvst.test/api/v1/usage'), 'https://hrvst.test/api/v1/usage');

// ---- the official collector in a fake browser ------------------------------------------------
function browser() {
  const calls = [];
  const listeners = {};
  const on = (type, fn) => { (listeners[type] ||= []).push(fn); };
  const timers = [];
  const window = {
    addEventListener: on,
    fetch: async (url, init) => {
      calls.push({ url, auth: init.headers.authorization, body: JSON.parse(init.body), credentials: init.credentials });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
  };
  const document = { addEventListener: on, visibilityState: 'visible' };
  const ctx = vm.createContext({
    window, document, fetch: window.fetch, Date, JSON, Error, Promise, Number, String, Object,
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    clearTimeout: () => {},
  });
  vm.runInContext(fs.readFileSync(new URL('../app/hrvst-usage.js', import.meta.url), 'utf8'), ctx);
  const runTimers = () => { while (timers.length) timers.shift()(); };
  const fire = (type) => (listeners[type] || []).forEach((fn) => fn());
  return { HRVSTUsage: window.HRVSTUsage, calls, runTimers, fire, document };
}
const settle = () => new Promise((r) => setTimeout(r, 0));

// Unset endpoint: no collector is started at all and nothing is sent.
{
  const b = browser();
  let started = false;
  const u = createUsage({ endpoint: '', collector: { init: () => { started = true; } }, token: () => 'tok' });
  u.track('app.open', { platform: 'web' });
  assert.equal(started, false);
  assert.equal(u.isEnabled(), false);
  assert.equal(await u.enable(), false);
  assert.equal(b.calls.length, 0);
}

// No Cumulus ID token: events wait, nothing is sent.
{
  const b = browser();
  const u = createUsage({ endpoint: 'https://hrvst.test/v1/usage', collector: b.HRVSTUsage, token: () => null });
  u.track('app.open', { platform: 'web' });
  b.runTimers();
  await settle();
  assert.equal(b.calls.length, 0, 'signed out: nothing leaves the browser');
}

// Signed in: the collection record is created, then ÆTHER's actions go to /events as app "aether".
{
  const b = browser();
  let token = null;
  const u = createUsage({ endpoint: 'https://hrvst.test/v1/usage/', collector: b.HRVSTUsage, token: () => token });
  u.track('app.open', { platform: 'web' });
  token = 'cid-token';
  b.fire('cumulus-id'); // a sign-in announces the token; enable() runs with no UI
  await settle();
  u.track('connect', { ok: true, burner: true });
  u.track('msg.send', { kind: 'text', reply: false, name: 'Field-Desk', peer_id: 'ab12', addr: '10.0.0.1:7337', lat: 55.7 });
  u.track('Bad Name!');
  b.runTimers();
  await settle();

  const consents = b.calls.filter((c) => c.url === 'https://hrvst.test/v1/usage/consents');
  const events = b.calls.filter((c) => c.url === 'https://hrvst.test/v1/usage/events');
  assert.ok(consents.length >= 1, 'collection record created on launch');
  assert.deepEqual(consents[0].body, { app: 'aether' });
  assert.ok(b.calls.every((c) => c.auth === 'Bearer cid-token' && c.credentials === 'omit'));
  assert.equal(b.calls.some((c) => /package|cohorts/.test(c.url)), false, 'never packages or sells');

  const sent = events.flatMap((c) => { assert.equal(c.body.app, 'aether'); return c.body.events; });
  assert.deepEqual(sent.map((e) => e.name), ['app.open', 'connect', 'msg.send'], 'malformed names are dropped');
  assert.deepEqual(sent[0].props, { platform: 'web' });
  assert.deepEqual(sent[1].props, { ok: true, burner: true });
  assert.deepEqual(sent[2].props, { kind: 'text', reply: false }, 'identity and location keys are dropped');
}

// The default token source reads window.CumulusID.token() and tolerates its absence.
assert.equal(cumulusToken(), null);
globalThis.CumulusID = { token: () => 'abc' };
assert.equal(cumulusToken(), 'abc');
globalThis.CumulusID = { token: () => { throw new Error('x'); } };
assert.equal(cumulusToken(), null);
delete globalThis.CumulusID;

// The page hook: the collector is loaded before app.js, and the endpoint ships empty (idle).
const html = fs.readFileSync(new URL('../app/index.html', import.meta.url), 'utf8');
assert.match(html, /<meta name="hrvst-usage-endpoint" content="">/);
assert.ok(html.indexOf('src="hrvst-usage.js"') < html.indexOf('src="app.js"'));

console.log('usage: all checks passed');
