// Layout checks for the ÆTHER MIL web shell. Every navigation target must open a real view,
// the phone tab bar must stay fixed at the bottom, and no existing area may disappear.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, 'index.html'), 'utf8');
const css = readFileSync(join(here, 'app-shell.css'), 'utf8');
const js = readFileSync(join(here, 'app.js'), 'utf8');

const navTargets = [...html.matchAll(/<nav class="app-nav"[\s\S]*?<\/nav>/g)][0][0]
  .matchAll(/data-nav="([a-z]+)"/g);
const targets = [...navTargets].map((m) => m[1]);

test('bottom navigation keeps Home, Connect and Diagnostics', () => {
  assert.deepEqual(targets, ['home', 'connect', 'about']);
});

test('every navigation target has a matching view section', () => {
  for (const t of targets) {
    assert.match(html, new RegExp(`<section id="v-${t === 'about' ? 'about' : t}" class="view"`), `missing view for ${t}`);
  }
});

test('phone layout pins the tab bar to the bottom and reserves room for it', () => {
  const media = css.slice(css.indexOf('@media (max-width: 720px)'));
  assert.match(media, /\.app-nav \{[^}]*position: fixed/s);
  assert.match(media, /\.app-nav \{[^}]*bottom: 0/s);
  assert.match(media, /\.app-main \{[^}]*padding-bottom: 104px/s);
});

test('the active tab is marked for assistive tech on every view change', () => {
  assert.match(js, /\.app-nav \[data-nav\]'\)\.forEach\(\(b\) => b\.setAttribute\('aria-pressed'/);
});

test('Talk list rows keep the square initial mark, name, last message and state in one row', () => {
  assert.match(js, /b\.querySelector\('\.mark'\)\.textContent = \(c\.name \|\| '\?'\)\.trim\(\)\.charAt\(0\)\.toUpperCase\(\)/);
  assert.match(js, /class="mark" aria-hidden="true"[\s\S]*class="row-body"[\s\S]*class="meta state"/);
  assert.match(readFileSync(join(here, 'style.css'), 'utf8'), /\.rows \.mark \{[^}]*width: 40px/s);
  // The list still opens the conversation and the empty hint is still wired.
  assert.match(js, /b\.addEventListener\('click', \(\) => openChat\(k\)\)/);
  assert.match(html, /id="convos-empty"/);
});

test('Connect is disabled while dialling and re-enabled when the attempt ends', () => {
  assert.match(html, /<button class="btn-primary" id="c-submit" type="submit">Connect \+<\/button>/);
  const handler = js.slice(js.indexOf("$('f-connect').addEventListener"));
  assert.match(handler, /submit\.disabled = true;[\s\S]*await dial\(/);
  assert.match(handler, /finally \{\s*submit\.disabled = false;/);
});

test('errors show in one inline status line, not blocking alert() dialogs', () => {
  assert.doesNotMatch(js, /\balert\(/);
  assert.match(html, /<p id="app-status" class="status" role="status" hidden><\/p>/);
  assert.match(js, /function notify\(msg\) \{/);
  // Every view change clears the line, so a stale error never survives navigation.
  const showFn = js.slice(js.indexOf('function show(v)'), js.indexOf('// One inline status line'));
  assert.match(showFn, /notify\(''\);/);
  assert.match(readFileSync(join(here, 'style.css'), 'utf8'), /\.status\[hidden\] \{ display: none; \}/);
});

test('Talk empty state keeps its hint and offers a button that opens Connect', () => {
  const empty = html.slice(html.indexOf('id="convos-empty"'), html.indexOf('</div>', html.indexOf('id="convos-empty"')));
  assert.match(empty, /class="hint">No conversations yet/);
  assert.match(html, /<button class="btn-secondary" id="convos-connect" type="button" data-nav="connect">Connect \+<\/button>/);
  // The empty state is toggled by the list renderer, and hidden is honoured by the stylesheet.
  assert.match(js, /\$\('convos-empty'\)\.hidden = keys\.length > 0;/);
  assert.match(readFileSync(join(here, 'style.css'), 'utf8'), /\.empty-state\[hidden\] \{ display: none; \}/);
});

test('Alt+H, Alt+C and Alt+D open Home, Connect and Diagnostics through the same gate as the buttons', () => {
  assert.match(html, /data-nav="home" aria-keyshortcuts="Alt\+H"/);
  assert.match(html, /data-nav="connect" aria-keyshortcuts="Alt\+C"/);
  assert.match(html, /data-nav="about" aria-keyshortcuts="Alt\+D"/);
  assert.match(js, /const NAV_SHORTCUTS = \{ h: 'home', c: 'connect', d: 'about' \};/);
  const handler = js.slice(js.indexOf('NAV_SHORTCUTS = {'), js.indexOf('NAV_SHORTCUTS = {') + 500);
  assert.match(handler, /if \(!e\.altKey \|\| e\.ctrlKey \|\| e\.metaKey\) return;/);
  assert.match(handler, /if \(!me\) return show\('enroll'\);/);
});

test('Escape closes an open conversation and returns to Home', () => {
  const start = js.indexOf("e.key !== 'Escape'");
  assert.ok(start > 0, 'Escape handler missing');
  const handler = js.slice(start, start + 260);
  assert.match(handler, /^e\.key !== 'Escape' \|\| !current \|\| !me\) return;/);
  assert.match(handler, /current = null;\s*show\('home'\);/);
});
