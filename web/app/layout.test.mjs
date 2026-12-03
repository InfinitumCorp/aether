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

test('Connect is disabled while dialling and re-enabled when the attempt ends', () => {
  assert.match(html, /<button class="btn-primary" id="c-submit" type="submit">Connect \+<\/button>/);
  const handler = js.slice(js.indexOf("$('f-connect').addEventListener"));
  assert.match(handler, /submit\.disabled = true;[\s\S]*await dial\(/);
  assert.match(handler, /finally \{\s*submit\.disabled = false;/);
});
