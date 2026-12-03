// Wiring checks for the ÆTHER MIL web client. Every control the script looks up must exist in the
// markup, and every feature listed in the checklist below must still be reachable from the page.
// These tests guard against a layout change silently dropping an existing ÆTHER feature.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, 'index.html'), 'utf8');
const js = readFileSync(join(here, 'app.js'), 'utf8');

const idsInMarkup = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const idsInScript = new Set([...js.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));

test('every element the script looks up by id exists in the markup', () => {
  const missing = [...idsInScript].filter((id) => !idsInMarkup.has(id));
  assert.deepEqual(missing, [], `script uses ids that are not in index.html: ${missing.join(', ')}`);
});

test('every data-nav target in the markup names a view that exists', () => {
  const targets = new Set([...html.matchAll(/data-nav="([a-z]+)"/g)].map((m) => m[1]));
  for (const t of targets) {
    assert.ok(idsInMarkup.has(`v-${t}`), `data-nav="${t}" has no section id="v-${t}"`);
  }
});

// Feature checklist from docs/PROGRESS.md. Each entry is a control or area that must stay on the page.
const FEATURES = [
  ['Operator enrollment (call sign)', 'f-enroll', 'enroll-name'],
  ['Connect to a node by address', 'f-connect', 'c-addr'],
  ['Burner number on connect', 'f-connect', 'c-number'],
  ['Local bridge address', 'f-connect', 'c-bridge'],
  ['Talk conversation list', 'convos', 'convos-empty'],
  ['Conversation header actions', 'chat-head', 'chat-drop'],
  ['Verify (safety number)', 'chat-verify-box', 'chat-mark'],
  ['Reconnect a conversation', 'chat-head', 'chat-reconnect'],
  ['Send an encrypted message', 'f-send', 'send-text'],
  ['Drop key dialog', 'dlg-drop', 'drop-code'],
  ['Drop key codename shuffle', 'dlg-drop', 'drop-shuffle'],
  ['Device certificate', 'certs', 'cert-mine'],
  ['Trusted CA keys', 'certs', 'cert-cas'],
  ['Require a certificate from peers', 'certs', 'cert-require'],
  ['Geo routing annotation', 'geo', 'geo-routing'],
  ['Self-test list', 'diag', 'v-about'],
  ['Wipe identity and messages', 'wipe', 'wipe'],
  ['Core version footer', 'app-footer', 'core-ver'],
];

for (const [name, a, b] of FEATURES) {
  test(`feature stays on the page: ${name}`, () => {
    const isContainer = idsInMarkup.has(a) || new RegExp(`class="[^"]*\\b${a}\\b`).test(html);
    assert.ok(isContainer, `missing container "${a}"`);
    assert.ok(idsInMarkup.has(b), `missing control id="${b}"`);
  });
}

test('the bottom navigation reaches Home, Connect and Diagnostics', () => {
  const nav = html.match(/<nav class="app-nav"[\s\S]*?<\/nav>/)[0];
  assert.match(nav, /data-nav="home"/);
  assert.match(nav, /data-nav="connect"/);
  assert.match(nav, /data-nav="about"/);
});
