// Accessibility checks for the ÆTHER MIL web shell (static markup, no browser needed).
// Every button needs an accessible name, every text field needs a label, and every
// form control must be reachable by keyboard (no positive tabindex).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, 'index.html'), 'utf8');

const buttons = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)];

test('every button has an accessible name (text, aria-label or title)', () => {
  assert.ok(buttons.length > 0, 'expected buttons in the markup');
  for (const [whole, attrs, inner] of buttons) {
    const text = inner.replace(/<[^>]+>/g, '').trim();
    const named = text || /aria-label="[^"]+"/.test(attrs) || /title="[^"]+"/.test(attrs);
    assert.ok(named, `unnamed button: ${whole.slice(0, 120)}`);
  }
});

test('no positive tabindex (it would break keyboard order)', () => {
  assert.doesNotMatch(html, /tabindex="[1-9]\d*"/);
});

test('every text input has a visible label or an aria-label', () => {
  const inputs = [...html.matchAll(/<input\b([^>]*)>/g)].map((m) => m[1])
    .filter((a) => !/type="(hidden|checkbox|radio|submit|button)"/.test(a));
  for (const attrs of inputs) {
    const id = attrs.match(/\bid="([^"]+)"/)?.[1];
    const labelled = /aria-label="[^"]+"/.test(attrs)
      || (id && html.includes(`for="${id}"`))
;
    // A control wrapped in <label> (label text may contain nested tags) counts as labelled.
    const at = id ? html.indexOf(`id="${id}"`) : -1;
    const open = at >= 0 ? html.lastIndexOf("<label", at) : -1;
    const close = at >= 0 ? html.indexOf("</label>", open) : -1;
    const insideLabel = open >= 0 && close > at;
    assert.ok(labelled || insideLabel, `unlabelled input: ${attrs.trim()}`);
  }
});

test('the skip link targets the main landmark', () => {
  assert.match(html, /<a class="skip-link" href="#main">/);
  assert.match(html, /<main id="main"/);
});
