# ÆTHER MIL™ — Release notes

## Unreleased (feat/aether-ui-fabric-style, 3 Dec 2026)

### Layout and navigation
- Android: the top text-tab row is replaced by a bottom navigation bar. It groups the six existing
  areas (Talk, Maps, Field, eidetic, Numbers, Settings). No area was removed or merged; chat and other
  sub-screens still open from inside those areas.
- Web: on phones the Home / Connect / Diagnostics navigation is a fixed bottom tab bar with
  `aria-pressed` state. The same three views are used.

### Accessibility (web)
- `web/app/a11y.test.mjs` checks the shell markup: every button has an accessible name, every text field is
  labelled (wrapped or `for=`), no positive `tabindex`, and the skip link targets `<main id="main">`. No UI change.

### Keyboard shortcuts
- Web: Escape closes an open conversation and returns to Home.
- Web: Alt+H, Alt+C and Alt+D open Home, Connect and Diagnostics. They use the same enrol gate and view
  reset as the bottom buttons, and the buttons show the shortcut in their tooltip. Covered by
  `web/app/layout.test.mjs` (31 of 31 web tests pass).

### Security and dependencies
- Bridge (`web/bridge`): `ws` moved from 8.21.0 to 8.23.1, which fixes GHSA-37g9-w4hg-h9qr
  (memory exhaustion via unbounded automatic pong responses). `npm audit --omit=dev` reports 0.
- Android release builds are signed from environment variables (`AETHER_RELEASE_KEYSTORE`,
  `AETHER_RELEASE_STORE_PASSWORD`, `AETHER_RELEASE_KEY_ALIAS`, `AETHER_RELEASE_KEY_PASSWORD`).
  No keystore or password is in git. Without the variables, release builds still use the debug key
  and must not be shipped to a store.

### CI
- Linux jobs run on `${{ vars.CI_RUNNER || 'ubuntu-latest' }}` (standing CI rule; no spending limits).
- Test workflows cancel superseded runs (`concurrency`).
- New `test-android` workflow: Robolectric unit tests (including `FabricNavTest`) and a debug build.

### Known limits
- Android unit tests need `androidx.test` artifacts from Google Maven. They could not be downloaded on
  the build PC (TLS error), so `FabricNavTest` has not been run locally. CI runs it.
- Rust core tests (`cargo test`) cannot link on the local `x86_64-pc-windows-gnu` toolchain (no
  `dlltool`). They run on ubuntu in `test-foundation` and `test-tak`.

## Not yet in this release
- Store listings, store accounts, upload keystore and privacy policy: need William.
- Merge and deploy: William only.
