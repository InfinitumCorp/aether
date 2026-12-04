# ÆTHER MIL™ — Progress

Branch `feat/aether-ui-fabric-style`. Layout and structure work only: every existing ÆTHER feature,
screen, setting and behaviour is kept. No backend contract (`core/`, `supabase/`) changes.

## Session log (3 Dec 2026, Europe/Moscow)

- **Bottom navigation (Android).** The top text-tab row was replaced with a bottom `NavigationBar`
  (`FabricBottomBar` in `android/app/src/main/java/com/infinitum/aether/ui/Screens.kt`). It groups the same
  six existing destinations: Talk, Maps, Field, eidetic, Numbers, Settings. Chat and other sub-screens open
  from inside those areas, as before.
- **UI tests (Android).** `FabricNavTest` (Robolectric + Compose test rule) checks that all six destinations
  are present, that every tab opens its destination, and that the current tab is marked selected.
  Test dependencies: `ui-test-junit4`, `robolectric`, `ui-test-manifest` (debug only).

## Feature checklist (must stay reachable and working)

| Area | Where | Status |
|---|---|---|
| Cumulus ID sign-in (required, no Cognito) | `android/.../cid/` | unchanged; `CumulusIdTest`, `IdTokenVerifierTest`, `LogCidStoreTest` |
| Talk (chats, inbound filtering) | `ui/Screens.kt` Home / Chat | unchanged layout behind bottom bar |
| Maps | `ui/MapsScreen.kt` | reachable from `tab_maps` |
| Field | `ui/FieldScreen.kt` | reachable from `tab_field` |
| eidetic | `ui/EideticScreen.kt` | reachable from `tab_eidetic` |
| Numbers (burner numbers) | `ui/Screens.kt` Numbers | reachable from `tab_numbers` |
| Settings (safety number / lock, mesh-link status, remote revoke) | `ui/Screens.kt` Settings | reachable from `tab_settings` |
| Web client (WASM core, bridge) | `web/app/` | unchanged; `inbound-kind.test.mjs` |


## Ship checklist (updated 3 Dec 2026, 12-hour build)

Release notes: see `RELEASE-NOTES.md`.

**Verified on this PC (3 Dec 2026)**
- [x] Android main code compiles (`:app:compileDebugKotlin`), with the bottom bar and the env-based release signing.
- [x] Gradle configuration with the new signing block works (`:app:tasks --all`).
- [x] Web layout and inbound-kind tests pass (`node --test web/app/*.test.mjs`).
- [x] Bridge: `ws` 8.23.1; `npm audit --omit=dev` reports 0 vulnerabilities; `bridge.mjs` parses.
- [x] No keystores, `.env` files or key material tracked in git (`git ls-files` and a pattern scan).
- [x] Standing CI rule applied: Linux jobs use `vars.CI_RUNNER || 'ubuntu-latest'`.

**Not verified here (environment limits)**
- [x] `FabricNavTest` runs locally and passes 3/3 (fixed with `testOptions.unitTests.isIncludeAndroidResources`, commit 54967aa). Full local `:app:testDebugUnitTest`: 31 tests, the 28 others already passing.
- [ ] Rust core `cargo test`: the local GNU toolchain has no `dlltool`. `test-foundation` and `test-tak` run it on ubuntu.
- [ ] Android lint and release bundle (`assembleRelease`), which also needs the cross-compiled Rust core.

**Feature checklist for the layout pass**
- [x] Talk, Maps, Field, eidetic, Numbers, Settings are all reachable from the bottom bar (`FabricNavTest` asserts the six tabs).
- [ ] Per-screen walkthrough on a device or emulator: NOT done (no device attached in this session). The web layout is covered by `layout.test.mjs` only.

**Needs William (see `_WILLIAM-6H-QUEUE.md`)**
- [ ] Set repo secrets/variables for release signing (`AETHER_RELEASE_*`) once an upload keystore exists. Never commit it.
- [ ] Decide on the auto-deploy cron (every 30 min on main) against the CI-minutes rule.
- [ ] Merge of this branch and any deploy. Nothing here is merged or deployed by the build.

## Session log addendum (3 Dec 2026, 08:xx MSK)

- **Settings order (Android).** Settings now reads in this order: 1 Security architecture, 2 Device certificate,
  3 Geo routing, 4 Self-test. Only the order changed; every section and check is still present.

## Verification log (3 Dec 2026, later pass)

- [x] `:app:compileDebugKotlin` succeeds on this branch (`BUILD SUCCESSFUL`, Gradle run with `--console=plain`).
- [x] `node --test web/app/*.test.mjs` passes: 5 of 5 (inbound-kind and layout checks).
- [ ] `:app:testDebugUnitTest` still cannot run here. `compileDebugUnitTestKotlin` fails while downloading
      `androidx.test.ext:junit:1.1.5` and `androidx.test:annotation:1.0.1` from Google Maven (`gvt1.com`).
      Same network limit as before, so `FabricNavTest` and the existing unit tests are unverified locally.
      Queued for William in `_WILLIAM-6H-QUEUE.md`.

## Session log addendum (3 Dec 2026, later pass): Talk first

- **Talk list first (Android).** The Talk home now shows the conversations list (section 1) above nearby nodes
  (section 2), as a messenger does. Same items and same empty hints; only the order changed.
  `:app:compileDebugKotlin` passes on this change (`gradlew --offline`, exit 0).

## Session log addendum (3 Dec 2026, 09:xx MSK onward): empty states and wiring tests

- **Talk empty state (Android).** When there are no conversations, the Talk list still shows the same hint, and now
  also a `Connect +` button (tag `talk_empty_connect`) that opens the same Connect dialog as the top bar. Web already
  had this button (`convos-connect`), so the two clients match.
- **Web wiring tests.** `web/app/wiring.test.mjs` (17 checks) fails if the script looks up an element id that the
  markup does not define, if a `data-nav` target has no view, or if any checklist feature (enrollment, Connect,
  Talk, verify, drop key, device certificate, geo routing, self-test, wipe, footer) is missing from the page.
  `node --test web/app/*.test.mjs`: 30 of 30 pass.
- **Not covered by a test yet:** the Android Talk empty-state button needs a device or emulator walkthrough.
  `FabricNavTest` covers the bottom bar only.

## Security note (GitHub, 3 Dec 2026)

- Pushing the branch, GitHub reported 6 Dependabot alerts on the default branch (2 critical, 2 high, 2 moderate).
  Not yet triaged in this session. Dependency upgrades that are not breaking are the next security item;
  they need the Android/Gradle toolchain to verify, so they are listed below as open.

## Session log addendum (3 Dec 2026, web Connect pass)

- **Connect is single-flight (web).** The Connect button is disabled and marked `aria-busy` while the node is
  being dialled, and re-enabled in `finally`, so a second press cannot open a parallel session. Covered by
  `layout.test.mjs` ("Connect is disabled while dialling"). All 6 web tests pass: `node --test web/app/*.test.mjs`.

## Security note: open zip advisories (Dependabot 3–8)

- Six open alerts (2 critical, 2 high, 2 medium) on the `zip` crate, pinned at `2.3.0` in `core/Cargo.lock` and
  `web/wasm/Cargo.lock`. First patched versions are 9.0.0 (high/medium) and 9.0.5 (critical).
- `core/Cargo.toml` pins `zip = "=2.3.0"` and `core/src/tak.rs` uses it. `core/` belongs to the MIL backend loop
  (`feat/aether-mil-backend-12h`), so this branch does not change it. The fix is a `core/` change: bump the pin to
  9.x, fix the API changes in `tak.rs`, and regenerate both lockfiles. Not done here; queued for William.

## Session log addendum (3 Dec 2026, web Talk list pass)

- **Talk list rows (web).** Each conversation row now opens with a square initial mark, then the name and last
  message on one line (ellipsis, no wrap), then the verified/state label. Same items, same click-to-open, same
  empty hint (`convos-empty`).
- **Tests.** `node --test web/app/*.test.mjs` passes 7 of 7, including the new Talk row layout check.
- **Android.** `:app:compileDebugKotlin` passes offline (`gradlew --offline`, exit 0) with no Kotlin change in
  this pass. Unit tests still cannot run here (Google Maven download limit, see the verification log above).

## Session log addendum (3 Dec 2026, web empty-state pass)

- **Talk empty state (web).** When there are no conversations, the Home view shows the hint and a `Connect +`
  button (`#convos-connect`, `data-nav="connect"`) that opens the Connect view. Same hint text; the list
  renderer still toggles it. Covered by `layout.test.mjs` ("Talk empty state ..."). `node --test web/app/*.test.mjs`: 8 of 8.
- **Feature checklist unchanged.** No screen, setting or security behaviour was removed or moved in this pass.
- **Still open for ship:** Android unit tests and `assembleRelease` (environment limit, see above); per-screen device
  walkthrough; Dependabot `zip` fix (needs a `core/` change, owned by the MIL backend loop).

## Session log addendum (3 Dec 2026, web error-state pass)

- **Inline errors (web).** The six `alert()` dialogs in the web client (Drop key, Talk key-drop link, send,
  safety-number check, reconnect and Drop failures) now show in one inline status line at the top of the
  main area (`#app-status`, `role="status"`). Each view change clears it. Same messages, nothing removed.
- **Tests.** `node --test web/app/*.test.mjs` passes 9 of 9, including `errors show in one inline status line`.
- **Feature checklist unchanged.** No screen, setting or security behaviour was removed or moved.
- **Still open for ship:** Android unit tests and `assembleRelease` (environment limit, see above); per-screen
  device walkthrough; Dependabot `zip` fix (`core/`, owned by the MIL backend loop).

## Dependabot triage (3 Dec 2026, 09:09 MSK)

Open alerts on `InfinitumCorp/aether` (all six are the Rust `zip` crate):

| Alert | Severity | Manifest | First patched |
|---|---|---|---|
| #3 | critical | `core/Cargo.lock` | 9.0.5 |
| #6 | critical | `web/wasm/Cargo.lock` | 9.0.5 |
| #4 | high | `core/Cargo.lock` | 9.0.0 |
| #7 | high | `web/wasm/Cargo.lock` | 9.0.0 |
| #5 | medium | `core/Cargo.lock` | 9.0.0 |
| #8 | medium | `web/wasm/Cargo.lock` | 9.0.0 |

- The `web/wasm` lock only gets `zip` through the path dependency `aether-core`, and `core/Cargo.toml` pins
  `zip = "=2.3.0"`. The fix therefore has to be made in `core/`, which belongs to the MIL backend loop
  (`feat/aether-mil-backend-12h`). This branch does not change `core/`, so the alerts stay open here.
- Action for the backend loop: bump `zip` in `core/Cargo.toml` to 9.0.5 (or a later 9.x), regenerate both
  lockfiles, and run the core and wasm tests. Listed in `_WILLIAM-6H-QUEUE.md`.
- `web/bridge`: `npm audit --omit=dev` reports 0 vulnerabilities (checked again 3 Dec 2026).

## Verification log (3 Dec 2026, nav test pass)

- [x] `:app:testDebugUnitTest --tests FabricNavTest`: 3 tests, 0 failures.
- [ ] Per-screen walkthrough on device or emulator still not done.

## Session addendum (3 Dec 2026, baseline check)

- Baseline re-verified on this PC before further layout work: `./gradlew :app:testDebugUnitTest` passes
  (BUILD SUCCESSFUL, 2m 50s). `node --test web/app/*.test.mjs` passes 30/30. `web/bridge/bridge.mjs` parses.
- No feature, screen, setting or backend contract was changed in this addendum.
- Still open for ship: per-screen device walkthrough, Android lint and release bundle, Rust core `cargo test`
  (run by CI on ubuntu), and the layout changes listed in the feature checklist above.

## Session addendum (3 Dec 2026, layout pass check)

- **Web tests re-run:** `node --test web/app/*.test.mjs` passes 30 of 30 on this branch. No feature, screen,
  setting or backend contract was changed in this pass.
- **Stub sweep (shipped paths):** a search of `android/app/src` and `web/app` for TODO, FIXME, placeholder and
  not-implemented markers found no stubs. The only matches were numeric `toDouble` calls.
- **Still open for ship:** Android layout changes on the feature checklist, the per-screen device walkthrough
  (no device attached), Android unit tests and `assembleRelease` (environment limits), and the Dependabot `zip`
  fix in `core/` (MIL backend loop).

## Session addendum (3 Dec 2026, device walkthrough and Maps crash fix)

- **Device walkthrough (TECNO KM4, Android 15, real device).** Debug build installed and walked through all six
  bottom tabs: Talk, Maps, Field, eidetic, Numbers, Settings. Each tab opens its existing screen; no feature was
  removed or moved.
- **Crash fixed (Maps).** Opening Maps crashed the app with `IllegalArgumentException: maxWidth must be >= than
  minWidth` in `MapsView.kt` `drawGraticule`: `drawText(textMeasurer, ...)` built a text constraint from the canvas
  size. All map and elevation labels now go through `measuredText` (`MapsView.kt`): it measures to a layout and draws
  that layout, and draws nothing on an empty canvas. Same labels, same positions.
- **Status-bar overlap fixed (all tabs).** The shell uses `contentWindowInsets = 0`, so Maps, Field, eidetic and the
  other non-header screens drew under the clock and signal icons. The shell now pads its content with
  `statusBarsPadding()` (`Screens.kt`), and the duplicate padding in `BrandBar` was removed. Layout of the header
  screens is unchanged.
- **Verified after the fix:** `:app:assembleDebug` passes; `:app:testDebugUnitTest` passes 31 of 31
  (CumulusIdTest 15, IdTokenVerifierTest 9, LogCidStoreTest 4, FabricNavTest 3); device screenshots show all six tabs
  below the status bar.
- **Not verified:** Android lint, `assembleRelease`, and the walkthrough of in-screen actions (chat, Connect dialog,
  map layers, field capture). Those need a later pass.
- **Seen on the device, not changed here (for William):** the Numbers tab shows a `PROVISION (TEST)` list with
  Monthly and Yearly buttons. Needs a decision before a store build (see `_WILLIAM-6H-QUEUE.md`).

## Session addendum (3 Dec 2026, empty chat state)

- **Chat empty state (Android).** An empty conversation now shows a hint in the message list (`chat_empty`):
  "No messages yet. Send an encrypted message below." when the peer is online, otherwise a line that says messages
  can be sent when the peer is online. No new actions; the send box is unchanged.
- **Verified:** `:app:compileDebugKotlin` and `:app:testDebugUnitTest` pass (BUILD SUCCESSFUL, unit tests incl.
  FabricNavTest); `node --test web/app/*.test.mjs` passes 30 of 30.

## Session addendum (3 Dec 2026, baseline re-verification)

- **Web tests:** `node --test web/app/*.test.mjs` passes 30 of 30 on this branch.
- **Android:** `./gradlew --offline -q :app:compileDebugKotlin` exits 0 on this branch (no Kotlin errors).
- **No UI, feature, or backend change in this pass.** Remaining layout-pass items are unchanged: per-screen
  in-app walkthrough, Android lint and `assembleRelease`, and the Rust core test on ubuntu CI.

## Session addendum (3 Dec 2026, 20:36 MSK check, short window)

- **Scope this pass:** documentation and baseline only. No Android or web UI code was changed, because the
  remaining window before the 21:06 MSK mark was too short to build, test and device-check a layout change safely.
- **Web tests:** `node --test *.test.mjs` in `web/app` passes 30 of 30 on this branch.
- **Branch tracking:** this branch's upstream is `origin/main`. Push with an explicit refspec
  (`git push origin HEAD:feat/aether-ui-fabric-style`) so nothing reaches `main`.
- **Still open for ship (layout pass):** the per-screen walkthrough of the feature checklist on a device, the
  Talk / Settings / Numbers grouping changes, Android lint and `assembleRelease`, and the Rust core `cargo test`
  on CI. No feature, screen, setting or backend contract was removed or moved in this pass.

## Session addendum (4 Dec 2026, 8-hour build: keyboard shortcuts)

- **Feature (web):** Alt+H, Alt+C and Alt+D open Home, Connect and Diagnostics. They go through the same enrol
  gate and view reset as the bottom buttons. Buttons carry `aria-keyshortcuts` and a title with the shortcut.
- **Verified:** `node --test *.test.mjs` in `web/app` passes 31 of 31, including the new shortcut wiring test.
- **Not verified:** Android build and tests from this PC (Google Maven TLS failure, see `_WILLIAM-6H-QUEUE.md`).
- **Ship checklist still open:** Android lint and `assembleRelease`, device walkthrough of in-screen actions, and
  the Rust core `cargo test` on CI. No feature, screen, setting or backend contract was removed or moved.
- **Repo note:** GitHub reports 6 Dependabot alerts on the default branch (2 critical, 2 high, 2 moderate). Not
  changed here; `core/` belongs to the MIL backend loop.

## Session addendum (4 Dec 2026, accessibility checks)

- **Accessibility tests (web).** `web/app/a11y.test.mjs` (4 checks, static markup): every button has an accessible
  name, every text input has a label (wrapped or `for=`), no positive `tabindex`, and the skip link targets `<main id="main">`.
  All four pass on the current markup, so no UI was changed.
- **Verified:** `node --test *.test.mjs` in `web/app` passes 35 of 35.
- **Not verified:** Android build and tests from this PC (see `_WILLIAM-6H-QUEUE.md`); device walkthrough of in-screen actions.
- **Feature checklist unchanged.** No screen, setting or backend contract was removed or moved.

## Session addendum (4 Dec 2026, Escape to Home)

- **Feature (web):** Escape closes an open conversation and returns to Home, through the same `show('home')` path as the
  Home button. It does nothing when no chat is open. Test: `layout.test.mjs` (36 of 36 pass).
- **Not changed:** no screen, setting, feature or backend contract was removed or moved. Android build and device walkthrough
  remain open (see `_WILLIAM-6H-QUEUE.md`).

## Session addendum (4 Dec 2026, 22:17 MSK check, verification pass)

- **Scope this pass:** verification and documentation only. No Android or web code, screen, setting, feature or backend
  contract was changed. The 21:06 MSK build window had already closed when this pass ran.
- **Web tests:** `node --test *.test.mjs` in `web/app` passes 36 of 36 on this branch.
- **Still open for ship:** Android build, unit tests and lint from this PC (Google Maven TLS failure, see
  `_WILLIAM-6H-QUEUE.md`); `assembleRelease`; device walkthrough of in-screen actions; Rust core `cargo test` on CI;
  Dependabot alerts on the default branch (`core/` belongs to the MIL backend loop).
- **Ship checklist for William:** merge and deploy decisions only. Nothing was merged, deployed or force-pushed.
