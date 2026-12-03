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

## Ship checklist

**Verified in this session**
- [x] Android main code compiles with the bottom bar (`:app:compileDebugKotlin`, 3 Dec 2026)
- [ ] `FabricNavTest` passes under `./gradlew :app:testDebugUnitTest`: NOT VERIFIED locally. Gradle cannot download `androidx.test` artifacts on this PC (TLS `bad_record_mac`); CI or another machine must run it.
- [x] Web `layout.test.mjs` and `inbound-kind.test.mjs` pass (`node --test`)

**Still open**
- [ ] Full Android unit test run and `lint` on a clean checkout
- [ ] Web tests: `node --test web/app/inbound-kind.test.mjs`
- [ ] Web layout pass against the same six-area structure
- [ ] Release bundle and CI on the branch

**Needs William (see `C:\Users\1\Documents\GitHub\_WILLIAM-6H-QUEUE.md`)**
- Merge of this branch and any deploy. Nothing here is merged or deployed by the build.
