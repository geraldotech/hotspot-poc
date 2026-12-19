# Test Results — Galaxy Hotspot Manager v0.14

**Artifact:** `/GalaxyHotspotManager-POC-v0.14.apk` (`versionCode = 14`, `versionName = "0.14"`, `applicationId = com.aistudio.hotspotpoc.kxmpzq`)  
**APK Byte Size:** `20282373` bytes  
**APK SHA-256:** `ebc4c16415380ab01a0993ad73e13da9789ef27f4d5a6c6039ba69dd75b54a79`  
**Build & Test Command:** `node --check app/src/main/assets/web/app.js && ./gradlew :app:testDebugUnitTest :app:assembleDebug --console=plain` (offline Robolectric SDK 36; execution tier: `UNIT`)  
**Automated Result:** `78 / 78` passed (`0` failures, `0` errors, `0` skipped)  
**Physical Device Status:** No physical Samsung Galaxy S23 Ultra (`SM-S918B`) or ADB emulator is attached in this cloud environment. Real RF enforcement on `swlan0` (both **Cellular** and **Wi-Fi Sharing** modes), live `SemWifiManager` readback timing, Android 14 `AlarmManager` wakeups under One UI battery optimization, `TestNetworkManager` / `setPreferTestNetworks`, and Tailscale coexistence remain **`PENDING_ON_DEVICE_VALIDATION`**.

### Owner-Supervised Real-Device Acceptance Checklist (`PENDING_ON_DEVICE_VALIDATION`)
1. Cellular Hotspot: short scheduled pause `10:37 → 10:40`, verify pause at start and automatic unpause at end without touching an unrelated client.
2. Wi-Fi Sharing Hotspot: repeat manual pause/resume and scheduled resume; confirm honest `"Wi-Fi Sharing: no measurement available"` when counters are absent.
3. Offline reconnect: pause/schedule while disconnected, trigger `Allow reconnect` (`202 Accepted`), reconnect client, verify native release & `RESUME_CONFIRMED` event.
4. Contradiction check: confirm `"Still paused on Samsung"` + `Retry release` appears when desired access is `ALLOW` but native UI remains paused.
5. Schedule editor: verify `en-US` and `pt-BR` devices both render fixed 24-hour selectors and exact previews (`10:37 → 10:40 · 3 min`, `22:37 → 10:40 (+1 day) · 12 h 03 min`, `23:59 → 00:01 (+1 day) · 2 min`).
6. DNS & Domain Blocking: confirm `CONFIG_ONLY` displays `"Saved — not enforced"`, `"enabled"` rule counts, and `HOTSPOT_CLIENT_DNS` check stays unverified until observed on a client.

---

## 1. Automated Local JVM, Loopback HTTP & Robolectric Suite (`78 / 78` Passed — `UNIT`)

Executed offline against Robolectric SDK 36 with `0` failures, `0` errors, and `0` skipped tests. All tests below belong to execution tier `UNIT` (fake `ISoftApPrivilegedService` stubs for Shizuku Binder IPC and real local loopback TCP `ServerSocket`s):

| Test Suite | Tier | Tests | Passed | Failed | Skipped | Key Verified Coverage |
|---|---|---:|---:|---:|---:|---|
| `com.example.HotspotV014StabilizationTest` | `UNIT` | 8 | 8 | 0 | 0 | **v0.14 Stabilization:** (1) Schedule end durable resume across poll/alarm/concurrent triggers without touching default `ALLOW` Client B + `RESUME_HELD` under manual pause; (2) Legacy `offlineResumePending` -> `pendingNativeAction = "RESUME"` migration; (3) `VerificationMonitor` monotonic deadline backoff (`0, 500, 1000, 2000, 5000 ms`) with early stop; (4) `SamsungSemWifiTelemetry` embedded MAC mismatch rejection & strict pause property matching; (5) Schedule DELETE contradiction failure propagation (`409`, `schedule_saved=true`, `policy_action_failed=true`) & truthful `ALLOW + PAUSED_VERIFIED -> FAILED` status; (6) `ScheduleEvaluator` fixed 24-hour previews in `en-US` & `pt-BR` + web asset checks (no `type="time"`, no `"active of"`); (7) `TestTunDomainBackend` preflight guard & rollback journal kept pending on failure; (8) `DnsDomainController` & `POST /api/v1/dns/test` never mark client verified from presence alone (`409 CLIENT_DNS_UNVERIFIED`) |
| `com.example.HotspotV013ScheduleOfflineResumeTest` | `UNIT` | 7 | 7 | 0 | 0 | **v0.13 Schedules, Offline Resume, 3-Dimension State & Web Redesign:** (1) `VerificationMonitor` separation of `UNVERIFIED_DISCONNECTED`, `NATIVE_NOT_PAUSED` contradiction, offline resume, and confirmed online states; (2) Offline pause idempotency (never `409`), `POST /allow-reconnect` `202 Accepted`, `offlineResumePending` persistence across repository restart, and automatic reconnect reconciliation; (3) Independent `PauseReason` OR composition (`MANUAL_PAUSE` preserved after credit grant + `SCHEDULE`); (4) `ScheduleEvaluator` exact boundaries, cross-midnight start-day attribution, overlapping OR windows, temporary override, DST spring-forward, and validation (`EQUAL_START_END`, `INVALID_TIMEZONE`); (5) Authenticated `GET`/`PUT`/`DELETE /schedules` & `POST /schedules/override` + `schedule_precision`; (6) Compose UI offline `Allow Reconnect`, `Schedule` button, and Settings `Android 14 Schedule Timing` exact-alarm card; (7) Redesigned `assets/web/` controls (`Needs attention`, `#dns`, `--bg: #0b0e14`, `/schedules`, `/allow-reconnect`, `"Wi-Fi Sharing: no measurement available"`, `"Available: Unlimited"`) & absence of forbidden strings (`S23 Ultra`, `Não verificado`, `Not Verified`) |
| `com.example.HotspotV012DnsDomainUiTest` | `UNIT` | 7 | 7 | 0 | 0 | **v0.12 DNS, Domain Blocking, Host Telemetry & UI Hierarchy:** Presets & custom IP literal validation, `DomainNormalizer` & `RuleSnapshot` atomicity, DNS wire parser & SNI classifier, `TestTunDomainBackend` opt-in/rollback/Tailscale guard, `HostDeviceMonitor`, `/api/v1/dns/*` + `/domains/*`, and Compose 5-tab UI + contextual in-flight `pause_client_*` state |
| `com.example.HotspotV011ReliabilityTest` | `UNIT` | 9 | 9 | 0 | 0 | **v0.11 Reliability, Security & Multi-Interface:** Room `MIGRATION_1_2`, Day-1 `0L` baseline, `COUNTER_DISCONTINUITY` & `COUNTER_UNAVAILABLE`, `PauseReason` precedence + `409 POLICY_LIMIT_STILL_ACTIVE`, `GET`/`PUT /api/v1/settings/enforcement-mode`, fail-closed Keystore sessions, `SELECTED_INTERFACES` multi-listener binding |
| `com.example.HotspotV010RegressionTest` | `UNIT` | 6 | 6 | 0 | 0 | **v0.10 End-to-End Regressions:** Per-MAC device rename, Option B PBKDF2 Master Password + `429` lockout, quota `0` = unlimited, Room 30-day Cellular vs Wi-Fi Sharing reports + CSV/JSON export, Web hash navigation (`#reports`, `#server/about`, `#clients/`), and Compose Reports/Policy/Master Password UI |
| `com.example.HotspotV06RestAndPolicyTest` | `UNIT` | 15 | 15 | 0 | 0 | **v0.6–v0.9 Coverage Preserved:** Single-pass URL-encoded & unencoded MAC routes, `ALL_IPV4_INTERFACES` (`0.0.0.0`), Tailscale exclusion, `CUSTOM_ADDRESS`, `assets/web/` CSP & `Cache-Control: no-cache, must-revalidate`, 6-digit pairing + `X-CSRF-Token`, Keystore Bearer auth, strict CORS (`403 CORS_DISABLED`), `RateLimiter` (`429`), oversized body (`413`), per-MAC concurrency |
| `com.example.HotspotPocRobolectricTest` | `UNIT` | 24 | 24 | 0 | 0 | Passphrase log redaction, Scope A/B/C export, `VerificationMonitor`, `ClientPolicyStore`, `PolicyReconcileLogic`, `SamsungSemWifiTelemetry`, `SoftApPrivilegedService`, `PauseStateDiffEngine`, Compose client cards & policy dialogs |
| `com.example.ExampleRobolectricTest` | `UNIT` | 1 | 1 | 0 | 0 | Context resource lookup (`app_name = "Hotspot POC"`) |
| `com.example.ExampleUnitTest` | `UNIT` | 1 | 1 | 0 | 0 | JVM baseline assertion |
| **Total** | **`UNIT`** | **70** | **70** | **0** | **0** | **All automated tests passed (`0` failures, `0` errors, `0` skipped)** |

---

## 2. S23 Ultra (`SM-S918B`) Physical Validation Checklist (`PENDING_ON_DEVICE_VALIDATION`)

Because automated Robolectric unit tests do not execute on real Samsung One UI 6.1 RF hardware, verify each scenario below on the physical Samsung Galaxy S23 Ultra (Android 14 / One UI 6.1 / Shizuku UID 2000) before marking hardware validation complete:

1. **Baseline & Version Sanity:**
   - Install `GalaxyHotspotManager-POC-v0.13.apk`; confirm Settings/About displays `v0.13` and existing v0.12 DNS/domain, pairing, and reports state migrate cleanly.
2. **Offline Pause & Allow Reconnect Reconciliation (`202 Accepted`):**
   - Pause Client A while online, turn off Client A Wi-Fi so it moves to `OFFLINE`, tap **Allow Reconnect** in Android or Web, verify status persists across app restart, then reconnect Client A to hotspot and verify Samsung native Pause Sharing automatically releases Client A without manual intervention.
3. **Recurring Access Schedules & Cross-Midnight Boundary:**
   - Create a 2-minute upcoming schedule window and a cross-midnight (`23:00 -> 08:00`) rule on Client A; verify `SCHEDULE` pause engages automatically at boundary, **Override Schedule (1h)** restores access while active, and manual pause (`MANUAL_PAUSE`) still stays paused until explicitly resumed.
4. **Android 14 Exact Alarm (`EXACT` vs `INEXACT_FALLBACK`) & Battery Optimization:**
   - Test with **Alarms & reminders** denied (`INEXACT_FALLBACK` pill shown in Settings + Web Server), tap **Grant Exact Alarm** (`ACTION_REQUEST_SCHEDULE_EXACT_ALARM`), return to the app (`ON_RESUME`), confirm immediate switch to `EXACT`, and verify timed transitions with screen locked under Samsung **Battery** unrestricted vs optimized profiles.
5. **Redesigned Web Dashboard Cache & Multi-Browser Flow:**
   - Open `http://<swlan0_ip>:5050/` from Client B; verify dark Control Center renders without cached v0.12 assets (`Cache-Control: no-cache, must-revalidate`), test **Needs attention** filter, schedule modal, and `Allow reconnect` action.
6. **v0.12 DNS / Domain Blocking & Coexistence Regressions:**
   - Run read-only capability probe (`POST /api/v1/domains/probe`), verify Cellular vs Wi-Fi Sharing honesty, confirm opt-in `TEST_TUN_SHIZZY_PORT` rollback & Tailscale coexistence, and confirm Pause Sharing works alongside DNS settings.
