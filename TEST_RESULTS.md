# Test Results — Galaxy Hotspot Manager v0.15

**Artifact:** `/GalaxyHotspotManager-POC-v0.15.apk` (`versionCode = 15`, `versionName = "0.15"`, `applicationId = com.aistudio.hotspotpoc.kxmpzq`)  
**APK Byte Size:** `19928983` bytes  
**APK SHA-256:** `61cdbdc2dd66d834551c08b3502e9aba2b5ce0fcc19af956c6e63c30bce055d2`  
**Build & Test Commands:**
- `node --check app/src/main/assets/web/app.js && node --test app/src/test/web/v015_web_parity.test.mjs`
- `./gradlew :app:testDebugUnitTest :app:assembleDebug --console=plain` (offline Robolectric SDK 34/36; execution tier: `UNIT`)

**Automated Result:**
- **Gradle Unit & Robolectric Suite:** `95 / 95` passed (`0` failures, `0` errors, `0` skipped)
- **Web Dashboard Parity (`node --test`):** `6 / 6` passed (`0` failures, `0` errors, `0` skipped)
- **Combined Automated Checks:** `101 / 101` passed
- **Web Asset Copy Check:** Zero occurrences of `S23 Ultra`, `Not Verified`, or `Não verificado` in `app/src/main/assets/web/`
- **Git Diff Check (`git diff --check`):** `NOT RUN` (workspace `/app/applet` is not a git repository)

---

## 1. Execution Status Matrix (`PASS / FAIL / NOT RUN / BLOCKED`)

| Check / Scope | Outcome | Details |
|---|---|---|
| JS Syntax Check (`node --check`) | **PASS** | `app/src/main/assets/web/app.js` exited `0` |
| Web Dashboard Parity (`node --test`) | **PASS** | `6 / 6` passed (`v015_web_parity.test.mjs`) |
| Android Unit & Robolectric Suite | **PASS** | `95 / 95` passed across 10 test classes |
| Debug APK Assembly (`assembleDebug`) | **PASS** | Packaged to `/GalaxyHotspotManager-POC-v0.15.apk` (`19928983` bytes) |
| Physical Samsung Galaxy S23 Ultra (One UI 6.1, UID 2000) RF / Pause Sharing Verification | **NOT RUN** | No physical Android device or ADB emulator is attached in this cloud environment |
| Live Tethered Client Default-DNS Interception / Domain Enforcement | **BLOCKED / NOT VERIFIED** | UID 2000 lacks an authorized transparent platform DNS-redirection hook into Samsung SoftAP tethering (`CONFIG_ONLY` / unverified default DNS path remains honestly surfaced) |
| Git Whitespace Check (`git diff --check`) | **NOT RUN** | Workspace directory is not initialized as a git repository |

---

## 2. Automated Local JVM, Loopback HTTP, Web Parity & Robolectric Suite

### 2.1 Android Unit & Robolectric Suites (`95 / 95` Passed — `UNIT`)

| Test Suite | Tier | Tests | Passed | Failed | Skipped | Key Verified Coverage |
|---|---|---:|---:|---:|---:|---|
| `com.example.HotspotV015RegressionTest` | `UNIT` | 17 | 17 | 0 | 0 | **v0.15 Regression Suite:** Shared `ClientAccessReducer` online unverified release (`Allowed by policy` / `Pause access`, no attention flag), contradictory paused readback (`Retry release`), in-flight lock, stale legacy flag override & idempotent `LEGACY_AMBIGUOUS` migration, `PolicyReconcileLogic` non-retry of observation-only records; `HotspotUptimeTracker`, `LiveTrafficRateTracker`, `ApiDayAggregator` (excluding static assets, midnight rollover), `HostHistoryRingBuffer` (288 buckets, gap preservation), `HostAlertEvaluator` hysteresis; DNS `active`/`applied` contract, `TestNetworkPlatformBridge` fail-closed preflight & `preferTestNetworks` state preservation, `ROLLBACK_PENDING` activation block, and `LocalDnsFilterServer` UDP & framed RFC 7766 TCP relay (`REFUSED` on blocked GLOBAL/CLIENT rules, upstream forwarding on non-matching allowed queries) |
| `com.example.HotspotV014StabilizationTest` | `UNIT` | 8 | 8 | 0 | 0 | **v0.14 Stabilization:** Schedule end durable resume & `RESUME_HELD`, legacy migration, `VerificationMonitor` monotonic backoff, `SamsungSemWifiTelemetry` MAC matching, schedule DELETE contradiction propagation, `ScheduleEvaluator` previews across locales, `TestTunDomainBackend` preflight, `409 CLIENT_DNS_UNVERIFIED` |
| `com.example.HotspotV013ScheduleOfflineResumeTest` | `UNIT` | 7 | 7 | 0 | 0 | **v0.13 Schedules, Offline Resume & Web Redesign:** `UNVERIFIED_DISCONNECTED`, offline pause idempotency, `POST /allow-reconnect` `202 Accepted`, independent `PauseReason` OR composition, cross-midnight/DST schedule boundaries, exact-alarm UI & web asset parity |
| `com.example.HotspotV012DnsDomainUiTest` | `UNIT` | 7 | 7 | 0 | 0 | **v0.12 DNS, Domain Blocking & UI Hierarchy:** Presets/IP literals, `DomainNormalizer`, DNS wire parser & SNI classifier, `TestTunDomainBackend` opt-in/Tailscale guard, `HostDeviceMonitor`, `/api/v1/dns/*` & `/domains/*`, Compose 5-tab UI |
| `com.example.HotspotV011ReliabilityTest` | `UNIT` | 9 | 9 | 0 | 0 | **v0.11 Reliability, Security & Multi-Interface:** Room `MIGRATION_1_2`, Day-1 `0L` baseline, `COUNTER_DISCONTINUITY`, `PauseReason` precedence + `409 POLICY_LIMIT_STILL_ACTIVE`, Keystore sessions, `SELECTED_INTERFACES` multi-listener |
| `com.example.HotspotV010RegressionTest` | `UNIT` | 6 | 6 | 0 | 0 | **v0.10 End-to-End Regressions:** Per-MAC alias, PBKDF2 Master Password + `429` lockout, unlimited quota `0`, Room 30-day Cellular vs Wi-Fi Sharing reports, Web hash routes & Compose policy dialogs |
| `com.example.HotspotV06RestAndPolicyTest` | `UNIT` | 15 | 15 | 0 | 0 | **v0.6–v0.9 Coverage Preserved:** Single-pass URL-encoded & unencoded MAC routes, `0.0.0.0` IPv4-only bind, Tailscale exclusion, CSP & `Cache-Control`, 6-digit pairing + CSRF, Keystore Bearer auth, CORS `403`, rate limiter `429`, `413`, per-MAC concurrency |
| `com.example.HotspotPocRobolectricTest` | `UNIT` | 24 | 24 | 0 | 0 | Passphrase log redaction, Scope A/B/C export, `VerificationMonitor`, `ClientPolicyStore`, `PolicyReconcileLogic`, `SamsungSemWifiTelemetry`, `SoftApPrivilegedService`, `PauseStateDiffEngine`, Compose client cards |
| `com.example.ExampleRobolectricTest` | `UNIT` | 1 | 1 | 0 | 0 | Context resource lookup |
| `com.example.ExampleUnitTest` | `UNIT` | 1 | 1 | 0 | 0 | JVM baseline assertion |
| **Total** | **`UNIT`** | **95** | **95** | **0** | **0** | **All unit & Robolectric tests passed** |

### 2.2 Node Web Parity Suite (`6 / 6` Passed)

- `v0.14 synthetic reload fixture reconciles to Allowed by policy / Pause access without attention flag`
- `in-flight operation renders disabled primary button and disables conflicting menu items`
- `fresh confirmed active overrides stale pending flags`
- `real contradictory paused state raises attention and Retry release`
- `normalizeEnforcementActive honors strict booleans and applied fallback`
- `formatDurationMs, fmtBytesPair, and fmtRate format durations and unavailable values cleanly`

---

## 3. Owner-Supervised Real-Device Validation Checklist (`NOT RUN`)

1. **Client Release Reconciliation:** Release a client when Samsung readback returns `null` after bounded checks; verify Android, Web, and REST report **Allowed by policy / Pause access** with no stale attention banner or retry loop, while scheduled pause & release continue working identically.
2. **Host Diagnostics & Uptime Accuracy:** Verify Device Uptime, Hotspot Uptime (with provenance label), Server Uptime, Device/Power & Thermal/Connectivity & Live Traffic/Server Health subcards, 1-second smooth local ticker, `"Refresh host"`, and expandable 24h Battery/Temp chart on both Android Server tab and Web Dashboard.
3. **Domain Filtering Contract & Probe Honesty:** Verify `POST /api/v1/domains/probe` exposes granular `can_receive_tethered_queries`, `can_forward_allowed_queries`, `missing_prerequisite`, and keeps live tethered client DNS enforcement marked **Not enforced / Blocked (`CONFIG_ONLY`)** unless an authorized forwarding path is present and client-verified (`409 CLIENT_DNS_UNVERIFIED` preserved).
