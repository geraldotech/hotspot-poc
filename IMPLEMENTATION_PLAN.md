# Implementation Plan — Galaxy Hotspot Manager v0.5

**Goal:** Align every architectural layer with Samsung's native Pause Sharing model (Scope A), inspect & empirically probe per-client native limits (Scope B) and global hotspot data quota (Scope C) independently, fix the `Auto-paused reason=persisted` reconciliation race/loop, diagnose `platformPaused=false` telemetry mismatches, update Robolectric regression tests, and deliver `/GalaxyHotspotManager-POC-v0.5.apk`.

---

## 1. Key Architectural Shifts (v0.4 → v0.5)

1. **Pure Pause Sharing Architecture (No MAC Blocking Substitutes):**
   - Remove primary Block/Allow (`blockedClientList` / `allowedClientList`) and `Allowlist-Only Experiment` controls from per-client cards and client policy flows.
   - Never invoke `blockedClientList`, `wifiApDisassocSta()`, `setWifiSharingEnabled(false)`, or hotspot shutdown as a per-client internet restriction.
   - Separate **Wi-Fi Connectivity** (`Associated/Disconnected`, MAC, IP, AP instance) from **Internet Sharing Authorization** (`SharingAuthState.ACTIVE/PAUSED`, `PauseObservedState`, `OperationStatus`) in models, repository, and UI.

2. **Root-Cause Fixes for Native Pause Telemetry & `platformPaused=false` (`SamsungSemWifiTelemetry.kt`, `SamsungPauseSharingInspector.kt`):**
   - Query `getWifiApClientDetails(mac)` across both lowercase and uppercase MAC formats (`matchedMacFormat`) and preserve the exact raw dump (`rawDetailsDump`) in UI & reports.
   - Prioritize exact pause fields (`mIsDataPaused`, `isDataPaused`, `isClientDataPaused`, `mDataPaused`, `getPauseState`) without capability-flag shadowing; parse Boolean/Number/String values.
   - Fix `dumpsys sem_wifi` line filtering to retain the **tail** (`.takeLast(maxLines)`) rather than top lines and scan multi-line per-MAC blocks bottom-up.
   - Record immediate pre-call vs post-call `getWifiApClientDetails` diff in `invokeNativePauseSharingJson` so silent no-ops or unit/casing mismatches are visible immediately.

3. **Three-Scope Separation & Controlled Empirical Probes (`ISoftApPrivilegedService.aidl`, `SoftApPrivilegedService.kt`, `SamsungPauseSharingInspector.kt`, `GlobalQuotaCard.kt`):**
   - **Scope A:** `SemWifiManager.setWifiApClientDataPaused(String, boolean)` (highest priority; exclude disconnect methods).
   - **Scope B:** `setWifiApClientMobileDataLimit(String, long)`, `setWifiApClientTimeLimit(String, long)`, `getWifiApClientDetails(String)`, and `registerClient*DataUsageCallback` — inspected with explicit raw-unit diagnostic probe in `ClientPolicyDialog` (kept separate from local controller timer/quota).
   - **Scope C:** `getWifiApDailyDataLimit()`, `setWifiApDailyDataLimit(long)`, `getWifiApTodaysTotalDataUsage()` — completely independent `GlobalQuotaCard` with automatic raw backup & restore, never touched during per-client operations.

4. **Versioned, Idempotent, Race-Free Policy Reconciliation (`ClientPolicyRecord`, `ClientPolicyStore.kt`, `HotspotRepository.kt`):**
   - Persist `desiredSharing: SharingAuthState` (`ACTIVE` vs `PAUSED`), monotonic `policyVersion: Long`, and `desiredReason`.
   - Write-ahead persistence inside a `Mutex` **before** any Binder IPC; per-MAC `inFlightMacOps` & `perMacActionJobs`.
   - Idempotency when `platformPaused == true`; max 2 controlled retries per `policyVersion` with circuit-breaker halt when `platformPaused == false` persists, preventing infinite `Auto-paused reason=persisted` loops or Resume overrides.

5. **Verification & APK Delivery (`HotspotPocRobolectricTest.kt`, `TEST_RESULTS.md`, `/GalaxyHotspotManager-POC-v0.5.apk`):**
   - Bump `versionCode = 5`, `versionName = "0.5"`.
   - Add regression tests for MAC-casing/reflection telemetry, versioned Resume-vs-reconcile protection, retry circuit breaker, Scope B/C reflection probes, and separated UI controls.
