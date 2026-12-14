# Focused Technical Audit — Galaxy Hotspot Manager (v0.4 → v0.5)

**Target Device:** Samsung Galaxy S23 Ultra (`SM-S918B`), Android 14 / API 34, One UI 6.1  
**Execution Identity:** Shizuku 13 UserService (`UID 2000`, `com.android.shell`, SELinux `u:r:shell:s0`)  
**Architectural Mandate:** Native Samsung **Pause Sharing** (keep Wi-Fi associated while suspending internet traffic). Zero root, VPN, TUN, gVisor, `iptables`, MAC-block substitutes, `wifiApDisassocSta()`, or whole-hotspot teardown.

---

## 1. Root Causes Identified in v0.4 Codebase

### Defect 1: Conflated Wi-Fi Connectivity vs. Internet Sharing (`blockedClientList` Anti-Pattern)
- **What existed:** `ClientRowCard` surfaced `Block` (`blockedClientList`) and `Allow` (`allowedClientList`) as primary client actions, while `SoftApConfigCard` included an `Allowlist-Only Experiment` switch and `phaseGateRecommendation` gated readiness on `WRITE_CLIENT_POLICY`.
- **Why this violated the product goal:** Android's `SoftApConfiguration` `blockedClientList` / `allowedClientList` controls **802.11 Wi-Fi association**, not per-client internet sharing. Moreover, S23 Ultra firmware reports `SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT = false`, meaning `blockedClientList` cannot drop an active session and even if it did, disconnecting Wi-Fi breaks the core Pause Sharing requirement.
- **v0.5 Fix:** Remove primary MAC-block / allowlist UI controls completely from per-client sharing flows; separate **Wi-Fi Connectivity** (`Associated/Disconnected`, MAC, IP, AP instance) from **Internet Sharing Authorization** (`ACTIVE`/`PAUSED`, `PauseObservedState`, `OperationStatus`) in models and UI. Keep SoftAP config inspection read-only with original backup restore strictly for safety recovery.

### Defect 2: Why `platformPaused=false` Appeared Even When `setWifiApClientDataPaused` Completed
1. **MAC String Case Sensitivity:** `SamsungPauseSharingInspector` and `SamsungSemWifiTelemetry` forced all MACs to `lowercase()` before calling `getWifiApClientDetails(mac)` and `setWifiApClientDataPaused(mac, pause)`. On One UI `SemWifiManager` / `SemWifiApClientInfo`, internal tables often index uppercase MACs (`AA:BB:CC:DD:EE:01`). Passing a mismatched case can yield `null` from `getWifiApClientDetails` or silently miss the target entry.
2. **Rigid Field/Getter Matching & Shadowing:** `parseDynamicClientObject` only matched `get*`/`is*` getters and a small lowercase substring list (`datapaused`, `ispaused`, `paused`, `sharingpaused`), omitting `has*`, string booleans (`"true"`/`"1"`), integer flags, or Samsung-specific fields like `mIsDataPaused`, `mDataPaused`, `getDataPauseStatus()`, while iteration order risked matching unrelated `autoPause` booleans first.
3. **`dumpsys sem_wifi` Top-Truncated & Stale-First Matching:** `captureFilteredCommand(..., maxLines = 160)` kept the **first** 160 lines instead of the **last** lines (dropping live client dumps if history logs came first), and `parsePauseFlagFromLines` returned on the **first** historical line containing `pause=false` rather than scanning recent multi-line per-MAC blocks.
4. **Missing Immediate Pre/Post Call Comparison:** `invokeNativePauseSharingJson` did not snapshot `getWifiApClientDetails(mac)` raw fields immediately before and after invoking `setWifiApClientDataPaused`, making it unclear whether the API call silently no-op'd under UID 2000 or updated a field we weren't parsing.

### Defect 3: Race & Infinite Loop in `Auto-paused reason=persisted` Reconciliation
- **What existed in `HotspotRepository.kt`:**
  - Every 2-second poll called `reconcileExpiredAndPausedPolicies()` without a mutex, version guard, or in-flight lock.
  - When `setWifiApClientDataPaused(mac, true)` succeeded (`ok=true`) while telemetry reported `isPaused=false` (or `null`), `lastAutoPauseAttemptMs` only throttled to 15 seconds with **no retry cap**, causing endless `Auto-paused reason=persisted` retries.
  - User **Resume** / **Credit Renewal** / **Pause** shared a single `actionJob` (so acting on Client B cancelled Client A's verification) and had no atomic write-ahead `policyVersion` bump before Binder IPC—allowing a stale poll/reconcile task to re-pause a client right after the user tapped Resume!
- **v0.5 Fix:**
  - Monotonic `policyVersion: Long` + `desiredSharing: SharingAuthState` (`ACTIVE` vs `PAUSED`) persisted inside a `Mutex` **before** any Binder IPC.
  - Per-MAC `inFlightMacOps` exclusion + per-MAC verification jobs (`perMacActionJobs`).
  - Idempotent short-circuit when `platformPaused == true`.
  - Bounded retry circuit breaker (max 2 retries with backoff per `policyVersion`): if platform still reports `platformPaused == false`, halt automatic retries for that `policyVersion` and surface `OperationStatus.FAILED` diagnostics instead of looping infinitely.

### Defect 4: Unseparated Control Scopes (Scope B Per-Client Limits vs. Scope C Global Quota)
- **v0.4 Gap:** Only method names were logged for `setWifiApClientMobileDataLimit` and `setWifiApClientTimeLimit`; Samsung's global hotspot quota APIs (`getWifiApDailyDataLimit`, `setWifiApDailyDataLimit`, `getWifiApTodaysTotalDataUsage`) were not surfaced or separated into an independent scope.
- **v0.5 Fix:**
  - Isolate **Scope A (Per-Client Pause/Resume)**, **Scope B (Per-Client Limits & Telemetry)**, and **Scope C (Global Hotspot Data Quota)** cleanly in telemetry, AIDL service, repository, and UI.
  - Provide explicit, opt-in, backed-up empirical diagnostic probes for Scope B and Scope C so exact firmware units (bytes vs KB vs MB; seconds vs minutes), reset sentinels (`0` vs `-1`), and hotspot-vs-sharing behavior are measured honestly on device rather than guessed.
