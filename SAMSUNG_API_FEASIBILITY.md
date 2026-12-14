# Samsung One UI Hotspot Capability Matrix & Validation Procedures (v0.5)

**Device Under Test:** Samsung Galaxy S23 Ultra (`SM-S918B`), Android 14 (API 34), One UI 6.1  
**Execution Context:** Shizuku 13 UserService (`UID 2000`, `com.android.shell`, SELinux `u:r:shell:s0`)

---

## 1. Three-Scope Feature & Capability Matrix

### Scope A — Per-Client Pause / Resume Sharing (Primary Objective)

| Capability / API | Signature & Owner | Mechanism | UID 2000 Status (Build-Time) | On-Device S23 Ultra Status | Notes & Constraints |
|---|---|---|---|---|---|
| `setWifiApClientDataPaused` | `SemWifiManager.setWifiApClientDataPaused(String mac, boolean paused)` | Native One UI Pause Sharing per MAC | Discovered in framework; prioritized #1 (`invokeNativePauseSharingJson`) | **UNVERIFIED_ON_DEVICE** *(Pre/Post diff added in v0.5)* | v0.5 queries both lowercase & uppercase MAC and captures raw pre/post `getWifiApClientDetails` diff + `dumpsys sem_wifi` tail. |
| `getWifiApClientDetails` | `SemWifiManager.getWifiApClientDetails(String mac)` | Per-client state, IP, pause bit, traffic & native limits | Discovered; full reflection + Bundle + uppercase fallback in v0.5 | **UNVERIFIED_ON_DEVICE** | Exposes `rawDetailsDump` to verify exact field names (`mIsDataPaused`, etc.). |
| `getMHSClientTrafficDetails` | `SemWifiManager.getMHSClientTrafficDetails()` | Aggregate client traffic counters | Discovered; defensive reflection/map/collection parser | **UNVERIFIED_ON_DEVICE** | Tested under UID 2000 for Cellular & Wi-Fi Sharing upstreams. |
| `registerSoftApCallback` | `WifiManager.registerSoftApCallback(Executor, SoftApCallback)` | Wi-Fi association list & AP runtime state | Authorized & Integrated | **VERIFIED** *(Baseline Phase 0)* | Reports MAC association only, not internet pause state. |
| `blockedClientList` / `wifiApDisassocSta` | `SoftApConfiguration` / `SemWifiManager` | Wi-Fi association rejection / kick | **EXCLUDED FROM PAUSE SHARING** | Unsupported for Pause Sharing | Never used for Pause/Resume in v0.5. |

### Scope B — Per-Client Native Limits & Usage Callbacks

| Capability / API | Signature & Owner | Purpose | Current Verdict | On-Device Determination Required |
|---|---|---|---|---|
| `setWifiApClientMobileDataLimit` | `SemWifiManager.setWifiApClientMobileDataLimit(String mac, long limit)` | Native per-client data cap | **DISCOVERED / UNITS UNVERIFIED** | Use **Scope B Probe** on device to check raw unit (bytes vs KB vs MB), reset value (`0` vs `-1`), and Cellular vs Wi-Fi Sharing behavior. |
| `setWifiApClientTimeLimit` | `SemWifiManager.setWifiApClientTimeLimit(String mac, long limit)` | Native per-client time cap | **DISCOVERED / UNITS UNVERIFIED** | Use **Scope B Probe** on device to check raw unit (sec vs min vs ms vs epoch) and reset value. |
| `registerClientDataUsageCallback` / `registerClientListDataUsageCallback` | `SemWifiManager` callback interfaces | Live per-client usage callback stream | **SAFE PROXY INTEGRATED** | Inspect exact interface methods & whether UID 2000 permission allows registration. |
| Controller-Managed Timer & Data Quota | `ClientPolicyStore` + Pause Sharing | App-side countdown/usage cap triggering native Pause | **SUPPORTED IN APP (GATED ON SCOPE A)** | Best-effort while controller & Shizuku run; re-enforced via versioned reconciliation. |

### Scope C — Global Hotspot Data Quota (Independent Scope)

| Capability / API | Signature & Owner | Purpose | Current Verdict | On-Device Determination Required |
|---|---|---|---|---|
| `getWifiApDailyDataLimit` | `SemWifiManager.getWifiApDailyDataLimit() -> long` | Read entire-hotspot daily data limit | **READ-ONLY PROBE ADDED (v0.5)** | Verify UID 2000 readability & raw numeric units (bytes vs MB). |
| `getWifiApTodaysTotalDataUsage` | `SemWifiManager.getWifiApTodaysTotalDataUsage() -> long` | Read total hotspot data consumed today | **READ-ONLY PROBE ADDED (v0.5)** | Verify UID 2000 readability across Cellular and Wi-Fi Sharing. |
| `setWifiApDailyDataLimit` | `SemWifiManager.setWifiApDailyDataLimit(long limit)` | Set global daily hotspot quota | **GATED TEST ONLY (BACKUP REQUIRED)** | Never invoked during per-client tests. Verify whether quota exhaustion disables hotspot vs pauses sharing. |

---

## 2. Explicit Classification of Behaviors

- **Verified (Local Automated + Confirmed Prior Baseline):**
  - Shizuku Binder connection, UID 2000 `com.android.shell` attribution, SoftAP `registerSoftApCallback`, `getSoftApConfiguration` backup/restore, versioned DataStore persistence (`PolicyVersion` + `SharingAuthState`), idempotent/bounded reconciliation logic, and Compose UI separation (27+ automated unit/Robolectric checks).
- **Unverified (Requires Physical Galaxy S23 Ultra Two-Client Validation):**
  - Whether UID 2000 is authorized by `SemWifiService` to execute `setWifiApClientDataPaused(mac, true/false)` with actual kernel/netd/eBPF packet drop.
  - Exact reason `platformPaused` previously reported `false` after invocation (MAC casing, field name mismatch, async delay, or silent UID 2000 rejection).
  - Real internet reachability drop on paused Client A while Wi-Fi association persists and Client B continues browsing (on both Mobile Data and Wi-Fi Sharing upstreams).
  - Exact units and enforcement semantics of `setWifiApClientMobileDataLimit`, `setWifiApClientTimeLimit`, `setWifiApDailyDataLimit`, and `registerClientListDataUsageCallback`.
- **Unsupported (Confirmed Platform Constraints under No-Root / No-VPN Policy):**
  - Automatic HTTP/DNS captive portal redirect of paused clients (`iptables` DNAT / custom DNS / TUN prohibited and denied to `u:r:shell:s0`).
  - Background enforcement while the Android app process or Shizuku server is terminated (best-effort re-sync on restart/rebind).
  - Using `blockedClientList` or `wifiApDisassocSta` to simulate Pause Sharing without dropping Wi-Fi.

---

## 3. Evidence-Driven Two-Client Validation Procedures (Galaxy S23 Ultra)

**Setup:** Enable Galaxy S23 Ultra Mobile Hotspot (Cellular upstream first, then repeat with Wi-Fi Sharing if available). Connect **Client A** and **Client B**. Ensure Shizuku 13 is active and **Hotspot POC v0.5** shows `Authorized & Bound` (`UID 2000`).

### Procedure 1: Native Settings Reference Baseline (Steps 1–2)
1. In **Hotspot POC → Pause Investigation**, tap **Capture Baseline**. Confirm Client A & Client B both have working internet and show `Associated` + `Sharing Active`.
2. Open **Samsung Settings → Connections → Mobile Hotspot → Connected devices** and toggle **Pause sharing** ON for **Client A**.
3. On **Client A**, verify Wi-Fi remains connected ("Connected without internet") and DNS/HTTP/HTTPS fails. On **Client B**, verify Wi-Fi & internet remain uninterrupted.
4. In **Hotspot POC**, tap **After Pause & Diff**. Export/inspect `getWifiApClientDetails(mac)`, `SemWifiManager` getters, `Settings` keys, `dumpsys sem_wifi`, and `ip rule`. Record raw `isPaused` / `rawDetailsDump`.
5. In **Samsung Settings**, toggle **Resume sharing** ON for **Client A**. Verify internet resumes on Client A without reconnecting to Wi-Fi.

### Procedure 2: POC Per-Client Pause / Resume Parity (Steps 3–6)
1. In **Hotspot POC**, tap **Pause Sharing** on **Client A**.
2. Inspect the `PAUSE_NATIVE` result log: confirm `macPassed`, `preCallDetails` vs `postCallDetails`, `platformPaused`, and `OperationStatus` (`VERIFIED` vs `APPLIED` vs `FAILED`).
3. Verify on **Client A** that Wi-Fi association holds (`Associated`) while internet stops; verify **Client B** stays unaffected. Confirm `reconcile` does NOT spam `Auto-paused`.
4. Tap **Resume Sharing** on **Client A**. Verify policy version increments (`desiredSharing=ACTIVE`), internet returns on Client A without reconnecting, and subsequent 2s polling does NOT re-pause Client A.
5. Repeat Steps 1–4 with **Wi-Fi Sharing** upstream active (`UpstreamMode = WIFI_SHARING`).

### Procedure 3: Scope B Per-Client Native Limits (Step 7 — Only After Scope A Passes)
1. Open **Limits & Credits** on **Client A** → expand **Samsung Native Scope B Probe**.
2. Record baseline raw fields from `getWifiApClientDetails(mac)`.
3. Test `setWifiApClientTimeLimit(mac, 60)` (observe before/after `getWifiApClientDetails` diff to see whether `60` is interpreted as 60s vs 60m vs 60ms) and test `0` / `-1` reset behavior. Verify Client B is unaffected.
4. Test `setWifiApClientMobileDataLimit(mac, 10485760)` vs small value (checking whether field stores bytes or MB) and verify reset (`0`).

### Procedure 4: Scope C Global Hotspot Quota (Step 8 — Independent Scope)
1. Scroll to **Scope C: Global Hotspot Data Quota** (with no per-client limit test running).
2. Read baseline `getWifiApDailyDataLimit()` and `getWifiApTodaysTotalDataUsage()` raw values and confirm automatic backup is recorded.
3. Tap **Test Global Quota**, enter a safe non-zero test value, observe whether `getWifiApDailyDataLimit()` echoes the exact value (bytes vs MB), and safely test near-limit behavior to determine whether exceeding the global quota disables the hotspot (`STOPPED`) or pauses client sharing.
4. Tap **Restore Original Global Quota** and confirm original `getWifiApDailyDataLimit()` value is restored.
