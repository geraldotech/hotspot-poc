# Changelog

## v0.15 (`versionCode = 15`, `versionName = "0.15"`)

### Fixed & Added — Release Reconciliation, Host Diagnostics & Uptimes, DNS Contract & Local Relay
- **Workstream 1 — Access / Release Reconciliation (`ClientAccessReducer.kt`, `ClientPolicyStore.kt`, `HotspotPolicyBackend.kt`, `HotspotRepository.kt`, `RestApiJsonMapper.kt`, `ClientsTab.kt`, `app.js`):**
  - Added single shared `ClientAccessReducer` driving Compose, REST API v1, and Web dashboard so an online release that invoked `setWifiApClientDataPaused(mac, false)` cleanly with unreadable (`null`) readback resolves to **Allowed by policy / Pause access** with `attention_required = false`, `retry_release_allowed = false`, and `native_state_note = "Native state unavailable"`.
  - Added additive delivery/outcome metadata (`pendingActionDeliveryState`, `lastReleaseOutcome`, `lastReleaseOutcomeAtMs`, `lastReleaseOpId`, `lastReleasePolicyVersion`, `operationInFlight`) with idempotent legacy v0.14 migration (`LEGACY_AMBIGUOUS`), stopped auto-retrying observation-only/legacy entries, cleared `inFlightMacOps` prior to rebuild, added monotonic `pollSeq` guard against stale web polls, and disabled conflicting actions while in-flight.
- **Workstream 2 — Server & Host Diagnostics (`HostDeviceMonitor.kt`, `HostTelemetryTrackers.kt`, `EmbeddedRestServer.kt`, `HotspotRepository.kt`, `RestApiJsonMapper.kt`, `DnsDomainRestHandler.kt`, `ServerTab.kt`, `index.html`, `styles.css`, `app.js`):**
  - Added three independent monotonic uptimes (**Device**, **Hotspot** with `EXACT`/`OBSERVED_FOR`/`UNKNOWN`/`UNAVAILABLE` provenance & stale gap marker, and **Server**), anchored locally in Web UI with 1-second visible display ticks and zero per-second HTTP calls.
  - Added Device hardware/OS/One UI/RAM/storage, Power & Thermal (API 29+ guarded thermal status, power saver, interactive state), Connectivity & Live Traffic (`LiveTrafficRateTracker` client-perspective RX/TX or total-only rate with rebaseline on reset/source change/gap), Server Health (`ApiDayAggregator` local-day `/api/v1/` requests separating 4xx/5xx with midnight rollover & `partialCoverage`), deduplicated `HostAlertEvaluator` alerts with hysteresis & cooldown, and on-demand 24-hour battery/temp history (`GET /api/v1/server/host-device/history`, max 288 5-min buckets with preserved gaps).
  - Renamed `"Refresh battery"` → `"Refresh host"` in Compose and Web; defaulted `GET /api/v1/server/host-device` to cached reads (`?refresh=1` forces refresh) with request coalescing.
- **Workstream 3 — DNS Filtering Contract, Rollback Safety & Local Relay (`DnsConfigModels.kt`, `DomainDnsCapabilityInspector.kt`, `DomainEnforcementBackend.kt`, `DnsDomainController.kt`, `LocalDnsFilterServer.kt`, `DnsDomainRestHandler.kt`, `DnsDomainScreen.kt`, `app.js`):**
  - Emitted identical `"active"` and `"applied"` boolean aliases alongside `rollback_pending`, `applied_generation_id`, and `backend_session_id` on `enforcement_status`, normalized once in Web via strict boolean helper `normalizeEnforcementActive(enf)`.
  - Stopped claiming `samsungNativeDnsSupported = true` from method-name substring matching; added granular capability flags (`canReceiveTetheredQueries`, `canReplyToClients`, `canForwardAllowedQueries`, `canAttributeClients`, `canSafelyTearDown`, `missingPrerequisite`, `checkedLocation`).
  - Failed closed on default `TestNetworkPlatformBridge.isDatapathReady()` and `readPreferTestNetworks()`; recorded and restored actual prior `preferTestNetworks` instead of assuming `false`; refused new activation while `rollbackPending` is true; routed coordinator updates/stop/recovery dynamically to the actual active backend; kept host DNS tests from overwriting enforcement status.
  - Added bounded local UDP + RFC 7766 framed TCP DNS relay helper (`LocalDnsFilterServer`) wired directly to `DomainFilterEngine.evaluateDnsQuery`, returning RFC-valid `REFUSED` on blocked queries with zero upstream calls and preserving `SYSTEM` without silent substitution. Live tethered default-DNS enforcement remains honestly reported as **BLOCKED / NOT VERIFIED** on devices lacking an authorized transparent platform hook.

## v0.14 (`versionCode = 14`, `versionName = "0.14"`)

### Fixed — Scheduled Resume Reliability, Truthful Verification, 24-Hour Editor & DNS Honesty
- **Durable Pending Native Action & Lost Scheduled Resume (`HotspotModels.kt`, `ClientPolicyStore.kt`, `HotspotPolicyBackend.kt`, `HotspotRepository.kt`):**
  - Added versioned durable pending action state (`pendingNativeAction`, `pendingActionVersion`, `pendingActionOpId`, `pendingActionAttempts`, `pendingActionNextRetryAtMs`, `pendingActionHalted`, `pendingActionReason`) with legacy migration of `offlineResumePending = true` into `pendingNativeAction = "RESUME"`.
  - Fixed `applyScheduleEvaluation` so ending a scheduled pause always queues a durable `RESUME` (both online and offline) without bumping `lastResumeAttemptMs` before dispatch; prevented auto-release of untouched default `ALLOW` records and held paused clients with `RESUME_HELD` when another restriction remains.
  - Eliminated nested `refreshSnapshotOnly()` deadlocks inside `perMacMutex` by using `rebuildClientsStateFromStores`, and retained latest verified native pause state (`lastObservedPausedByMac`) so subsequent store rebuilds never downgrade `PAUSED_VERIFIED` back to `CALL_SUCCEEDED_PAUSE_UNVERIFIED`.
- **Verification Readback Backoff & Telemetry Provenance (`VerificationMonitor.kt`, `SamsungSemWifiTelemetry.kt`):**
  - Replaced fixed retry loops with monotonic deadline backoff (`0, 500, 1000, 2000, 5000 ms`) stopping early on trusted readback, recording `ReadbackSample` traces.
  - Rejected mismatched embedded MACs in `SamsungSemWifiTelemetry`, expired cached callback entries older than 10s, and tightened pause boolean property matching to avoid false positives (`autoPauseEnabled`, `pauseSupported`).
- **Truthful Lifecycle Events, Error Propagation & Status (`HotspotRepository.kt`, `RestApiJsonMapper.kt`, `ClientsTab.kt`, `app.js`):**
  - Emitted `SCHEDULE_STARTED`, `SCHEDULE_ENDED`, `RESUME_HELD`, `PAUSE_REQUESTED`, `RESUME_REQUESTED`, `PAUSE_PENDING`, `RESUME_PENDING`, `PAUSE_CONFIRMED`, `RESUME_CONFIRMED`, `PAUSE_FAILED`, and `RESUME_FAILED` with shared `opId` separating `postCall` vs `finalSample`.
  - Propagated nested policy failures (`schedule_saved`, `policy_action_failed`, `errorCode`) from schedule PUT/DELETE/override, refreshed web state on `409`/`502`/`503`, and rendered `"Still paused on Samsung"` + `Retry release` on `ALLOW + PAUSED_VERIFIED` mismatches.
- **Locale-Independent 24-Hour Schedule Editor (`app.js`, `ClientScheduleDialog.kt`, `ScheduleEvaluator.kt`):**
  - Replaced browser-dependent `<input type="time">` with fixed 24-hour hour (`00–23`) and minute (`00–59`) selectors, removed silent `22:00`/`07:00` save fallbacks, and added live duration / `(+1 day)` / weekday / next-date / IANA timezone preview verified under `en-US` and `pt-BR`.
- **DNS & Domain Filtering Truthfulness & Rollback Journal Safety (`DomainEnforcementBackend.kt`, `DnsDomainController.kt`, `DnsDomainRestHandler.kt`, `DnsDomainScreen.kt`, `app.js`, `index.html`):**
  - Added `isDatapathReady()` preflight before touching `setPreferTestNetworks`, properly unwrapped rollback `Result`s, and kept the rollback journal `pending = true` whenever restoration fails (including on startup recovery).
  - Removed presence-based false `markClientVerified` in `DnsDomainController.runDnsTest(HOTSPOT_CLIENT_DNS)` and returned honest HTTP `409`/`502` + `ok: false` payloads from `POST /api/v1/dns/test`.
  - Separated saved rules / enabled rules / global switch / traffic path active / verified client result across Android and Web UI, renamed `"active"` rule counts to `"enabled"`, and labeled inactive rules `"Saved — not enforced"`.

## v0.13 (`versionCode = 13`, `versionName = "0.13"`)

### Added — Per-Client Access Schedules, Offline Reconnect Intent & Web Control Center Redesign
- **3-Dimension Client State & Offline Reconnect (`HotspotModels.kt`, `ClientPolicyStore.kt`, `HotspotRepository.kt`, `VerificationMonitor.kt`):**
  - Separated client presentation cleanly across **Wi-Fi Association** (`ONLINE` / `OFFLINE`), **Desired Policy Intent** (`ALLOW` / `PAUSE` + independent `pause_reasons`), and **Native Enforcement Check** (`CONFIRMED_PAUSED`, `CONFIRMED_ACTIVE`, `UNVERIFIED`, `CALL_FAILED`, `UNSUPPORTED`).
  - Added `PauseObservedState.UNVERIFIED_DISCONNECTED` and `PauseObservedState.NATIVE_NOT_PAUSED` so offline targets and online platform contradictions are never conflated with generic unverified states.
  - Persisted **`Allow Reconnect`** (`POST /api/v1/clients/{mac}/allow-reconnect`, returning **`202 Accepted`** with `offline_resume_pending = true`) for disconnected clients; survives app restart and reconciles native resume automatically when the client re-associates.
  - Propagated immediate confirmed `postCallPaused` results from `reconcileExpiredAndPausedPolicies` into the active snapshot pass so `native_enforcement` updates without waiting for a second poll.
- **Per-Client Recurring Access Schedules (`com.example.schedule.*`, `ClientScheduleDialog.kt`, `SettingsTab.kt`):**
  - Added `ScheduleWindow`, `ScheduleEvaluator`, `ScheduleStore` (`ScheduleExecutionRecord`), `AccessScheduleManager`, and `ScheduleAlarmReceiver` (`SCHEDULE_EXACT_ALARM`, `RECEIVE_BOOT_COMPLETED`).
  - Supports cross-midnight windows attributed by start day, OR-composed overlapping windows with UI overlap warnings, IANA timezones with DST transition handling, temporary **Override Schedule (1h)** / configurable minutes, and `PauseReason.SCHEDULE` integration.
  - Added **Android 14 Schedule Timing** status (`EXACT` vs `INEXACT_FALLBACK`) in Android **Settings** (with `Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM` prompt & `ON_RESUME` lifecycle refresh) and Web **Server** / top bar.
- **Embedded Web Control Center Redesign (`app/src/main/assets/web/{index.html,styles.css,app.js}`, `RestApiRouter.kt`):**
  - Rebuilt dark Control Center interface (`--bg: #0b0e14`, sidebar + mobile nav, filterable client table/cards including **Needs attention**, interactive schedule editor drawer/modal, 30-day Cellular vs Wi-Fi Sharing chart with honest `"Wi-Fi Sharing: no measurement available"` fallback, and `"Available: Unlimited"` quota display).
  - Enforced `Cache-Control: no-cache, must-revalidate` on static web assets (`/` / `/index.html`, `/styles.css`, `/app.js`) and stripped hardcoded `"S23 Ultra"`, `"Não verificado"`, and `"Not Verified"` UI strings.
- **REST API v1 Additions (`RestApiRouter.kt`, `RestApiJsonMapper.kt`):**
  - `POST /api/v1/clients/{mac}/allow-reconnect` (`202 Accepted` when offline)
  - `GET /api/v1/clients/{mac}/schedules`, `PUT /api/v1/clients/{mac}/schedules` (accepting `"schedules"` and `"windows"`), `DELETE /api/v1/clients/{mac}/schedules`, `POST /api/v1/clients/{mac}/schedules/override`.

### Preserved from v0.12
- All DNS presets/custom validation, domain blocking rules, read-only capability probe, guarded `CONFIG_ONLY` / `SAMSUNG_NATIVE_DNS` / opt-in `TEST_TUN_SHIZZY_PORT` backends, Host Device battery/temperature telemetry, and Room SQLite 30-day reports remain intact.

### Known Constraints (Android 14 / One UI)
- If `SCHEDULE_EXACT_ALARM` is denied or revoked on Android 14, schedule boundaries fall back to inexact `AlarmManager` windows (`INEXACT_FALLBACK`) plus catch-up evaluation when the hotspot polls or resumes; Samsung One UI battery optimization may still delay background alarms unless exempted by the user.

---

## v0.12 (`versionCode = 12`, `versionName = "0.12"`)

### Added — Shared DNS & Domain Blocking (`Stage A`, `Stage B`, `Stage C`)
- **Shared DNS Settings (`DnsConfigModels.kt`, `DnsDomainPolicyStore.kt`):** Added System Default, Google, Cloudflare, AdGuard DNS, Quad9, and Custom DNS presets with strict IPv4/IPv6 IP-literal validation (rejecting invalid inputs without silent Google fallback), **Test DNS** (`HOST_RESOLVER` vs `HOTSPOT_CLIENT_DNS`), and **Restore System DNS**.
- **Domain Blocking Rule & Packet Engine (`DomainRuleEngine.kt`):** Ported & hardened pure domain normalization (case, trailing dots, IDNA ASCII), label-boundary matching (`EXACT` vs `INCLUDE_SUBDOMAINS`), `GLOBAL` and verified-MAC `CLIENT` rule scopes, atomic immutable `RuleSnapshot` updates with `generationId`, JSON rule import/export, opt-in redacted event logging, bounded IPv4/IPv6 UDP/53 + TCP/53 parser, DNS `REFUSED` packet builder, and plaintext HTTP `Host` / TLS `SNI` classifier.
- **Read-Only Capability Probe (`DomainDnsCapabilityInspector.kt`):** Inspects `SemWifiManager` / tethering DNS hooks, `TestNetworkManager`, `setPreferTestNetworks`, upstream `CELLULAR` vs `WIFI_SHARING`, downstream `swlan0`, and Tailscale interfaces without mutating routing.
- **Guarded Pluggable Enforcement Backends (`DomainEnforcementBackend.kt`, `DnsDomainController.kt`):** Implemented `ConfigOnlyDomainBackend` (default safe state: **Configured — Not enforcing**), `SamsungNativeDnsBackend` (reports `UNSUPPORTED` unless OEM API verified), and experimental opt-in `TestTunDomainBackend` with persistent rollback journal, Tailscale coexistence guard, and safe shutdown cleanup.
- **Android & Web DNS/Domain UI (`DnsDomainScreen.kt`, `SettingsTab.kt`, `index.html`, `app.js`, `styles.css`):** Added synchronized DNS presets/custom inputs, capability probe view, explicit **Test TUN** disruptive-action opt-in confirmation modal, global/rule CRUD + JSON import/export, honest bypass limitations banner (DoH/DoT/ECH/direct-IP/client-VPN/IPv6), and opt-in event log.
- **REST API v1 Endpoints (`DnsDomainRestHandler.kt`, `RestApiRouter.kt`):** Added authenticated + CSRF-protected routes:
  - `GET`/`PUT /api/v1/dns/config`, `POST /api/v1/dns/restore`, `POST /api/v1/dns/test`, `GET /api/v1/dns/status`
  - `GET`/`POST /api/v1/domains/rules`, `GET /api/v1/domains/rules/export`, `POST /api/v1/domains/rules/import`, `PUT`/`DELETE /api/v1/domains/rules/{ruleId}`, `PUT /api/v1/domains/toggle`
  - `POST /api/v1/domains/probe`, `POST /api/v1/domains/enforcement/start`, `POST /api/v1/domains/enforcement/stop`, `GET`/`DELETE /api/v1/domains/events`
  - `GET /api/v1/server/host-device`

### Changed — Android & Web UI Cleanup, Pause Reliability & Server Telemetry
- **5-Tab Bottom Navigation (`HotspotScreen.kt`, `index.html`, `app.js`):** Standardized on **Home, Clients, Reports, Server, Settings**. Moved **About** and full **Shizuku** status/diagnostics into **Server** (`#server`, `#server/about`), and placed **DNS & Domain Blocking** under **Settings** (`#settings`, `#dns`, `#domains`).
- **Home Cleanup (`HomeTab.kt`, `index.html`):** Removed redundant connected-client summary card and replaced full Shizuku card on Home with a compact alert banner shown only when Shizuku is not authorized/connected; shows `Unavailable` (never fake `0 B`) when counters are missing.
- **Clients Pause State Machine & Quota Clarity (`ClientsTab.kt`, `ClientPolicyDialog.kt`, `HotspotRepository.kt`, `app.js`):** Replaced lingering `Applying Pause` with bounded `15s` (`PAUSE_VERIFY_TIMEOUT_MS`) transition to `FAILED` (`Unable to verify`); replaced dual Pause/Resume buttons with a single contextual primary action (**Pause internet** / **Resume internet**, disabled while in-flight); unified **Consumed / Allowance / Remaining** (`0` = `Unlimited`, unavailable counter = `Unavailable`).
- **Host Device Telemetry (`HostDeviceMonitor.kt`, `ServerTab.kt`, `index.html`):** Added battery level, charging state, and battery temperature (strictly labeled **Battery Temperature**, defaulting to `Unknown` when unavailable) without invasive permissions, plus clearer `Bound Listener(s)` vs `Confirmed Reachable URL` labels.
- **Embedded HTTP Socket Drain Fix (`EmbeddedRestServer.kt`):** Drains bounded oversized POST request bodies before socket close on `413 Payload Too Large` to prevent TCP `RST` (`Connection reset`) races on `HttpURLConnection` clients.

### Known Limitations & Security Notice
- **No Physical Packet Enforcement Claim Without On-Device Test:** Only `UNIT` (Robolectric SDK 36 + JVM) tests ran in this container; live S23 Ultra (`SM-S918B`) packet capture, `TestNetworkManager`, and Tailscale coexistence remain `PENDING_ON_DEVICE_VALIDATION`.
- **Bypass Vectors:** Client DoH/DoT/Private DNS, ECH, direct IP connections, client VPNs, and uncaptured IPv6 paths cannot be blocked without root/MITM.
- **Source Repository Keystore Notice:** The upstream public Shizzy Luna reference repository contained `my-upload-key.jks` and release signing configuration; **no keystores, passwords, or `.so`/APK binaries from that repo were copied into Galaxy Hotspot Manager**. Release signing credentials in the external source repository should be treated as potentially exposed for repository owner review/rotation.

---

## v0.11 (`versionCode = 11`, `versionName = "0.11"`)
- Room lossless `MIGRATION_1_2` preserving usage rows; Day-1 `0L` baseline; `COUNTER_DISCONTINUITY` & `COUNTER_UNAVAILABLE` events (`null` consumed bytes when counter missing).
- Independent `PauseReason` precedence (`MANUAL_PAUSE`, `ADMIN_HOLD`, `DATA_QUOTA_EXHAUSTED`, `TIME_LIMIT_EXPIRED`) with `409 POLICY_LIMIT_STILL_ACTIVE` resume guard.
- Configurable limit enforcement mode (`AUTO`, `SAMSUNG_NATIVE`, `APP_MANAGED`) & `MOBILE_DATA` inspector readback fix.
- Fail-closed Keystore AES-256-GCM session persistence (`EPHEMERAL_MEMORY_ONLY` fallback) and `SELECTED_INTERFACES` multi-listener binding.

## v0.10 (`versionCode = 10`, `versionName = "0.10"`)
- Persistent per-MAC device display names across Android, Web, REST, and reports.
- Option B administrator-defined Master Password (salted PBKDF2-HMAC-SHA256 + brute-force lockout) alongside 6-digit browser pairing.
- 30-day Room SQLite usage reports + formula-safe CSV/JSON export, unified About metadata, and hash-based Web navigation.
