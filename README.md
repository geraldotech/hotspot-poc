# Galaxy Hotspot Manager (`v0.13`, POC)

Remotely controllable Android hotspot access, schedule, quota, DNS, and domain-filtering manager built in Kotlin + Jetpack Compose with a same-origin embedded HTTP/1.1 REST API (`v1`) and redesigned dark Control Center web dashboard (`app/src/main/assets/web/`), targeting **Samsung Galaxy S23 Ultra (`SM-S918B`, Android 14 / One UI 6.1)** via **Shizuku UserService UID 2000**.

---

## Core Architecture & Non-Negotiable Invariants

- **Single Native Pause/Resume Actuator:** Per-client internet pausing preserves Samsung One UI's native `SemWifiManager.setWifiApClientDataPaused(String, boolean)` over Shizuku UID 2000 for both **Cellular** and **Wi-Fi Sharing** upstreams. Independent `PauseReason` flags (`MANUAL_PAUSE`, `SCHEDULE`, `ADMIN_HOLD`, `DATA_QUOTA_EXHAUSTED`, `TIME_LIMIT_EXPIRED`) compose with OR semantics and never accidentally overwrite each other.
- **No Root, No System Partition Edits, No Silent VPN/Proxy/CA:** Standard operation never creates a background VPN tunnel or installs certificates.
- **Same Shared Backend for Android & Web:** Both Jetpack Compose UI (`MainActivity` / `HotspotScreen` / `DnsDomainScreen` / `ClientScheduleDialog`) and the embedded REST API (`RestApiRouter` + `DnsDomainRestHandler` + `app/src/main/assets/web/`) read and mutate the same `HotspotRepository` + `AccessScheduleManager` + `DnsDomainController` + `UsageReportRepository` (Room SQLite v2).
- **3-Dimension Client State & Offline Reconnect Intent (`v0.13`):**
  - Strictly separates **Wi-Fi Association** (`ONLINE` / `OFFLINE`), **Desired Policy Intent** (`ALLOW` / `PAUSE` + `pause_reasons`), and **Native Enforcement Check** (`CONFIRMED_PAUSED`, `CONFIRMED_ACTIVE`, `UNVERIFIED`, `CALL_FAILED`, `UNSUPPORTED`).
  - **Offline Pause / Allow Reconnect:** Disconnected clients can be paused or queued for release via **Allow Reconnect** (`POST /api/v1/clients/{mac}/allow-reconnect`, returning `202 Accepted` with persistent `offline_resume_pending = true`), surviving app restart and automatically reconciling native sharing state on reconnect.
- **Per-Client Recurring Access Schedules (`v0.13`):**
  - Cross-midnight start-day attribution (e.g. `Fri 23:00 -> Sat 08:00`), OR-composed overlapping windows with UI warnings, IANA timezone + DST safety, temporary **Override (1h)** / configurable minutes, and boot/alarm reconciliation via `AccessScheduleManager` + `ScheduleAlarmReceiver`.
  - **Android 14 Schedule Timing (`Settings` & Web `Server`):** Shows exact-alarm grant status (`EXACT` via `SCHEDULE_EXACT_ALARM` vs `INEXACT_FALLBACK`), refreshes on `ON_RESUME`, and notes Samsung One UI battery-optimization impacts honestly.
- **UI Hierarchy (`v0.13`):**
  - **Android 5-Tab Bottom Navigation:** **Home**, **Clients**, **Reports**, **Server**, **Settings**.
  - **Web Hash Routes:** `#home`, `#clients`, `#clients/{mac}`, `#reports`, `#server`, `#server/about` (and `#about`), `#settings`, `#dns`, `#domains`.
  - **Server Tab:** Houses **Host Device** telemetry (battery %, charging state, **Battery Temperature** — defaulting cleanly to `Unknown`), full **Shizuku** status & Advanced Diagnostics entry, **Server Bindings** (`Bound Listener(s)` vs `Confirmed Reachable URL`, `HOTSPOT_ONLY`, `LOCALHOST_ONLY`, `SELECTED_INTERFACES`, `ALL_IPV4_INTERFACES`, `CUSTOM_ADDRESS`), Browser Pairing / Master Password / Token controls, and **About** + open-source notices.
  - **Clients & Home:** Consolidated **Used (cycle) / Available / Time remaining** (`0` = `Unlimited`; missing hardware counters = `Unavailable`, never fake `0 B`); single contextual primary action (**Pause sharing** / **Resume sharing** / **Allow Reconnect** / **Override Schedule (1h)** / **+ Add credits**, disabled while in-flight); bounded `15s` verification timeout transitioning cleanly to `FAILED` (`Unable to verify`) if Samsung telemetry does not confirm.

---

## DNS & Domain Blocking (`v0.12`)

Accessible in Android via **Settings -> DNS & Domain Blocking** and in Web via **Settings -> DNS / Domains** (`#dns`, `#domains`):

- **DNS Configuration (`DnsSettings`):**
  - Presets: **System Default**, **Google** (`8.8.8.8` / `8.8.4.4`), **Cloudflare** (`1.1.1.1` / `1.0.0.1`), **AdGuard DNS** (`94.140.14.14` / `94.140.15.15`), **Quad9** (`9.9.9.9` / `149.112.112.112`), and **Custom**.
  - Custom DNS validates IPv4/IPv6 **IP literals strictly** and rejects invalid hostnames/paths/ports without silently falling back to Google.
  - **Test DNS** distinguishes **`HOST_RESOLVER`** (host-phone `InetAddress` resolution) from **`HOTSPOT_CLIENT_DNS`** (reports honest configured/effective status unless client path is verified).
  - **Restore System DNS** stops app-owned DNS/TUN changes and restores system defaults.
- **Domain Rules Engine (`DomainNormalizer`, `DomainFilterEngine`, `DnsDomainPolicyStore`):**
  - Normalizes case, trailing dots, and IDNA ASCII (`java.net.IDN`), rejects URLs, paths, ports, IP literals, and impossible wildcards.
  - Supports `EXACT` and `INCLUDE_SUBDOMAINS` (`*.example.com` or root+subdomains) with label-boundary safety (`example.com` never matches `notexample.com`), `GLOBAL` vs MAC-verified `CLIENT` scopes, atomic `RuleSnapshot` updates with `generationId`, enable/disable toggles, JSON import/export, and **opt-in** redacted event logging.
- **Capability Probe (`DomainDnsCapabilityInspector`) & Guarded Backends:**
  - **`CONFIG_ONLY` (Default Safe Mode):** Saves DNS & domain rules with zero network mutation; clearly labeled **Configured — Not enforcing**.
  - **`SAMSUNG_NATIVE_DNS`:** Read-only probe checks `SemWifiManager` / tethering resolver hooks; remains **`UNSUPPORTED`** unless firmware exposes and verifies a real per-client resolver API.
  - **`TEST_TUN_SHIZZY_PORT` (Experimental Opt-In):** Ported bounded UDP/53 + TCP/53 parser, DNS `REFUSED` synthesizer, and plaintext HTTP `Host` / TLS `SNI` classifier from Shizzy Luna 2 behind a **Test Network TUN** backend with recovery journal (`RollbackJournal`), Tailscale/external VPN coexistence guard, and safe shutdown cleanup.

### ⚠️ Critical Warnings & Technical Limitations

1. **Test Network TUN Opt-In & Network Interruption Warning:** Activating `TEST_TUN_SHIZZY_PORT` requires **explicit operator confirmation** (both Android dialog and REST `opt_in_confirmed: true`). Switching tethering downstream/upstream preference (`setPreferTestNetworks`) and restarting the downstream tether interface **can briefly interrupt active client internet access or drop hotspot clients**.
2. **Rollback & External VPN / Tailscale Coexistence:** `TestTunDomainBackend` writes a persistent rollback journal before mutating state and restores original tethering settings on stop, failure, or recovery. If Tailscale/external VPN routing conflicts or stops passing packets, the experimental backend reports a conflict and reverts safely instead of silently disabling Tailscale.
3. **DNS & Encryption Bypass Limitations (Cannot Be Blocked Without Root/MITM):**
   - **DNS-over-HTTPS (DoH)** and **DNS-over-TLS (DoT)** / Android **Private DNS**.
   - **Encrypted Client Hello (ECH)** hiding TLS SNI.
   - **Direct IP-literal connections**, cached client DNS entries, or a **VPN running on the client device**.
   - **IPv6 bypass:** If the carrier upstream or hotspot assigns uncaptured IPv6 routes/DNS, IPv6 traffic bypasses IPv4 DNS/TUN filtering and status is reported honestly as **Partial coverage** (IPv6 is never silently broken).
4. **Honest Physical Verification Status:** Automated Robolectric/JVM tests (`UNIT`) verify rule normalization, DNS packet synthesis, rollback journaling, REST contracts, and UI state; real RF/kernel packet blocking on physical `SM-S918B` firmware remains **`PENDING_ON_DEVICE_VALIDATION`** (see `TEST_RESULTS.md`).

---

## Documentation Index

- `CHANGELOG.md` — Release history (`v0.13` schedules, offline reconnect, web redesign, plus `v0.10`–`v0.12` history)
- `TEST_RESULTS.md` — Offline Gradle Robolectric/unit test log (`70 / 70` passed), APK checksum, and `SM-S918B` real-device checklist
- `docs/REST_API.md` — REST API v1 reference & authentication guide
- `docs/openapi-v1.yaml` — OpenAPI 3.0.3 schema specification
- `docs/SECURITY_THREAT_MODEL.md` — HTTP/HTTPS threat model, CSRF, Keystore persistence, Android 14 alarms, and DNS/TUN security boundaries
