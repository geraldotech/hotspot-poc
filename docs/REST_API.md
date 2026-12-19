# Galaxy Hotspot Manager — REST API v1 & Embedded Web Control Center (`v0.13`)

The embedded HTTP/1.1 server hosts both the bundled **Control Center Web UI** (`assets/web/`) and **REST API v1** (`/api/v1/*`) via dynamically discovered IPv4 interfaces (`swlan0` hotspot, `127.0.0.1` loopback, `tun*`/`tailscale*` CGNAT VPN overlay, explicit `SELECTED_INTERFACES`, custom local IPv4, or explicit IPv4-only `0.0.0.0`).

All mutations, pause reasons, recurring schedules, DNS/domain policies, enforcement controls, host telemetry, and usage reports operate through the **same shared `HotspotPolicyBackend` (`HotspotRepository`)**, `AccessScheduleManager`, and **Room SQLite reporting store (`UsageReportRepository`)** as the Android Jetpack Compose UI.

---

## 1. Server Lifecycle, Bundled Web Assets & Bind Modes

- **Disabled by default.** Start or stop the server from the **Server** tab or **Home** tab quick card.
- **Bundled Multi-File Web Assets (`app/src/main/assets/web/`):**
  - `GET /` / `GET /index.html` → `web/index.html` (`Content-Type: text/html; charset=utf-8`, `Cache-Control: no-cache, must-revalidate`)
  - `GET /styles.css` → `web/styles.css` (`Content-Type: text/css; charset=utf-8`, `Cache-Control: no-cache, must-revalidate`)
  - `GET /app.js` → `web/app.js` (`Content-Type: application/javascript; charset=utf-8`, `Cache-Control: no-cache, must-revalidate`)
  - Zero external CDNs, zero inline `<script>`/`<style>` blocks (strict CSP `script-src 'self'; style-src 'self'`), zero hardcoded IP addresses, and relative same-origin `/api/v1/*` requests.
- **Hash-Based Web Navigation (Bookmarks & Browser Back/Forward):**
  - `#home`, `#clients`, `#clients/{urlEncodedMac}`, `#reports`, `#server`, `#server/about` (and `#about`), `#settings`, `#dns`, `#domains`
- Runs inside a persistent Android 14+ `specialUse` Foreground Service (`HotspotControlService`).
- **Bind Modes:** `HOTSPOT_ONLY` (default `swlan0`), `LOCALHOST_ONLY` (`127.0.0.1`), `SELECTED_INTERFACES` (independent IPv4 sockets + `listener_outcomes`), `ALL_IPV4_INTERFACES` (`0.0.0.0` IPv4-only with security warning), and `CUSTOM_ADDRESS` (rejects cellular WAN and public/multicast IPs). Listener output explicitly distinguishes **bound** listeners (`listener_outcomes`) from **confirmed reachable** URLs.

---

## 2. Authentication, Pairing & Transport Limits

- **Option A — Explicit 6-Digit In-App Browser Pairing:** `GET /api/v1/auth/session`, `POST /api/v1/auth/pair/request`, `POST /api/v1/auth/pair/claim` (`"Authorize this browser in Galaxy Hotspot Manager."`).
- **Option B — Administrator-Defined Master Password:** `POST /api/v1/auth/password` (salted PBKDF2-HMAC-SHA256 at 120,000 iterations, zero default password, `429 RATE_LIMITED` brute-force lockout).
- **Fail-Closed Keystore Persistence (`BrowserSessionManager`):** Stores hashed session cookies in Android Keystore AES-256-GCM; transitions cleanly to `EPHEMERAL_MEMORY_ONLY` if Keystore is unavailable.
- **Session Cookie + CSRF Defense:** `HttpOnly; SameSite=Strict` cookie (`ghm_session`) + mandatory `X-CSRF-Token` and same-origin `Origin`/`Referer` verification on every `POST`, `PUT`, `PATCH`, and `DELETE` mutation.
- **Bearer Token Auth:** `Authorization: Bearer <HOTSPOT_TOKEN>` for external automation scripts / cURL.
- **Hardening Caps:** 60 req / 60s per remote IP (`429`), stricter 12 req / 10s rate limit on expensive DNS/capability probes, 8 KB max headers (`431`), 64 KB max JSON body (`413`), and CORS disabled by default (`403 CORS_DISABLED`).

---

## 3. 3-Dimension Pause State Machine, Offline Reconnect & Access Schedules (`v0.13`)

- **3-Dimension Client State:**
  - `association`: `ONLINE` | `OFFLINE` | `UNKNOWN`
  - `desired_access` / `desired_state` + `pause_reasons`: `MANUAL_PAUSE`, `SCHEDULE`, `ADMIN_HOLD`, `DATA_QUOTA_EXHAUSTED`, `TIME_LIMIT_EXPIRED`
  - `native_enforcement`: `CONFIRMED_PAUSED` | `CONFIRMED_ACTIVE` | `UNVERIFIED` | `CALL_FAILED` | `UNSUPPORTED`
- **Offline Pause & `Allow Reconnect` (`202 Accepted`):**
  - Repeating `POST /api/v1/clients/{mac}/pause` on an `OFFLINE` client is idempotent (never `409`).
  - Calling `POST /api/v1/clients/{mac}/allow-reconnect` (or `resume` when no other blocking reason remains) on an `OFFLINE` client persists `desired_state = ACTIVE` and `offline_resume_pending = true`, returning **`202 Accepted`** with `policy_saved = "VERIFIED"`, `policy_saved_bool = true`, `native_verification`, and `verification_timestamp`; native release verifies automatically when the client re-associates.
- **Per-Client Recurring Access Schedules:**
  - `GET /api/v1/clients/{mac}/schedules` — Returns `summary` (`currently_paused_by_schedule`, `next_transition`, `precision_mode`), overlap `warnings`, and `schedules` array.
  - `PUT /api/v1/clients/{mac}/schedules` — Replaces per-client schedule windows (accepts `"schedules"` or `"windows"` array, up to 16 windows; validates HH:mm, `days_of_week` `1..7`, and IANA `timezone`, returning `422` on invalid zones or equal start/end when `full_day_24h = false`). Supports cross-midnight windows (`23:00`–`08:00`) attributed by start weekday.
  - `DELETE /api/v1/clients/{mac}/schedules` — Clears all schedules for `{mac}` and clears `PauseReason.SCHEDULE`.
  - `POST /api/v1/clients/{mac}/schedules/override` — Temporarily overrides active schedule pause (`override_minutes` 1..1440, default `60`, optional `reason`, or `{"clear": true}`).
- **Status Telemetry (`GET /api/v1/status`):** Includes `schedule_precision` (`EXACT` | `INEXACT_FALLBACK`), `exact_alarm_granted`, and `next_schedule_transition`.
- **Pause State Machine (`operational_status`):** `ACTIVE`, `PAUSE_REQUESTED`, `PAUSE_APPLIED_VERIFIED`, `RESUME_REQUESTED`, `RESUME_APPLIED_VERIFIED`, `UNKNOWN`, `FAILED` with bounded **15-second verification timeout**. Granting credits or resetting usage never cancels `MANUAL_PAUSE` or `ADMIN_HOLD`; `POST /resume` returns **`409 POLICY_LIMIT_STILL_ACTIVE`** if quota/time/admin hold remains blocking.
- **Quota & Telemetry Clarity:** `quota_mb = 0` or `null` means **Unlimited** (`remaining_bytes = null`, never misleading `0 B`). Missing Samsung hardware counters report `consumed_bytes = null`, `telemetry_unavailable = true` (shown as **Unavailable**).

---

## 4. DNS, Domain Blocking & Host Telemetry (`v0.12`)

### 4.1 Warnings & Limitations Returned in API Responses
- **`CONFIG_ONLY` (default):** Saving DNS presets or domain rules never mutates network routing; `enforcement_status.state` reports `NOT_ENFORCED` / `SAVED_CONFIG_ONLY`.
- **`TEST_TUN_SHIZZY_PORT` (`OPT_IN_REQUIRED`):** Calling `POST /api/v1/domains/enforcement/start` with `"mode": "TEST_TUN_SHIZZY_PORT"` **requires** `"opt_in_confirmed": true`; otherwise the server returns **HTTP `409 Conflict` (`OPT_IN_REQUIRED`)**. Activating Test Network TUN can briefly interrupt client hotspot traffic while switching tethering upstream preference; stopping/failing restores the rollback journal and preserves Tailscale.
- **Bypass Limitations:** `enforcement_status.limitations` explicitly documents that encrypted DNS (**DoH / DoT / Private DNS**), **ECH**, **direct IP connections**, **client VPNs**, and uncaptured **IPv6** paths are not intercepted.

### 4.2 v0.12 Endpoint Reference
- `GET /api/v1/server/host-device` — Battery percentage (`battery_percent`, `battery_percent_label`), `charging_state`, and **Battery Temperature** (`battery_temperature_celsius`, `battery_temperature_label` — defaults to `"Unknown"` when unavailable).
- `GET /api/v1/dns/config` — Returns active `dns` config, full `presets` catalog (`SYSTEM`, `GOOGLE`, `CLOUDFLARE`, `ADGUARD`, `QUAD9`, `CUSTOM`), and `enforcement_status`.
- `PUT /api/v1/dns/config` — Validates and saves DNS preset or custom IPv4/IPv6 **IP literals** (`400`/`422` on invalid IPs; never falls back silently to Google).
- `POST /api/v1/dns/restore` — Restores `SYSTEM` DNS and stops app-owned domain enforcement with rollback.
- `POST /api/v1/dns/test` — Runs DNS resolution check (`{"target": "HOST_RESOLVER" | "HOTSPOT_CLIENT_DNS", "hostname": "example.com"}`) and identifies whether host resolver vs client hotspot path was checked (rate-limited).
- `GET /api/v1/dns/status` — Unified DNS settings, rule counts, `rule_generation_id`, `capability_probe`, `enforcement_status`, and `last_dns_test`.
- `GET /api/v1/domains/rules` — Lists persisted domain rules (`GLOBAL` / `CLIENT`, `EXACT` / `INCLUDE_SUBDOMAINS`), `global_blocking_enabled`, and `generation_id`.
- `POST /api/v1/domains/rules` — Validates and creates a domain rule (returns `201 Created`; rejects URLs, paths, ports, IP literals, duplicates, and malformed IDNs).
- `PUT /api/v1/domains/rules/{ruleId}` & `DELETE /api/v1/domains/rules/{ruleId}` — Updates or removes an existing rule atomically.
- `GET /api/v1/domains/rules/export` & `POST /api/v1/domains/rules/import` — Exports/imports rule JSON (bounded to 64 KB & max 250 rules).
- `PUT /api/v1/domains/toggle` — Updates `global_blocking_enabled` and/or opt-in `event_logging_opt_in`.
- `POST /api/v1/domains/probe` — Runs read-only capability probe (`SemWifiManager`, `TestNetworkManager`, `setPreferTestNetworks`, upstream/downstream & Tailscale detection; rate-limited).
- `POST /api/v1/domains/enforcement/start` — Applies `CONFIG_ONLY`, `AUTO`, `SAMSUNG_NATIVE_DNS` (honest `UNSUPPORTED` if unavailable), or `TEST_TUN_SHIZZY_PORT` (requires `"opt_in_confirmed": true`).
- `POST /api/v1/domains/enforcement/stop` — Idempotent stop & rollback restoration.
- `GET /api/v1/domains/events` (`?limit=50`) & `DELETE /api/v1/domains/events` — Retrieves or clears opt-in domain filter events.

---

## 5. Existing v0.6–v0.11 Endpoints (Preserved)

- **Auth & Info:** `GET /api/v1/auth/session`, `POST /api/v1/auth/pair/{request,claim}`, `POST /api/v1/auth/password`, `POST /api/v1/auth/logout`, `GET /api/v1/status`, `GET /api/v1/settings/enforcement-mode` (`GET`/`PUT`), `GET /api/v1/about`, `GET /api/v1/events`.
- **Clients, Schedules & Policies:** `GET /api/v1/clients`, `GET /api/v1/clients/{mac}`, `POST|PUT|PATCH /api/v1/clients/{mac}/rename`, `GET /api/v1/clients/{mac}/usage`, `GET|PUT|DELETE /api/v1/clients/{mac}/policy`, `POST /api/v1/clients/{mac}/policy/reset`, `POST /api/v1/clients/{mac}/reset-usage`, `POST /api/v1/clients/{mac}/credits`, `POST /api/v1/clients/{mac}/pause`, `POST /api/v1/clients/{mac}/resume`, `POST /api/v1/clients/{mac}/allow-reconnect`, `GET|PUT|DELETE /api/v1/clients/{mac}/schedules`, `POST /api/v1/clients/{mac}/schedules/override`.
- **Reports:** `GET /api/v1/reports/summary`, `GET /api/v1/reports/clients/{mac}`, `GET /api/v1/reports/clients/{mac}/export?format=csv|json`.

```bash
# Example: Validate & save Cloudflare DNS, add a domain rule, and run a read-only capability probe
curl -sS -X PUT \
  -H "Authorization: Bearer $HOTSPOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"preset": "CLOUDFLARE"}' \
  "$HOST/api/v1/dns/config"

curl -sS -X POST \
  -H "Authorization: Bearer $HOTSPOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "match_mode": "INCLUDE_SUBDOMAINS", "scope": "GLOBAL"}' \
  "$HOST/api/v1/domains/rules"

curl -sS -X POST \
  -H "Authorization: Bearer $HOTSPOT_TOKEN" \
  "$HOST/api/v1/domains/probe"
```
