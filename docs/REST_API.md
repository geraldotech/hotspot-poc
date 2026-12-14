# Galaxy Hotspot Manager — REST API v1 & Embedded Web Control Center (v0.10)

The embedded HTTP/1.1 server hosts both the bundled **Control Center Web UI** (`assets/web/`) and **REST API v1** (`/api/v1/*`) via dynamically discovered IPv4 interfaces (`swlan0` hotspot, `127.0.0.1` loopback, `tun*`/`tailscale*` CGNAT VPN overlay, custom local IPv4, or explicit IPv4-only `0.0.0.0`).

All mutations and reports execute through the **same shared `HotspotPolicyBackend` (`HotspotRepository`)** and **Room SQLite reporting store (`UsageReportRepository`)** as the Android Jetpack Compose UI and automated quota/timer expiration checks.

---

## 1. Server Lifecycle, Bundled Web Assets & Hash Routing

- **Disabled by default.** Start or stop the server from the **Server** tab or **Home** tab quick card.
- **Bundled Multi-File Web Assets (`app/src/main/assets/web/`):**
  - `GET /` / `GET /index.html` → `web/index.html` (`Content-Type: text/html; charset=utf-8`)
  - `GET /styles.css` → `web/styles.css` (`Content-Type: text/css; charset=utf-8`)
  - `GET /app.js` → `web/app.js` (`Content-Type: application/javascript; charset=utf-8`)
  - Zero external CDNs, zero inline `<script>`/`<style>` blocks (CSP: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:`), and zero hardcoded IP addresses or embedded secrets.
  - All dashboard calls use relative same-origin paths (`/api/v1/*`).
- **Hash-Based Web Navigation (Bookmarks & Browser Back/Forward):**
  - `#home`, `#clients`, `#clients/{urlEncodedMac}`, `#reports`, `#server`, `#settings`, `#about`
  - Never stores tokens, passwords, or CSRF secrets in URLs or `localStorage`.
- Runs inside a persistent Android 14+ `specialUse` Foreground Service (`HotspotControlService`).
- **Bind Modes:**
  - `HOTSPOT_ONLY` (default): dynamically detects the active hotspot downstream interface (`swlan0` or equivalent `ap`/`wlan` downstream subnet) via `LocalNetworkResolver`.
  - `LOCALHOST_ONLY`: binds strictly to `127.0.0.1` (`lo`).
  - `ALL_IPV4_INTERFACES`: binds explicitly to `0.0.0.0` (strictly IPv4-only via `StandardProtocolFamily.INET`, IPv6 disabled). Displays an explicit security warning banner in the Android UI.
  - `CUSTOM_ADDRESS`: binds to a user-entered local private/CGNAT IPv4 address while still rejecting cellular WAN (`rmnet*`, `ccmni*`) and public/link-local/multicast IPs.

---

## 2. Browser Session Authentication (Option A & Option B) + Bearer Token

### 2.1 Option A — Explicit 6-Digit In-App Browser Pairing
Being connected to the hotspot Wi-Fi **never** grants automatic administrative access:
1. **`GET /api/v1/auth/session`:** Checks existing `HttpOnly` cookie (`ghm_session`) and returns `{ authenticated, master_password_configured, master_password_lockout_active, master_password_retry_after_seconds, app_version, csrf_token?, ... }`.
2. **`POST /api/v1/auth/pair/request`:** Submits `{ "browser_label": "Chrome · Notebook" }` and receives a 6-digit `verification_code` + single-use `pair_secret` + `pair_id` with prompt `"Authorize this browser in Galaxy Hotspot Manager."`
3. **In-App Operator Approval:** Operator taps **Approve** or **Deny** on the Android host.
4. **`POST /api/v1/auth/pair/claim`:** Atomically consumes the approved pairing and sets `Set-Cookie: ghm_session=...; Path=/; HttpOnly; SameSite=Strict; Max-Age=7200` plus JSON `csrf_token` held strictly in JS memory.

### 2.2 Option B — Administrator-Defined Master Password
- Optional administrator password configured in the Android **Server** tab (minimum 8 characters, stored only as a random-salt **PBKDF2-HMAC-SHA256** hash at 120,000 iterations; zero default password).
- **`POST /api/v1/auth/password`:** Body `{"password": "...", "browser_label": "Firefox · Desktop"}`.
  - On match: issues the same revocable `HttpOnly; SameSite=Strict` session cookie (`ghm_session`) + in-memory `csrf_token` (`auth_method: "master_password"`).
  - On repeated wrong attempts (5+ failures per remote IP window): returns HTTP `429 RATE_LIMITED` with `Retry-After` lockout cooldown.
- **CSRF Defense on Mutations (`POST`, `PUT`, `PATCH`, `DELETE`):** Cookie-authenticated mutations require `X-CSRF-Token` matching the active session plus strict `Origin`/`Referer` vs `Host` same-origin validation.
- **Logout (`POST /api/v1/auth/logout`) & Revocation:** Revokes the active session and clears `ghm_session`.

### 2.3 External Script / cURL Bearer Authentication
External automation scripts continue using the Android Keystore AES-256-GCM Bearer token (`Authorization: Bearer <HOTSPOT_TOKEN>`).
- **Rate Limit:** 60 requests per 60 seconds per remote IP (`429 Too Many Requests` + `Retry-After`).
- **Body / Header Limits:** 8 KB max headers (`431`), 64 KB max body (`413`).
- **CORS:** Disabled by default (`OPTIONS` returns `403 CORS_DISABLED`).

---

## 3. Device Names, Policy Limits (`0` = Unlimited) & 30-Day Reports

- **Device Display Names:** `custom_name` (user-defined alias keyed by MAC) is stored separately from `detected_name` (DHCP/Samsung hostname). `device_name` reflects `custom_name ?: detected_name ?: fallback`, and rediscovery never overwrites `custom_name`.
- **Quota & Time Semantics (`0` or `null` = Unlimited):**
  - `PUT /api/v1/clients/{mac}/policy` accepts `quota_mb >= 0` and `time_minutes >= 0` (`0` or `null` clears the base cap).
  - Changing limits **preserves `quota_baseline_bytes` and `bonus_credit_mb`/`bonus_credit_minutes`**.
  - Reducing `effective_quota_mb` below already-consumed tracked usage immediately triggers expiration and Pause Sharing.
  - `POST /api/v1/clients/{mac}/reset-usage` resets the tracked usage baseline to the current raw counter without erasing 30-day historical reports, and automatically resumes if the client was quota-exhausted.
  - `DELETE /api/v1/clients/{mac}/policy` or `POST /api/v1/clients/{mac}/policy/reset` clears quota/time limits and bonus credits while preserving unrelated manual pauses.
- **Room SQLite 30-Day Reports:** Persists per-client traffic deltas split by `CELLULAR` vs `WIFI_SHARING` upstream mode across restarts and counter resets, plus lifecycle events, with CSV (formula-injection safe) and JSON export.

---

## 4. Endpoint Reference

All `{mac}` path parameters accept both unencoded (`aa:bb:cc:dd:ee:ff`) and single-pass URL-encoded colons (`aa%3Abb%3Acc%3Add%3Aee%3Aff`, case-insensitive, normalized to lowercase). Double-encoded (`%253A`), malformed percent escapes, decoded slashes (`/` or `\`), NUL/control bytes, and `+` are rejected with HTTP `400 INVALID_MAC`.

### Authentication & Metadata
- `GET /api/v1/auth/session`
- `POST /api/v1/auth/pair/request`
- `POST /api/v1/auth/pair/claim`
- `POST /api/v1/auth/password`
- `POST /api/v1/auth/logout`
- `GET /api/v1/status`
- `GET /api/v1/about` — Synchronized `version_name`, `version_code`, `build_type`, `application_id`, Android SDK/release, Shizuku status, and open-source notices
- `GET /api/v1/events?limit=25&category=PAUSE_VERIFY`

### Clients, Naming, Policies & Enforcement
- `GET /api/v1/clients`
- `GET /api/v1/clients/{mac}`
- `POST|PUT|PATCH /api/v1/clients/{mac}/rename` (body: `{"custom_name": "Work Laptop"}` or `""` to revert to `detected_name`)
- `GET /api/v1/clients/{mac}/usage`
- `GET /api/v1/clients/{mac}/policy`
- `PUT /api/v1/clients/{mac}/policy` (body: `{"quota_mb": 100, "time_minutes": 60, "enabled": true}`; `0` or `null` = unlimited)
- `DELETE /api/v1/clients/{mac}/policy` — Reset policy limits to unlimited default
- `POST /api/v1/clients/{mac}/policy/reset` — Reset policy limits to unlimited default (POST alias)
- `POST /api/v1/clients/{mac}/reset-usage` — Reset tracked cycle consumption baseline to 0
- `POST /api/v1/clients/{mac}/credits` (body: `{"data_mb": 250, "time_minutes": 30}`)
- `POST /api/v1/clients/{mac}/pause` (body: `{"reason": "operator_pause"}`)
- `POST /api/v1/clients/{mac}/resume` (body: `{"reason": "operator_resume"}`)

### 30-Day Usage Reports & Exports
- `GET /api/v1/reports/summary?days=30` (or `?from=YYYY-MM-DD&to=YYYY-MM-DD`)
- `GET /api/v1/reports/clients/{mac}?days=30` (or `?from=YYYY-MM-DD&to=YYYY-MM-DD`)
- `GET /api/v1/reports/clients/{mac}/export?format=csv|json&days=30` (or `&from=YYYY-MM-DD&to=YYYY-MM-DD`)

```bash
curl -sS -X POST \
  -H "Authorization: Bearer $HOTSPOT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"custom_name": "Work Laptop"}' \
  "$HOST/api/v1/clients/aa:bb:cc:dd:ee:01/rename"
```

---

## 5. Combined Operational Status & Honest Verification Fields

Every client payload and mutation response exposes unified UX labels alongside raw platform verification stages:
- `operational_status`: `active`, `paused`, `applying_pause`, `applying_resume`, `failed`, or `unknown`
- `operational_label`: Human-readable combined badge (`Active`, `Paused`, `Applying Pause`, `Applying Resume`, `Failed`, `Unknown`)
- `desired_state`: `ACTIVE` or `PAUSED`
- `policy_saved`: `VERIFIED`
- `invocation_result.status`: `NOT_REQUESTED`, `CALL_SUCCEEDED`, `CALL_FAILED`, `PERMISSION_DENIED`, or `UNAVAILABLE`
- `observed_native_state`: `PAUSED_VERIFIED`, `SHARING_ACTIVE`, `CALL_SUCCEEDED_PAUSE_UNVERIFIED`, etc.
- `client_connectivity_verified`: `WIFI_ASSOCIATED_TRAFFIC_FLOWING`, `WIFI_ASSOCIATED_TRAFFIC_IDLE`, `WIFI_ASSOCIATED_COUNTER_UNAVAILABLE`, `WIFI_DISCONNECTED`
- `enforcement_status`: `VERIFIED_PAUSED`, `VERIFIED_ACTIVE`, `APPLIED_UNVERIFIED`, `NOT_ENFORCED`, `FAILED`, `UNSUPPORTED`
- `latency_ms`: `{ api_call, native_pause_observed, quota_to_api, api_to_traffic_stall }`
