# Security Threat Model — Galaxy Hotspot Manager v0.13 Web Control Center, REST API, Schedules & DNS/Domain Filtering

## 1. Scope & Architecture

Galaxy Hotspot Manager v0.13 embeds an IPv4-only HTTP/1.1 control server (`HotspotControlService` + `EmbeddedRestServer`) serving the redesigned multi-file **Control Center** web UI (`app/src/main/assets/web/{index.html,styles.css,app.js}`) and `/api/v1/*` REST routes backed by `HotspotRepository` (`HotspotPolicyBackend`), `AccessScheduleManager`, `DnsDomainController`, `UsageReportRepository` (Room SQLite v2), and Shizuku UID 2000 `UserService`.

Local browsers authenticate via either:
- **Option A — Explicit In-App Pairing Approval:** 6-digit pairing verification approved on the host device inside Galaxy Hotspot Manager.
- **Option B — Administrator Master Password (`MasterPasswordManager`):** Optional operator-configured password (min 8 chars, salted **PBKDF2-HMAC-SHA256** at 120,000 iterations, zero default password).

Both browser options issue short-lived revocable **`HttpOnly; SameSite=Strict`** session cookies paired with in-memory **`X-CSRF-Token`** protection. External scripts continue using Android Keystore AES-256-GCM Bearer tokens.

---

## 2. Explicit HTTP vs HTTPS Cookie & Transport Security Analysis

Because mobile clients connect directly to the local hotspot gateway (`http://<swlan0_ip>:5050/`), the embedded `ServerSocket` currently serves **plaintext HTTP/1.1 without native TLS**.

- **Protected by `HttpOnly` + `SameSite=Strict` + `X-CSRF-Token` + CSP:**
  - Blocks `document.cookie` exfiltration and inline script XSS (`script-src 'self'; style-src 'self'`).
  - Blocks cross-site mutations via `SameSite=Strict`, `X-CSRF-Token` (`MessageDigest.isEqual`), and `Origin`/`Referer` vs `Host` same-origin checks.
  - Prevents passive Wi-Fi client impersonation (Wi-Fi association never grants admin access).
- **Honest Plaintext HTTP Limitation:**
  - Without TLS, `; Secure` cannot be set on direct `http://` links, and active on-path sniffing on untrusted shared LANs (`wlan0` or `0.0.0.0`) remains a threat. Prefer `HOTSPOT_ONLY` (`swlan0`), `LOCALHOST_ONLY`, or `SELECTED_INTERFACES` (`swlan0` + WireGuard-encrypted Tailscale `100.64.0.0/10`) and revoke sessions when done.

---

## 3. Security & Reliability Controls (`v0.11` Preserved + `v0.12` Additions)

1. **Fail-Closed Keystore Session Persistence (`BrowserSessionManager`):** Encrypts session hashes strictly with Android Keystore AES-256-GCM (`HotspotBrowserSessionAesKey`), falling back cleanly to `EPHEMERAL_MEMORY_ONLY` (never plaintext Base64 on disk).
2. **Independent `PauseReason` Precedence & Bounded `15s` Verification:** Prevents quota/credit mutations from overriding `MANUAL_PAUSE` / `ADMIN_HOLD` (`409 POLICY_LIMIT_STILL_ACTIVE`) and stops misleading indefinite `Applying Pause` states after `15s`.
3. **DNS/Domain Input Validation & Caps (`DomainNormalizer`, `DnsDomainRestHandler`):**
   - Custom DNS rejects hostnames/paths/ports and allows only validated IPv4/IPv6 IP literals without silently selecting Google.
   - Domain rules reject URLs, paths, ports, IP literals, malformed IDNs, oversized inputs (>260 chars), and excessive imports (>250 rules or >64 KB JSON).
   - Expensive `POST /api/v1/dns/test` and `POST /api/v1/domains/probe` endpoints are independently rate-limited (`12` requests / `10s` per IP -> `429 RATE_LIMITED`).
4. **Explicit Opt-In Gate & Rollback for Test Network TUN (`TEST_TUN_SHIZZY_PORT`):**
   - Disabled by default (`CONFIG_ONLY`). Starting `TEST_TUN_SHIZZY_PORT` without explicit confirmation returns `409 OPT_IN_REQUIRED` in REST and requires an explicit warning dialog in Android/Web UI.
   - Never creates a silent Android `VpnService`, never installs any root/user CA certificate, never performs TLS MITM, and writes a recovery journal (`RollbackJournal`) before changing tethering state so stop/failure/recovery restores prior `setPreferTestNetworks` settings and leaves Tailscale intact.
5. **Opt-In Redacted Domain Event History:** Domain filter event logging is **disabled by default** (`eventLoggingOptIn = false`) so browsing history is not collected passively; users can opt in, clear, or inspect capped logs (`<= 200` events).
6. **External Source Keystore Hygiene:** The external Shizzy Luna 2 public repository included `my-upload-key.jks` and release-signing configuration; **no keystores, passwords, signing configs, or `.so`/APK artifacts from that source repo exist anywhere in this project**. Treat the external repository's upload keystore as compromised for repository owner rotation review.
7. **v0.13 Web Asset Caching, Offline Intent & Android 14 Schedule Boundaries:**
   - All static web assets (`/`, `/index.html`, `/styles.css`, `/app.js`) emit `Cache-Control: no-cache, must-revalidate` so browser clients do not retain stale auth/CSRF UI logic across APK upgrades.
   - `POST /api/v1/clients/{mac}/allow-reconnect` and `/schedules*` routes enforce identical Bearer / cookie+CSRF+same-origin authorization; MAC path segments remain single-pass validated and `ScheduleEvaluator` rejects unknown IANA timezones cleanly.
   - `SCHEDULE_EXACT_ALARM` and `RECEIVE_BOOT_COMPLETED` operate strictly on locally persisted schedule windows without external network calls. When Android 14 revokes or denies `SCHEDULE_EXACT_ALARM`, the app never crashes or misreports timing accuracy: it displays `INEXACT_FALLBACK` and relies on inexact alarms plus catch-up evaluation on hotspot/screen activity (subject to Samsung One UI battery optimization settings).

---

## 4. Known DNS/Domain Filtering Bypass Vectors (Honest Boundaries)

| Bypass / Edge Case | Behavior in `v0.12` |
|---|---|
| **DoH / DoT / Android Private DNS** | Encrypted DNS bypasses UDP/TCP port 53 inspection unless TLS SNI / HTTP Host on plaintext port 80/443 is separately visible inside an active TUN session; never intercepted via CA MITM |
| **Encrypted Client Hello (ECH)** | Hides TLS SNI on the wire; domain matching by SNI cannot inspect ECH-protected ServerName |
| **Direct IP Connections / Cached DNS** | Connecting directly to raw IP addresses or using cached client DNS answers bypasses domain-name matching |
| **VPN on Client Device** | Tunnel traffic inside a client-side VPN bypasses hotspot DNS/SNI visibility completely |
| **Uncaptured IPv6 Routes** | Reported honestly as `Partial coverage` when IPv6 bypasses the active filter path rather than silently breaking IPv6 |
