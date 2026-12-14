# Security Threat Model — Galaxy Hotspot Manager v0.10 Web Control Center & REST API

## 1. Scope & Architecture

Galaxy Hotspot Access Manager v0.10 embeds an IPv4-only HTTP/1.1 control server (`HotspotControlService` + `EmbeddedRestServer`) that serves the bundled multi-file **Control Center** web UI (`app/src/main/assets/web/{index.html,styles.css,app.js}`) and handles `/api/v1/*` requests through `HotspotRepository` (`HotspotPolicyBackend`), `UsageReportRepository` (Room SQLite), and the Shizuku UID 2000 `UserService`.

Local browsers authenticate via either:
- **Option A — Explicit In-App Pairing Approval:** 6-digit pairing verification approved on the host device inside Galaxy Hotspot Manager.
- **Option B — Administrator Master Password (`MasterPasswordManager`):** Optional operator-configured password (min 8 characters, salted **PBKDF2-HMAC-SHA256** at 120,000 iterations, no default password).

Both browser options issue short-lived revocable **`HttpOnly; SameSite=Strict`** session cookies paired with in-memory **`X-CSRF-Token`** protection. External scripts continue using Android Keystore AES-256-GCM Bearer tokens.

---

## 2. Explicit HTTP vs HTTPS Cookie & Transport Security Analysis

Because mobile clients connect directly to the local hotspot gateway (`http://<swlan0_ip>:5050/`), the embedded `ServerSocket` currently serves **plaintext HTTP/1.1 without native TLS**.

### What HTTP Cookies Can and Cannot Protect Against
- **What `HttpOnly` + `SameSite=Strict` + `X-CSRF-Token` DO protect against:**
  - **XSS cookie exfiltration:** `HttpOnly` blocks `document.cookie` access (and strict CSP `script-src 'self'; style-src 'self'` eliminates inline script execution).
  - **Cross-Site Request Forgery (CSRF):** `SameSite=Strict` prevents cross-site cookie transmission on third-party origins, AND the server additionally enforces `X-CSRF-Token` header matching (`MessageDigest.isEqual`) + strict `Origin`/`Referer` vs `Host` same-origin checks on every state-changing `POST`/`PUT`/`PATCH`/`DELETE` call.
  - **Passive Wi-Fi Hotspot Client Impersonation:** Simply being associated to the hotspot Wi-Fi subnet (`swlan0`) **never** authorizes admin access. Every browser must either complete explicit 6-digit pairing approval OR authenticate with the administrator-defined Master Password.
  - **Session Fixation & Pairing Hijack:** Pairing claim requires matching `pair_id` + 192-bit `pair_secret` + matching `remoteIp`, and issues a fresh 256-bit `ghs_...` cookie on approval.
- **What Plaintext HTTP CANNOT Protect Against (Honest Limitation):**
  - On plaintext `http://` links, the `Secure` cookie flag **cannot** be emitted without browsers refusing to store/send the cookie back to `http://<ip>:5050/`. (`RestApiRouter` emits `; Secure` automatically only when fronted by HTTPS / `X-Forwarded-Proto: https`).
  - Over direct LAN (`wlan0`) or `0.0.0.0` listeners on untrusted networks, an active on-path attacker could sniff `Cookie: ghm_session=...`, `X-CSRF-Token`, or HTTP `POST /api/v1/auth/password` payloads. Over Tailscale (`100.64.0.0/10`), traffic between Tailscale peers is encrypted inside Tailscale's WireGuard tunnel.
  - **Mitigation:** Keep default `HOTSPOT_ONLY` (`swlan0` WPA2/WPA3) or `LOCALHOST_ONLY` unless `ALL_IPV4_INTERFACES` (`0.0.0.0`) or `CUSTOM_ADDRESS` is explicitly required; keep 2-hour session lifetimes (`Max-Age=7200`); and revoke sessions on the **Server** tab whenever finished.

---

## 3. Mitigations Implemented Through v0.10

1. **Master Password Cryptography & Brute-Force Lockout (`MasterPasswordManager`):**
   - Disabled unless explicitly configured by the administrator in the Android **Server** tab; zero built-in/universal default passwords.
   - Salted **PBKDF2WithHmacSHA256** (16-byte `SecureRandom` salt, 120,000 iterations, 256-bit derived digest compared with constant-time `MessageDigest.isEqual`).
   - Only `salt + hash + iterations` are persisted (never plaintext password); web forms never prefill credentials; `StructuredDiagnosticLogger` never logs passwords.
   - Repeated failed attempts from a remote IP trigger temporary lockout (`429 RATE_LIMITED` + `Retry-After` seconds; `/api/v1/auth/session` exposes only non-secret lockout status booleans and countdown).
2. **Disabled by Default, IPv4-Only (`AF_INET`) & Explicit Interface Scope (`LocalNetworkResolver`):**
   - Server never starts automatically and binds strictly with `StandardProtocolFamily.INET` (IPv6 wildcard `::` disabled).
   - `HOTSPOT_ONLY` (default), `LOCALHOST_ONLY`, and `CUSTOM_ADDRESS` exclude carrier cellular WAN interfaces (`rmnet*`, `ccmni*`, `pdp*`, `wwan*`, `ppp*`) and public IPv4 addresses.
   - `ALL_IPV4_INTERFACES` (`0.0.0.0`) requires explicit operator opt-in and renders a persistent exposure warning banner.
3. **Strict Single-Pass MAC Path Decoding (`RestApiRouter.decodePathSegmentOnceOrNull`):**
   - Decodes only the `{mac}` segment once before regex validation (`aa:bb:cc:dd:ee:ff` lowercase), rejecting double-encoded `%253A`, invalid `%` escapes, `+`, NUL/control bytes, and decoded path separators (`/`, `\`).
4. **CSV Export Formula-Injection Neutralization (`UsageReportRepository`):**
   - Device display names, notes, and fields starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'` before RFC-4180 CSV quoting when exported via `/api/v1/reports/clients/{mac}/export?format=csv` or Android clipboard export.
5. **Session Hash & CSRF Protection (`HttpOnly` + `SameSite=Strict` + `X-CSRF-Token`):**
   - Server stores only `SHA-256(sessionCookie)` and `csrfToken`, encrypted at rest via Android Keystore AES-256-GCM (`HotspotBrowserSessionAesKey`).
   - Browser never stores Bearer tokens or CSRF tokens in `localStorage` or URL hashes.
6. **Hardened Static Asset Serving & Zero Path Traversal:**
   `RestApiRouter.sanitizeWebAssetPath` rejects `..`, `\`, NUL bytes, control chars, and invalid URL-encoded traversals under `assets/web/`. `index.html` enforces `Content-Security-Policy`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
7. **Immediate Session/Token Revocation, Rate Limiting & Log Redaction:**
   - One-tap revocation of individual sessions, **Revoke All Browser Sessions**, Bearer token rotation/revocation, 60 req/min rate limiting (`429`), 8 KB headers (`431`), 64 KB body (`413`, bounded drain to prevent TCP RST drops).

---

## 4. Residual Risks & Production TLS Upgrade Path

| Threat | Residual Risk in v0.10 | Production Mitigation |
| :--- | :--- | :--- |
| Plaintext HTTP credential/session capture on shared LAN (`wlan0`) | Medium on shared Wi-Fi LAN; low on isolated WPA2/WPA3 `swlan0` or WireGuard-encrypted Tailscale | Add Keystore ECDSA P-256 TLS (`SSLServerSocketFactory`), enabling `; Secure` cookies by default |
| Cellular reachability when `ALL_IPV4_INTERFACES` (`0.0.0.0`) is enabled | Mitigated by explicit pairing/master password + Bearer auth + rate limits + prominent UI warning | Prefer `CUSTOM_ADDRESS` bound specifically to `swlan0` or Tailscale `100.x` IP when not needing multi-NIC reachability |
| Stolen `ghm_session` cookie replay within 2h TTL | Mitigated by short 2h TTL + one-tap Revoke All in Galaxy Hotspot Manager | Bind session optionally to client fingerprint / TLS channel binding + mTLS |
| Online Master Password guessing on hotspot subnet | Mitigated by PBKDF2 (120k iterations) + per-IP failure lockout (`429 RATE_LIMITED`) | Keep Master Password high-entropy or disable Master Password when Option A in-app approval suffices |
