# Test Results — Galaxy Hotspot Access Manager v0.10

**Artifact:** `/GalaxyHotspotManager-POC-v0.10.apk` (`versionCode = 10`, `versionName = "0.10"`, `applicationId = com.aistudio.hotspotpoc.kxmpzq`)  
**APK Byte Size:** `19349234` bytes  
**APK SHA-256:** `d37ffc0698b005246f34c28f11d832c412f6bfe378e57380e848299daef7f2db`  
**Bundled Assets Verified in APK:**
- `assets/web/index.html` (`18740` bytes)
- `assets/web/styles.css` (`16699` bytes)
- `assets/web/app.js` (`62590` bytes)

**Build & Test Command:** `./gradlew :app:testDebugUnitTest :app:assembleDebug --console=plain` (offline Robolectric SDK 36)  
**Documentation Artifacts:** `/docs/openapi-v1.yaml`, `/docs/REST_API.md`, `/docs/SECURITY_THREAT_MODEL.md`  
**Physical Device Status:** No physical Samsung Galaxy S23 Ultra (`SM-S918B`) or ADB emulator is attached in this cloud build environment. Real-device validation on a physical hotspot client over `swlan0`, live Tailscale `100.64.0.0/10` / userspace VPN peer reachability, and One UI `SemWifiManager` hardware enforcement remain `PENDING_ON_DEVICE_VALIDATION`.

---

## 1. Automated Local JVM, Loopback HTTP & Robolectric Suite (`47 / 47` Passed)

Executed offline against Robolectric SDK 36 with `0` failures, `0` errors, and `0` skipped tests. Privileged Binder calls use `FakePrivilegedService` in Robolectric, while the embedded HTTP/1.1 server tests exercise real TCP sockets (`HttpURLConnection` + raw TCP `Socket`) over `127.0.0.1` serving the real APK `assets/web/` bundle:

| Test Suite | Tests | Passed | Failed | Skipped | Key Verified Coverage |
|---|---:|---:|---:|---:|---|
| `com.example.HotspotV010RegressionTest` | 6 | 6 | 0 | 0 | **v0.10 End-to-End Regressions:** Device display-name alias persistence by MAC across rediscovery + `POST`/`PATCH /api/v1/clients/{mac}/rename` (URL-encoded & clear-to-detected); Option B salted PBKDF2-HMAC-SHA256 Master Password auth (`POST /api/v1/auth/password`), zero plaintext storage/leakage, brute-force `429 RATE_LIMITED` + `Retry-After` lockout, `HttpOnly; SameSite=Strict` + `X-CSRF-Token` session flow; quota `0` = unlimited semantics, baseline preservation on limit updates, immediate exhaustion & Pause Sharing when reducing quota below consumed usage, `POST /reset-usage`, `DELETE /policy`, unrelated manual-pause preservation; Room SQLite 30-day multi-day Cellular vs Wi-Fi Sharing split, counter-reset monotonicity, lifecycle events, CSV formula-injection neutralization, empty-window handling, `400 INVALID_QUERY` & `/export?format=csv\|json`; web asset hash routing & generic pairing copy (zero hardcoded device model or `"Not Verified"` / `"Não verificado"` labels), `GET /api/v1/about`, `ClientOperationalStatus`; Compose UI tests for `ReportsTabContent`, `ClientPolicyDialog` Unlimited/Reset Baseline controls, `ServerTabContent` Master Password card, and `SettingsTabContent` About card |
| `com.example.HotspotV06RestAndPolicyTest` | 15 | 15 | 0 | 0 | **v0.7–v0.9 Coverage Preserved:** Single-pass URL-encoded (`00%3Aa5%3A54%3A56%3Ad0%3Ad3`) & unencoded MAC routing across all `/clients/{mac}` endpoints; malformed escape rejection (`400 INVALID_MAC`); `ALL_IPV4_INTERFACES` (`0.0.0.0`, IPv4-only / `ipv6_disabled = true`, active listeners, `Hotspot`/`Tailscale`/`Localhost` `access_urls`); `LocalNetworkResolver` Tailscale `tun0` (`100.64.0.0/10`) vs cellular exclusion; `CUSTOM_ADDRESS` & legacy `SPECIFIC_INTERFACE` migration; `restartRequired`; Compose `ServerTab` pairing & multi-interface UI; `assets/web/` CSP, `X-Frame-Options: DENY`, path traversal rejection; approved-browser 6-digit pairing & `HttpOnly; SameSite=Strict` + `X-CSRF-Token` sessions; Keystore Bearer auth; strict CORS (`403 CORS_DISABLED`); `RateLimiter` (`429`); oversized body (`413`, graceful socket drain); per-MAC mutex concurrency |
| `com.example.HotspotPocRobolectricTest` | 24 | 24 | 0 | 0 | Passphrase log redaction; Scope A/B/C structured export formatting (`v0.10`); `VerificationMonitor`; `ConfigBackupStore`; `ClientPolicyStore` persistence & legacy migration; `PolicyReconcileLogic` race guard & circuit breaker; `SamsungSemWifiTelemetry` MAC/counter/dumpsys parsing; `SoftApPrivilegedService` attribution & probes; `PauseStateDiffEngine`; Compose client cards & policy dialogs |
| `com.example.ExampleRobolectricTest` | 1 | 1 | 0 | 0 | Context resource lookup (`app_name = "Hotspot POC"`) |
| `com.example.ExampleUnitTest` | 1 | 1 | 0 | 0 | JVM baseline assertion |
| **Total** | **47** | **47** | **0** | **0** | **All automated tests passed** |

---

## 2. v0.10 Verification Matrix (Container-Verified vs. Physical Device Pending)

| Area | Target Behavior | Automated Local Coverage | On-Device Status (`SM-S918B`) |
|---|---|---|---|
| **Device Display Names** | Custom display alias persisted by MAC across rediscovery without overwriting `detected_name`; editable in Android UI & Web Dashboard (`POST`/`PUT`/`PATCH /api/v1/clients/{mac}/rename`) | Verified end-to-end across `BackupStore`, `HotspotRepository`, `RestApiRouter`, and web client cards/reports | **PENDING_ON_DEVICE_VALIDATION** |
| **Dual Browser Auth (Pairing + Master Password)** | Generic `"Authorize this browser in Galaxy Hotspot Manager."` pairing UX + optional salted PBKDF2-HMAC-SHA256 Master Password (`POST /api/v1/auth/password`) with per-IP `429 RATE_LIMITED` lockout and zero plaintext secrets | Verified `MasterPasswordManager`, DataStore binary non-plaintext check, brute-force lockout, `HttpOnly` cookie + `X-CSRF-Token`, and Compose UI card | **PENDING_ON_DEVICE_VALIDATION** |
| **Unified Operational Status & Terminology** | Combined `operational_status` (`ACTIVE`, `PAUSED`, `APPLYING_PAUSE`, `APPLYING_RESUME`, `FAILED`, `UNKNOWN`) + distinct native call / observed state fields; zero `"Not Verified"` / `"Não verificado"` strings | Verified `HotspotRepository`, `RestApiRouter`, Android `ClientsTab`, and bundled `assets/web/` | **PENDING_ON_DEVICE_VALIDATION** |
| **Quota Unlimited (`0`) & Baseline Semantics** | Unlimited toggles (`0`/`null`), usage baseline tracking from initial discovery & preserved across limit edits, immediate pause if limit < consumed, `POST /reset-usage`, `DELETE /policy`, `POST /policy/reset` | Verified end-to-end across `ClientPolicyStore`, `HotspotRepository`, `RestApiRouter`, and Compose `ClientPolicyDialog` | **PENDING_ON_DEVICE_VALIDATION** *(Confirm live Samsung Pause Sharing enforcement on quota exhaustion)* |
| **Room SQLite 30-Day Usage Reports & Exports** | Multi-day Cellular vs Wi-Fi Sharing traffic split, counter-reset continuity, lifecycle events, 7d/30d/custom ranges, honest `"No recorded data"` empty state, CSV (formula-neutralized) & JSON exports | Verified `HotspotUsageDatabase`, `UsageReportRepository`, REST `/api/v1/reports/*`, web SVG charts, and Compose `ReportsTabContent` | **PENDING_ON_DEVICE_VALIDATION** |
| **Web Hash Routing & Synced About Metadata** | URL hash routes (`#home`, `#clients`, `#clients/{encodedMac}`, `#reports`, `#server`, `#settings`, `#about`) + `/api/v1/about` matching `BuildConfig.VERSION_NAME` (`0.10`) | Verified router, `AppAboutInfoProvider`, `assets/web/{index.html,app.js}`, and Compose `SettingsTab` About card | **PENDING_ON_DEVICE_VALIDATION** |

---

## 3. On-Device Validation Steps (Galaxy S23 Ultra `SM-S918B`)

1. Install `/GalaxyHotspotManager-POC-v0.10.apk` on Samsung Galaxy S23 Ultra (`SM-S918B`) with **Shizuku 13** running.
2. Enable Samsung Mobile Hotspot (`swlan0`) and open the app's **Server** tab; optionally configure a Master Password and start the REST server.
3. Open the dashboard URL from a connected client browser, verify both **Option A** (6-digit pairing with `"Authorize this browser in Galaxy Hotspot Manager."`) and **Option B** (Master Password login + lockout behavior).
4. Rename a client device, test `#clients/{encodedMac}` detail view, verify 30-day usage charts on `#reports` and the native **Reports** tab across Cellular and Wi-Fi Sharing upstream modes, and export CSV/JSON reports.
5. Set a quota below/near active client consumption, confirm Pause Sharing engages promptly, test **Reset Baseline**, **Unlimited** (`0`) switches, and confirm `/api/v1/about` and Android Settings **About** both show `v0.10`.
