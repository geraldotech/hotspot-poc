# Galaxy Hotspot Manager — v0.12 Implementation Specification

**Task:** Port the proven DNS/domain-filtering logic from **Shizzy Luna 2** into **Galaxy Hotspot Manager**, and implement the previously requested Android + Web UI improvements.

**Target repository:** https://github.com/geraldotech/hotspot-poc (`main`)

**Reference/source repository:** https://github.com/geraldotech/shizzyluna2 (`main`)

**Reviewed reference revisions (re-check HEAD before touching files):**
- Target tree SHA: `ecf584189d627147ed6a55c2e40473f23659bb8b`
- Source tree SHA: `36b9e53c59de2d202546249709499bbc9e4b2ed3`

**Target device for physical validation:** Samsung Galaxy S23 Ultra, SM-S918B, Android 14 / One UI 6.1, Shizuku UserService running as shell UID 2000.

## 0. Implementation instructions and boundaries

Implement real code changes in the **target** repository, not merely a proposal or UI mockup. Read both repositories first, verify current branches and the actual existing implementation, and adapt this specification to current code. Do not replace the target app with Shizzy Luna or blindly copy its whole architecture.

**Non-negotiable invariants:**

1. Keep the **native Samsung hotspot** and the confirmed working Samsung per-client **Pause Sharing** through `SemWifiManager.setWifiApClientDataPaused(String, boolean)` and Shizuku. That method must remain the single Pause/Resume actuator in both Wi-Fi Sharing and cellular-upstream modes. Preserve independent pause reasons and do not auto-resume a manual pause because quota, time, DNS, or credits changed.
2. Preserve existing client discovery, unique client identity, name aliases, quotas/credits, time rules, REST endpoints, browser authentication/pairing, reports, foreground service, server binding modes, selected interfaces if implemented, and Tailscale behavior.
3. **Do not require root, modify system partitions, install/replace a tethering APEX, silently create a VPN, or install a CA certificate.** A temporary privileged Test Network/TUN prototype is permitted *only behind an explicit opt-in*, after capability checks, with verified reversible cleanup. Preserve external VPN/Tailscale connectivity where possible; report incompatibility instead of silently disabling it.
4. **Do not restart, turn off, or reroute the hotspot unexpectedly.** Show an explicit confirmation before any operation that can interrupt internet access or disconnect clients. Always restore original tethering/upstream preference on disable, failure, restart, or crash recovery when the app can prove ownership of the change.
5. Never call a rule **Enforced** merely because it was saved, the API returned successfully, a method was discovered, or a test UI appears green. Distinguish configured, supported, applied, independently verified, degraded, unsupported, and failed states.
6. Do not bundle or replicate the source repository's keystore, passwords, signing material, generated APKs, large BPF binaries, unrelated VPN infrastructure, or privileged network mutations unless genuinely necessary and carefully justified.
7. User-facing Android and Web surfaces must use the **same backend state** for DNS, filtering, policy, device aliases, and About/build information.

## 1. Actual reference implementation to inspect and reuse

### Shizzy Luna 2 source files

- `app/src/main/java/dev/shizzi/DnsConfig.kt` — DNS presets (`GOOGLE`, `CLOUDFLARE`, `QUAD9`, `ADGUARD`, `SYSTEM`, `CUSTOM`) and custom resolver settings.
- `app/src/main/java/dev/shizzi/DomainBlockingEngine.kt` — `DomainRule`, `DomainRuleScope` (`GLOBAL`/`CLIENT`), `DomainMatchMode`, `DomainNormalizer`, atomic rule snapshots, DNS UDP/53 and TCP/53 parser, DNS REFUSED response builder, HTTP Host / TLS SNI classifier, domain decisions, event counters and diagnostics.
- `app/src/main/java/dev/shizzi/SettingsStore.kt` — persisted DNS selection and domain rules.
- `app/src/main/java/dev/shizzi/ui/DnsSection.kt` and `ui/DomainBlockingPage.kt` — source UI behaviors; recreate them in the target app design system rather than copying their entire layout.
- `app/src/main/java/dev/shizzi/TunTrafficEngine.kt` — actual packet-inspection/forwarding integration; verify the precise path where domain decisions are enforced.
- `app/src/main/java/dev/shizzi/TetherSession.kt`, `SessionResources.kt`, `HiddenApi.kt`, `TetherService.kt`, `VpnUpstream.kt` — Test Network TUN construction, privileged APIs, upstream routing, optional external VPN binding, start/stop and cleanup.
- Read source tests and docs for known limitations, especially `public/assets/aistudio/SHIZZY_LUNA_v0.10.8_DEBUG_DOMAIN_BLOCKING_80b52d57.md` and `SHIZZY_LUNA_v0.10.9_DEBUG_DOMAIN_VPN_RECOVERY_8f3a37eb.md`.

**Important verified architectural difference:** Shizzy Luna creates a privileged Test Network TUN, places a userspace datapath on it, invokes `TetheringManager.setPreferTestNetworks(true)`, and restarts the downstream tethering session to make client traffic traverse that path. Its DNS filtering is **not** a standalone Java/Kotlin hook on the existing Samsung hotspot data path. This means copying `DomainBlockingEngine.kt` without a packet source would save rules but **would not block any traffic**.

### Target Galaxy Hotspot Manager files to inspect

- `app/src/main/java/com/example/data/HotspotRepository.kt`, `ClientPolicyStore.kt`, `HotspotAppContainer.kt`
- `app/src/main/java/com/example/shizuku/` — existing Samsung Pause Sharing and UserService integrations.
- `app/src/main/java/com/example/policy/HotspotPolicyBackend.kt`
- `app/src/main/java/com/example/server/RestApiRouter.kt`, `EmbeddedRestServer.kt`, `LocalNetworkResolver.kt`, `HotspotControlService.kt`
- `app/src/main/java/com/example/ui/` — `HomeTab.kt`, `ClientsTab.kt`, `ServerTab.kt`, `SettingsTab.kt`, `HotspotScreen.kt`, `PauseInvestigationCard.kt`, `ClientPolicyDialog.kt`
- `app/src/main/assets/web/index.html`, `app.js`, `styles.css`
- `app/src/main/java/com/example/model/AppAboutInfo.kt`, existing reports and security classes.

Preserve the target project’s package name, Gradle configuration, database migration behavior, REST API compatibility, signing conventions (without adding secrets), and current code style.

## 2. Delivery order: real function first, honest status always

Implement as **separate independently testable stages**. Do not mask a missing datapath with a working UI.

### Stage A — Shared DNS configuration and domain policy (safe; no network mutation)

1. Port/adapt `DnsPreset` and `DnsSettings`, adding Google, Cloudflare, AdGuard, Quad9, System Default, Custom. Preserve IPv4/IPv6 entries where relevant. Validate custom **IP literals** and optional protocol/DoH support only if the implementation actually supports them; do not silently interpret an arbitrary hostname as an accepted IP. Clearly indicate whether these resolvers are applied to **hotspot clients**, host app only, or merely saved.
2. Reuse pure domain-rule algorithms from Shizzy Luna: normalization, IDN/ASCII handling, hostname label checks, exact-domain vs domain-plus-subdomains, case normalization, trailing-dot normalization, stable IDs, deduplication and rule matching.
3. Implement `GLOBAL` rules (all verified hotspot clients). It is desirable to preserve source `CLIENT` rules for later per-device controls, but never apply a client rule to the wrong MAC due to guessed attribution. Global rules must never block host-phone traffic unless separately explicitly requested.
4. Add persistent, versioned domain policies; migrations must not discard existing client policies or usage reports. Enable/disable, add, edit, delete, import/export JSON where reasonably supported. Prevent accidental duplicate and malformed rules.
5. Keep an atomic immutable rule snapshot visible to filtering workers, with generation IDs and policy change events; do not expose an intermediate empty rule set during updates.
6. Build testable services/interfaces: `DnsSettingsStore`, `DomainRuleRepository`, `DomainPolicyEngine`, `DomainEnforcementStatus` (names may vary). Reuse logic, not monolithic VPN UI classes.
7. Record audit events for changes to configuration (without collecting full browsing histories by default).

**Stage A acceptance:** Android and Web can view/edit the same persisted DNS presets and domain rules; validation and rule-matching unit tests pass; if no enforcement exists yet, prominently display **Configured — not enforced**.

### Stage B — Enforcement capability probe (read-only first)

Inspect, without altering network routes, whether target-device firmware supports:

- Per-client DNS via Samsung `SemWifiManager` / `ISemWifiManager`, relevant hidden or OEM-specific APIs.
- Any permitted tethering resolver/DHCP configuration or native per-device domain rule API.
- Test Network TUN and required `TestNetworkManager` capabilities under shell UID 2000.
- Tethering network selection via `setPreferTestNetworks`; whether Samsung pause-state readback still works on the native hotspot when a Test Network is used.
- Actual downstream/upstream interfaces and state under both `CELLULAR` and `WIFI_SHARING`; special handling when Tailscale or another VPN is active.

Report precise method names, argument types, invocation identity, permissions, exceptions, source and confidence. **Discovery is not enforcement.** Do not try random persistent shell firewall rules, global routing changes, VPN disabling, or hotspot reconfiguration during read-only checks.

### Stage C — Pluggable domain enforcement backends

Prefer the least invasive **verified** backend for the S23 Ultra. Use an interface such as:

```kotlin
interface DomainEnforcementBackend {
    suspend fun probe(): CapabilityResult
    suspend fun activate(config: DnsSettings, rules: List<DomainRule>): ActivationResult
    suspend fun updateRules(rules: List<DomainRule>): ActivationResult
    suspend fun stopAndRestore(): RestoreResult
    fun observedStatus(): Flow<DomainEnforcementStatus>
}
```

Possible backends, gated individually:

1. `SAMSUNG_NATIVE_DNS` — **only if** the OEM firmware exposes a real, authorized hotspot-client resolver/rule path; prove it in a client. No assumption that a Samsung setter exists.
2. `TEST_TUN_SHIZZY_PORT` — adapt the proven Shizzy Luna Test Network + TUN datapath with its DNS/Host/SNI filtering. Move only the minimum stable code and dependencies needed, with thorough lifecycle management. **Requires explicit opt-in and disruptive-action confirmation** because the reference implementation changes tethering upstream preference and restarts downstream. Do not silently replace the Samsung pause actuator.
3. `CONFIG_ONLY` — safe fallback when neither path is usable. Settings are stored, but the UI must explicitly say *Not enforcing*.

Never choose an enforcement backend automatically if it requires restarting the hotspot or changing routing. Avoid a second VPN and do not claim DNS blocking works through the original hotspot unless there is a proved capture path. One active domain enforcement backend at a time.

**For the TUN backend, if implemented:**

- Port the existing bounded IPv4/IPv6 DNS parsing of plain UDP/53 and TCP/53; reuse `DomainFilterEngine` decisions and UDP DNS `REFUSED` synthesis, with correct routing/checksums and TCP behavior.
- Optionally reuse bounded plaintext HTTP Host/TLS SNI inspection; do not claim encrypted DNS/DoH, DoT, QUIC/ECH, cached IP, or encrypted TLS content is inspected. Do not MITM or install a CA.
- Identify packet provenance and per-client ownership correctly. Global rules may block matched hotspot-originated traffic with verified provenance; CLIENT rules require verified MAC attribution. No guessed ownership, no overblocking host traffic.
- Preserve per-client independent Pause Sharing; periodically verify Samsung's native pause state after activating the datapath and after reconnects.
- Keep counters for queries inspected/blocked/skipped, reason codes, match type, and upstream mode. Use bounded memory; avoid blocking network threads with DB or UI calls.
- Handle IPv4 and IPv6 responsibly: if one family bypasses filtering, explicitly report **Partial coverage**; never break IPv6 silently to make tests pass.
- Ensure a robust recovery journal and app-owned rollback: restore `setPreferTestNetworks` to the previous supported state, release Test Network/TUN resources, stop only app-created workers, and avoid accidentally removing OEM/native hotspot rules.
- Preserve the chosen external VPN/Tailscale wherever compatible. If two VPN/TUN facilities conflict or Tailscale stops receiving packets, surface the conflict and revert the experimental backend safely.

**Stage C acceptance:** Only claim a domain blocked when a real connected client demonstrates blocked resolution/connectivity under a verified backend; upon disable, service stop, failure, or recovery, normal networking returns and Samsung native Pause Sharing still works.

## 3. DNS & domain blocking UI — BOTH Android and Web

Add one user-friendly **DNS & Domain Blocking** screen accessible from **Settings** (or from an expanded settings subsection; do not overcrowd the bottom navigation). Use a shared source of truth through REST/backend.

### DNS panel

- Presets: **Google**, **Cloudflare**, **AdGuard**, **Quad9**, **System**, **Custom**. Display accurate IPs and a short description. Use `Cloudflare`, not `Claude`.
- For Custom: IPv4 primary/secondary; IPv6 only if reliably supported. Validate before saving. Include a **Test DNS** action that identifies exactly what was tested (host/device resolver versus hotspot client).
- Show distinct statuses: **Saved**, **Applied to hotspot**, **Verified from client**, **Unsupported**, **Degraded**, or **Not enforced**. Never show “Active” solely because a preset was selected.
- Show the effective engine `Samsung Native` / `Test Network TUN` / `Config Only`, transport `CELLULAR` / `WIFI_SHARING`, effective interfaces and current limitations.
- Include a **Restore System DNS** action to safely disable app-owned settings and restore previous behavior.

### Domain rules panel

- Global block toggle and list of blocked domains, with add/edit/delete/enable/disable and a live rule count.
- Each rule: domain, exact vs include subdomains, enabled state, scope (GLOBAL; CLIENT when verified support is present), last match/event if available.
- Reject invalid URLs, paths, ports, IP literals, impossible wildcards and invalid IDNs; support simple input like `example.com`, with optional `*.example.com` meaning root + subdomains only if properly documented.
- No promise of blocking apps/HTTPS universally. Explain limitations for DNS over HTTPS/TLS, ECH, direct IP and client VPN.
- Optional event list: timestamp, rule ID, redacted/normalized domain, global or verified MAC, protocol, outcome, enforcement engine. Keep privacy-sensitive history opt-in and allow clear/export.
- Show safe warnings, explicit Start/Stop filtering controls, and confirmation before restarting the hotspot for Test TUN mode.

### Suggested UI status presentation

- **DNS configured:** Cloudflare (1.1.1.1 / 1.0.0.1)
- **Domain rules:** 3 enabled global rules
- **Enforcement:** Not started / Verified (Test Network TUN) / Partial / Failed
- **Last check:** timestamp and which client/device was checked

All configuration changes performed in Web must appear in Android immediately and vice versa. Security-sensitive mutations use existing authorized browser session/CSRF or Bearer authentication.

## 4. REQUIRED UI cleanup — Android AND Web (do not omit)

These requests are part of this release, not optional polish. Adapt to current screens without removing useful features.

### 4.1 Home / dashboard

- Remove the **redundant top-level connected-client count** if the **Online devices** card already provides the same information.
- Keep clear, easy-to-scan cards for **online devices**, **current upstream** (`CELLULAR` vs `WIFI_SHARING`) and **cycle consumption** (when supported).
- Move the verbose **Shizuku status and technical diagnostics** out of Home into **Server**. A small actionable error indicator can remain where necessary.
- Use fewer nested cards and borders, less verbose labels, consistent spacing and typography; retain dark theme with restrained green accents.
- Never show fake 0 B consumption when no counter is available; use “Unavailable” with the reason.

### 4.2 Clients / pause status and actions

- Replace indefinitely lingering `Applying Pause` status with a real state machine: `ACTIVE`, `PAUSE_REQUESTED`, `PAUSE_APPLIED_VERIFIED`, `RESUME_REQUESTED`, `RESUME_APPLIED_VERIFIED`, `UNKNOWN`, `FAILED`.
- `PAUSE_REQUESTED` and `RESUME_REQUESTED` must have a bounded timeout; after timeout, show **Unable to verify** or **Failed**, not infinite loading.
- If the **Samsung native hotspot reports Paused**, display **Paused** prominently; do not infer a pause merely from desired policy or void API success. Preserve Samsung readback logic and diagnostics.
- Show the relevant **Resume internet** action when paused, **Pause internet** when active. Disable an in-flight duplicate operation; avoid redundant Pause action for already-paused clients.
- Display a single understandable consumption overview: **Total allowance / Consumed / Remaining**, including bonus credits where applicable. `quota=0` = **Unlimited**, therefore remaining must not display misleading **0 B**. Put base quota/credit detail under the policy editor.
- Preserve rename-device functionality and show the same label in both UIs.
- Separate **manual pause**, **quota exhausted**, **time expired**, and **administrative pause**; never automatically undo one cause when another clears.

### 4.3 Server + host device diagnostics

- Move full **Shizuku state** and permissions into Server, including execution UID, UserService state and relevant errors.
- Relocate **About** from the primary bottom navigation into **Server** (or Server > About). Both Android and Web show the same version/build/API metadata from the existing common About provider/endpoint.
- Add a compact **Host Device** section showing battery %, charging state (plugged/not charging/full) and battery temperature when available. Label the temperature as **battery temperature**, not CPU/device temperature; return Unknown if unavailable. Refresh without frequent unnecessary polling and do not require invasive permissions.
- Preserve server port 5050, listener lists, interface selectors, Wi-Fi/LAN/Hotspot/Tailscale and security diagnostics. Make listener URLs clearly distinguish *bound* from *confirmed reachable*.
- If multi-bind is already implemented in current HEAD, preserve it; otherwise do not regress All IPv4, Custom IPv4, Hotspot Only or Localhost Only.

### 4.4 Navigation and visual design

- Primary bottom navigation on **Android** should prefer five destinations: **Home, Clients, Reports, Server, Settings**. About belongs under Server; DNS & Domain Blocking belongs under Settings.
- Apply a parallel clear navigation hierarchy in **Web**. Preserve direct-link hash navigation, browser refresh and Back/Forward where already supported; add/repair `#settings`, `#dns`, `#domains`, `#server`, `#clients`, `#reports` routes as appropriate to current router.
- Keep all screens responsive and accessible on smaller Android displays, tablets and desktop browsers. Do not force a full-page redesign of all existing features.
- Same semantics and statuses across Android/Web, including colors, icons, empty/error states and button labels. Localize user-visible copy consistently with existing project conventions.
- Prefer readable status text over ambiguous “Unverified”; allow technical details in an expandable Diagnostics section.

## 5. REST API and shared models

Reuse `RestApiRouter.kt` and the existing authorization rules. Add versioned routes consistent with current `/api/v1` conventions. Suggested endpoints (adjust to existing route naming rather than duplicating):

```text
GET    /api/v1/dns/config
PUT    /api/v1/dns/config
POST   /api/v1/dns/test
GET    /api/v1/dns/status
GET    /api/v1/domains/rules
POST   /api/v1/domains/rules
PUT    /api/v1/domains/rules/{ruleId}
DELETE /api/v1/domains/rules/{ruleId}
POST   /api/v1/domains/enforcement/start
POST   /api/v1/domains/enforcement/stop
GET    /api/v1/domains/events
GET    /api/v1/server/host-device
```

- Existing cookie+CSRF and Bearer authentication MUST continue to protect mutations. Avoid permissive CORS, token leakage in URLs or verbose secret logging.
- Validate and cap JSON size, domain count, label length, event pages, timeouts and payload fields. Rate-limit potentially expensive probes and mutations.
- Return configured versus effective backend, applied/verified flags, reason codes, last-check timestamp and reason for downgrade/unavailability.
- Ensure shutdown/rollback and operations are idempotent; protect against concurrent start/stop and stale rule updates.
- Reflect the same shared state in Jetpack Compose and Web. No independent client-only fake state.

## 6. Detailed automated and physical tests

### Unit / integration tests

- DNS presets resolve correct expected IPv4/IPv6 pairs; custom DNS rejects invalid addresses without silently selecting Google.
- Domain normalization (case, IDNA, trailing dot), exact match, root+subdomain match, label boundaries (`example.com` must not match `notexample.com`), invalid URL/IP/port rejection, duplicates, disabling and removal.
- GLOBAL rule matches verified hotspot-origin traffic; does **not** match unrelated host-phone traffic. CLIENT rule requires a verified MAC and must not block an unrelated client if ownership is unknown.
- DNS UDP/53 REFUSED response correctness (if used), TCP/53 handling, malformed packets, IPv4/IPv6 lengths, bounded parsing, no crashes.
- Atomic rule updates and generation tracking; concurrent changes don't temporarily clear rules or leave stale decisions active.
- Startup failure and rollback; Test TUN disabled by default; no mutation before explicit opt-in; restore original networking on failure and stop.
- Existing Samsung Pause/Resume and pause-reason isolation regression tests.
- UI pause state timeout and native verification; quota=0 means Unlimited; no misleading “0 B” when unknown.
- Android/Web parity for DNS settings, rule lists, About, aliases, clients and policy states.
- REST unauthorized/authorized access, CSRF, rate limiting and safe input validation.

### Real-device matrix on Samsung S23 Ultra

Test with **two clients** where possible. Capture before/after network state, hotspot client list, Shizuku UID, Samsung native pause state, interface route selection, Tailscale status, and real DNS results.

1. **Baseline regression:** With experimental DNS disabled, hotspot + Samsung Pause Sharing + REST server and clients work exactly as before.
2. **Cellular upstream:** Select Cloudflare, apply/verify resolver from a connected notebook; add `example.com` global rule; confirm its DNS query is blocked while a different domain remains accessible.
3. **Wi-Fi Sharing upstream:** Repeat; show Unsupported/Partial rather than claim coverage if packets bypass the engine.
4. **Samsung Pause interoperability:** While a domain rule is active, Pause and Resume Client A via the existing native method; confirm Samsung Settings sees the state and Client B remains unaffected.
5. **Client scope:** Block a domain only for A; verify B remains unaffected. If MAC attribution is unverified, client-scoped enforcement must remain unavailable rather than become global.
6. **DNS bypasses:** Test manually selected client DNS, browser DoH, Android Private DNS, VPN/Tailscale and IPv6 where available; explicitly document observed bypasses.
7. **Reconnect/restart:** Disconnect/reconnect client, turn hotspot off/on, restart Android app, restart phone, and verify policies persist but privileged network changes are safely cleaned up/reapplied only with consent.
8. **Tailscale:** Connect from a tailnet device to the REST server before/after experimental filtering; no false claim of availability; no unexpected loss of external VPN.
9. **Failure injection:** Trigger unsupported API, failed bind, failed TUN startup, client disconnect, and stop during start; verify clean rollback and truthful status.
10. **UI:** Verify five-item navigation, moved About/Shizuku, consolidated quota/saldo, pause timeouts, host battery/charging/temp (or Unknown), mobile layout, Web hash refresh and simultaneous UI updates.

An automated unit test is not proof of physical packet enforcement. Keep test evidence labeled `UNIT`, `EMULATOR`, or `REAL_DEVICE` and include actual device observations before claiming feature support.

## 7. Delivery and acceptance criteria

Deliver actual source changes, not only architecture notes. At completion provide:

1. Modified/new file inventory and concise explanation of reused Shizzy Luna logic versus newly adapted platform code.
2. Exact configured DNS and domain blocking options supported, with separate **effective** backend and honest limitations.
3. Test output (`./gradlew test` and applicable device/instrumentation tests); disclose tests not run.
4. Updated Android app **and** embedded Web dashboard with all UI changes in section 4.
5. Updated README/changelog/API documentation, including explicit Test TUN opt-in warning, DoH/ECH/IPv6 limitations, safe rollback and network interruption warning.
6. APK artifact built in existing project workflow, with version increment and exact output path, only if build succeeds; do not claim a build succeeded without logs.
7. A short **S23 Ultra acceptance checklist** showing what needs physical verification and what was genuinely verified.
8. Security note: the source Shizzy Luna public repository contains `my-upload-key.jks` and a release-signing configuration. **Never copy the keystore or signing secrets into the target project.** Treat release credentials as a separate security issue for repository owner review and potential rotation.

### Acceptance gates (all mandatory)

- [ ] Existing Samsung native Pause Sharing continues working with both cellular and Wi-Fi Sharing, including native status readback.
- [ ] No hotspot restart/routing mutation without explicit user opt-in.
- [ ] Pure DNS/domain rule logic reused from Shizzy Luna and tested.
- [ ] Global domain rules genuinely work when the effective backend is reported `Verified`, not just saved.
- [ ] Nonfunctional/unsupported backends are labeled `Not enforced` or `Partial`, never `Active` misleadingly.
- [ ] Experimental datapath has safe stop/recovery and doesn't silently disable Tailscale.
- [ ] Android + Web include the **UI cleanup** (Home, Clients, Server, About, host battery/temperature/charging, navigation, quota/saldo).
- [ ] Auth, current REST functionality, policies, credits and usage reports have no regressions.
- [ ] Documentation, tests and actual artifact paths are supplied.

**Implementation priority:** (1) preserve existing functionality, (2) deliver shared DNS/rule engine + UI cleanup, (3) perform read-only capabilities check, (4) implement guarded native or Test Network backend only when justified, (5) demonstrate physical enforcement and rollback. Do not conceal hardware limitations or replace successful Samsung Pause Sharing with a different mechanism.
