# SPEC — Galaxy Hotspot Access Manager (Native SoftAP POC)

**Status:** Proposed / feasibility-first  
**Revision:** 1.0  
**Target:** Samsung Galaxy S23 Ultra, actual installed Android / One UI version to be recorded at runtime  
**Language:** Kotlin, Android application  
**Purpose:** Verify per-client authorization and revocation using the **native Samsung Wi-Fi hotspot**, preferably with Shizuku, **without VPN/TUN/gVisor, root, or a custom hotspot**.

## 1. Goal

Build the smallest possible reproducible Android proof of concept demonstrating that an administrator can **allow** or **block** one specific Wi-Fi client connected to the stock Samsung hotspot, independently of other connected clients.

A rule is keyed to the client MAC address when a stable association address is available. The application must verify actual Wi-Fi association/disassociation (and inability to rejoin), not merely show a button state or claim that an API call succeeded.

This is a **feasibility investigation**: it is **not established** that Shizuku shell UID 2000 can call Samsung's protected SoftAP APIs or alter its client control lists. Do not invent success or silently substitute a non-equivalent mechanism.

## 2. In scope for POC

- Read device model, Android API level, One UI/build identifiers, Shizuku version/availability and effective UID.
- Detect whether the **stock tethered SoftAP** is running, without replacing it with `LocalOnlyHotspot`.
- Attempt live connected-client enumeration, displaying MAC (if available), association status and discovery source.
- Probe Android SoftAP capability to determine whether user-controlled allowed/blocked lists and forced disconnect are supported.
- Read the current SoftAP configuration (if permitted) and **preserve** the existing SSID, password/security, bands, channel, client limits and other options.
- Attempt **Allow** / **Block** for a selected test client, with explicit user confirmation before making any state-changing call.
- Verify the result from an independent live signal: client loses Wi-Fi association or rejoining is refused; other authorized client remains online.
- Reconnect/re-authorize and verify the targeted client can join again.
- Produce detailed diagnostics including security exceptions, binder failures and observed results.
- Provide a safe `Restore original hotspot configuration` operation and recovery instructions.

## 3. Out of scope

No bandwidth shaping, data quota enforcement, billing, payment processing, website filtering, HTTP(S) redirect, DNS interception, VPN, packet tunnel, iptables/nftables hacks, root, device-owner provisioning, UI automation/accessibility tap scripts, OEM system-app signature spoofing, or deployment to production users.

A captive portal / recharge redirect is **not** part of this POC. Disallowing Wi-Fi association cannot display a payment page to the blocked device. A later portal feature requires a different data-path/network-control architecture and separately verified feasibility.

## 4. Platform realities and hypotheses

1. Android/AOSP documents `WifiManager.registerSoftApCallback`, `SoftApCallback.onConnectedClientsChanged`, `SoftApCallback.onBlockedClientConnecting`, and SoftAP configuration builder methods such as `setAllowedClientList`, `setBlockedClientList`, and `setClientControlByUserEnabled`.
2. These methods and SoftAP configuration changes may be **system/privileged restricted** and may require permissions unavailable to ordinary third-party apps or Shizuku's shell UID. The actual Samsung framework may differ from AOSP.
3. The underlying Wi-Fi implementation must support appropriate capabilities (including `SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT` where applicable). Detect capabilities before attempting modifications.
4. MAC identity is the **SoftAP association MAC**, not necessarily a permanent physical MAC. Clients may randomize MAC addresses; changing it can produce a new identity.
5. A successful IPC/binder/return value does **not** prove enforcement; independently test association and reconnection.
6. If client admission control isn't available, **stop and report the device limitation**. Don't claim the POC works or fall back to local database-only blocking.

References (starting points):
- Android SoftAP implementation overview: https://source.android.com/docs/core/connect/wifi-softap
- AOSP SoftApConfiguration source: https://android.googlesource.com/platform/packages/modules/Wifi/
- AOSP WifiManager / WifiServiceImpl for permission enforcement: https://android.googlesource.com/platform/packages/modules/Wifi/

## 5. Architecture

```text
Jetpack Compose UI
  -> HotspotRepository (read-only state + test actions)
     -> CapabilityProbe
     -> ShizukuPermissionManager
     -> PrivilegedSoftApBridge (separate Shizuku user service, if permitted)
        -> Android WifiManager / SoftAp configuration and callbacks
     -> VerificationMonitor (independent association observations)
     -> StructuredDiagnosticLogger

Local POC registry: TestClient { associationMac, label, desiredAccess, observedAccess }
```

**Security boundary:** The app does not gain system/privileged permissions simply by starting a Shizuku service. Check the permissions and exported API accessibility **from the actual execution UID**. Prefer supported API calls via an authorized context. Do not use fake success responses or indiscriminate shell commands.

**No per-packet intervention:** The POC tests **Wi-Fi admission control** only. It does not promise to leave a blocked client connected while selectively denying internet.

## 6. Behavior specification

### 6.1 Read-only discovery first

On launch:
1. Show Shizuku available/authorized/UID state and hotspot enabled/disabled/unknown.
2. Probe and display capability states separately: `CLIENT_DISCOVERY`, `READ_SOFTAP_CONFIG`, `WRITE_CLIENT_POLICY`, `FORCE_DISCONNECT`, `BLOCKED_ATTEMPT_CALLBACK`.
3. Distinguish `SUPPORTED_AND_AUTHORIZED`, `SUPPORTED_BUT_PERMISSION_DENIED`, `UNSUPPORTED`, and `UNKNOWN`.
4. Enumerate only current tethered SoftAP clients. Do not count Wi-Fi scan BSSIDs, old ARP entries or nearby networks as connected.
5. Avoid changes to SSID/password/channel/etc. while probing.

### 6.2 Block selected client

Preconditions: client MAC observed and validated; user confirms; supported and authorized control interface verified; original configuration backed up.

Attempt one of the platform-supported strategies, in priority order (subject to capability/permission checks):
- Native client allow/block configuration, atomically preserving all unrelated SoftAP settings and other clients.
- A documented native force-disconnect operation when supported (for immediate disassociation), **plus** a persistent admission rule to prevent immediate rejoin.

Verify within a bounded observation interval that the targeted client is no longer associated, cannot rejoin while blocked, and another permitted client remains associated and online.

If the API denies access or the device rejoins, show **NOT ENFORCED** and log exact observed evidence. Never report `BLOCKED` solely because a rule was saved.

### 6.3 Allow selected client

Remove its disallow rule / add it to allowlist as appropriate; verify it can associate again while preserving all other test clients and settings. If the device MAC changed, require explicit re-association; don't silently authorize a new MAC.

### 6.4 Default access model

**POC default is non-destructive:** retain Samsung's existing access model and test block/allow for a manually selected client.

Explore `allowlist-only` as a **separate opt-in experiment** only after tests show that the platform can safely configure admission control. Warn that enabling allowlist-only could disconnect all unlisted users, including the administrator's test device. Require a recovery path.

### 6.5 Fault and state handling

- Shizuku stops/revoked -> show unavailable; do not misrepresent status.
- Hotspot stopped/restarted -> re-read capabilities/config and observe connected clients; do not assume policy persisted.
- Two or more clients -> MAC-specific isolation; never apply target's rule globally.
- Permission denied -> read-only UI and actionable error.
- API call returns but no observed effect -> explicit `CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED` or `NOT_ENFORCED` state.
- App closes/reopens -> state read from actual system, not only stored UI preferences.
- Unknown device -> do not automatically block all clients until native enforcement has been proven and owner has opted in.

## 7. Minimal UI

Single screen:

- Header: `Native Samsung Hotspot` / `Running | Stopped | Unknown`.
- Status: `Shizuku: Authorized/Unauthorized`, execution UID, Android/One UI.
- Capabilities table: discovery / config read / policy write / disconnect.
- Connected Clients list: friendly label, MAC, association state and evidence timestamp.
- Selected client actions: `Block` and `Allow`, enabled only if capability probe passed.
- Separate actual state: `Allowed`, `Blocked (verified)`, `Pending verification`, `Not enforced`, or `Unknown`.
- Diagnostics panel: last operation, exception, target MAC, observed client count, last callback timestamp.
- `Restore Original Configuration` guarded action.

No payments, charts or dashboard polish yet.

## 8. Implementation phases / spec-driven checkpoints

### Phase 0 — Evidence and API inventory
- Record exact handset OS/build, Shizuku mode/UID and native hotspot state.
- Read framework signatures and permission checks for installed Android build; identify Samsung-specific differences.
- Deliver a feasibility matrix: each API, permission, invoking UID, successful/failed return, and observed behavior.
- **Gate:** if native write capabilities inaccessible, stop with `NO_GO` and a concise explanation of what elevated privilege or alternate equipment would be needed.

### Phase 1 — Client discovery
- Implement authorized callbacks where possible; otherwise document any limited read-only method and its reliability.
- Verify 0 / 1 / 2 client counts and MAC mapping against Samsung hotspot UI.
- **Gate:** clients and identity must be accurate before any access control action.

### Phase 2 — Targeted enforcement
- Implement one explicit allow/block policy change and reversibility.
- Verify disassociation and blocked reconnect; verify unrelated client stays connected.
- **Gate:** show enforcement only upon device-side observation; document Android/Samsung limitations.

### Phase 3 — Robustness
- Repeat on Wi-Fi-shared and mobile-data-shared upstreams **where Samsung supports both modes**. Upstream should not change admission control semantics.
- Check restart, Shizuku revocation, randomized MAC, 2+ concurrent clients, and restoration.
- Package APK and provide build/test logs, not just unit-test output.

## 9. Acceptance tests

| ID | Setup / action | Pass criterion |
|---|---|---|
| AT-01 | Hotspot off | Reports stopped, no fabricated clients. |
| AT-02 | One known client joined | Exactly one active client and matching association MAC. |
| AT-03 | Two clients joined | Exactly two unique clients, no stale/scan MACs. |
| AT-04 | Block client A | A disconnects and cannot rejoin; B remains connected and online. |
| AT-05 | Allow client A | A can join again; B remains unaffected. |
| AT-06 | Restart hotspot | Actual policy and client status re-read, no stale success claim. |
| AT-07 | Revoke/stop Shizuku | Mutating controls disabled and useful error shown. |
| AT-08 | Permission/capability unavailable | Accurate `UNSUPPORTED`/`PERMISSION_DENIED`, no fake block. |
| AT-09 | Client MAC randomizes | New MAC treated as new identity; no accidental authorization. |
| AT-10 | Return to original config | Restore original SoftAP settings and admission model. |
| AT-11 | Switch mobile-data/Wi-Fi upstream | Client admission policy remains correct where supported. |

**Field validation required:** Demonstrate AT-04 and AT-05 on a real device. A passing test suite or a logged method call alone is insufficient.

## 10. Logging contract

Use structured event categories:

```text
ENV device=... androidApi=... oneUi=... shizukuUid=...
SOFTAP state=... clients=... observedAt=...
CAPABILITY name=WRITE_CLIENT_POLICY status=PERMISSION_DENIED exception=...
POLICY_REQUEST action=BLOCK targetMac=... previousConfigHash=...
POLICY_API_RESULT action=BLOCK outcome=SUCCESS|FAILURE error=...
POLICY_OBSERVATION action=BLOCK targetMac=... stillAssociated=true|false reconnectAllowed=true|false
POLICY_FINAL action=BLOCK state=VERIFIED_BLOCKED|NOT_ENFORCED|UNKNOWN
```

Redact hotspot passwords and other credentials; avoid storing more device identity data than required for this local POC. Do not use ambiguous logs such as `1 rule enforced` without observation.

## 11. Security and recovery

- Backup configuration before first mutating test; never log or share SSID credentials in cleartext.
- Require explicit opt-in for changes affecting client admission.
- Keep at least one known authorized recovery path; ideally test with physical access to phone UI.
- Never disable the whole hotspot merely because blocking one target fails.
- Do not ask for root, attempt privilege escalation, bypass Android security controls, or install a privileged APK as a hidden prerequisite.
- Explain if Samsung's native tools or a separately controlled travel router are required instead.

## 12. Deliverables

1. Buildable Android Studio Kotlin project / APK.
2. Minimal test UI and Shizuku service, if feasible.
3. `FEASIBILITY_REPORT.md`: actual API access results, permissions, Samsung build identifiers, GO/NO-GO recommendation.
4. `TEST_RESULTS.md`: table of AT-01..AT-11 with observed device results, logs and limitations.
5. Source change summary with filenames, build commands and manual restoration steps.

## 13. Next iteration — explicitly deferred

If and only if native per-client admission is proven, consider a local database of credits and expiry timestamps, scheduled revocation on expiry, durable identity mapping and payment events. A payment/recharge portal requires separate network architecture: when a client is refused Wi-Fi association it has no network path to a captive portal. Do not claim this POC implements redirection or quotas.

## 14. Instruction to implementation agent

Implement this specification **incrementally and evidence-first**. Start with **Phase 0**. Before writing major features, demonstrate which Samsung native SoftAP APIs are callable from a third-party Android app or from the actual Shizuku execution UID. Do not reuse the ShizziLua VPN/TUN firewall architecture. Preserve native hotspot configuration, distinguish stored policy from actual enforcement, and do not advance to credits, redirect or UI polish without real-world proof of per-client blocking and reauthorization.
