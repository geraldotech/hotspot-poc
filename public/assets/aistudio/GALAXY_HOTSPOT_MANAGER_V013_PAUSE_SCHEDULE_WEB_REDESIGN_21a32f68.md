# Galaxy Hotspot Manager — v0.13: Offline Pause/Resume, Schedules & Web Redesign

**Target release: v0.13.** Build on the actual v0.12 working codebase; retain the existing v0.12 DNS/domain-blocking features and pending real-device validation. Update the application version name to `0.13` and increment the version code monotonically according to the actual project configuration. Name the resulting APK for v0.13.

**Language:** English (implementation specification for a coding LLM)

**Target repository:** https://github.com/geraldotech/hotspot-poc  
**Reference repository for DNS/domain filtering:** https://github.com/geraldotech/shizzyluna2  
**Target device:** Samsung Galaxy S23 Ultra, Android 14, One UI 6.1, Shizuku UserService shell UID 2000.  
**Primary requirement:** Preserve the existing Samsung native Pause Sharing mechanism (`SemWifiManager.setWifiApClientDataPaused(String, boolean)`); do not replace it with VPN, firewall DROP, or a custom hotspot.

## 0. Read this before coding: baseline warning

The publicly visible `hotspot-poc` `main` tree observed on 2026-12-17 still references `GalaxyHotspotManager-POC-v0.10.apk` and older web assets. The user's screenshots are from a newer running build, so **do not assume `main` equals the user's current local/working branch**. Inspect the actual target branch and modified local files first. Find the current equivalent of `VerificationMonitor.kt`, `HotspotRepository.kt`, `ClientPolicyStore.kt`, `RestApiRouter.kt`, `app/src/main/assets/web/app.js`, `styles.css`, and `index.html`; reconcile differences before editing. Never overwrite newer v0.11/v0.12 DNS/domain functionality with old v0.10 files. Report the actual commit SHA, version, touched files, and build/test results.

This is a concrete implementation request, not a diagnostics-only proposal. Implement all safe app-side behavior; gate firmware-dependent native effects behind measured capabilities and real-device verification. No fabricated success statuses or offline native confirmations.

## 1. User-reported defect and grounded evidence

Screenshots of device **Baby shookie** (detected Galaxy-J5-Prime, MAC `50:92:b9:74:27:ee`) show:

- Policy: `Desejado: PAUSED` and reason `Pausa manual`.
- Native observed: `FAILED`; connectivity `WIFI_DISCONNECTED`.
- Top status: `Falha na verificação` while the client is apparently offline.
- A **Pausar internet** action remains offered; clicking pause again produces a failed operation.
- Toast: `HTTP 409: PAUSE_SHARING via SemWifiManager.setWifiApClientDataPaused(String,boolean)(50:92:b9:74:27:ee) ret=void [pre=false -> post=false] • Client ... lost Wi-Fi association during PAUSE; Pause Sharing must preserve Wi-Fi.`
- The user is unsure whether the device was actually blocked and how to unblock/re-enable an offline client.
- Client summary: quota and remaining unlimited; historical consumption `4.17 GB` cycle vs `4.62 GB` in 30-day report. These are different time windows and should not be assumed to be a bug. Wi-Fi Sharing shows `0 B` while telemetry is `PARTIAL`: avoid presenting zero as proven when measurement is unsupported.

**Code evidence in the older published `main` (locate the up-to-date counterparts):**

1. `app/src/main/java/com/example/verification/VerificationMonitor.kt`, `verifyPauseSharing()`: checks `!wifiContinuous` before `pause && platformPaused == true`, and unconditionally returns `FAILED` if Wi-Fi association is lost. That is a test-specific assumption rather than proof of success/failure on every Samsung firmware. Preserve the information that association was lost, but distinguish actual enforcement failure from inability to verify after disconnection.
2. `app/src/main/java/com/example/data/HotspotRepository.kt`, `executePauseOrResumeMutation()`: persists the desired sharing state first through `ClientPolicyStore.applyManualSharingIntent`, then calls `invokeNativeSharingAndVerifyLocked`. A failed verification can therefore coexist with a persisted paused intent.
3. `app/src/main/java/com/example/data/ClientPolicyStore.kt`: `applyManualSharingIntent` switches desired state and reason. `grantCredits()` in older code sets `desiredSharing = ACTIVE` unconditionally — audit the latest implementation; credits MUST NOT erase an independent manual/scheduled pause.
4. `app/src/main/assets/web/app.js`: older `fmtStatus()` has `PAUSED`, `APPLYING_PAUSE`, `APPLYING_RESUME`, `FAILED`, `UNKNOWN`; it maps unverified enforcement to an endlessly appearing `Aplicando pausa`. Older detail renderer offers Pause and Resume simultaneously. The screenshot's newer web renderer may differ: inspect it before patching.
5. `app/src/main/java/com/example/policy/HotspotPolicyBackend.kt`: existing policy intent/retry structures can be reused, but retry logic currently focuses on pause and must be expanded carefully for resume.

**Important conclusion:** `setWifiApClientDataPaused` returned `void`. `pre=false -> post=false`, together with a lost Wi-Fi association, does **not** demonstrate successful native pause. Equally, disconnecting is not definitive evidence that the API failed. Never infer success merely because traffic stopped or because the user is offline. We need persistent intent, honest observational status, and a recovery path.

## 2. Separate policy, connectivity, and native confirmation

Model three **independent** dimensions rather than forcing one badge to mean everything:

- `desiredAccess`: `ALLOW` / `PAUSE` (computed from active reasons).
- `associationState`: `ONLINE` / `OFFLINE` / `UNKNOWN`.
- `nativeEnforcement`: `CONFIRMED_PAUSED` / `CONFIRMED_ACTIVE` / `UNVERIFIED` / `CALL_FAILED` / `UNSUPPORTED` (with timestamps and provenance).

Represent pause reasons independently, e.g. `MANUAL`, `SCHEDULE`, `QUOTA_EXHAUSTED`, `TIME_EXPIRED`, `ADMIN_BLOCK`. Do not store a single mutable `desiredReason` that makes independent restrictions erase one another. Migration of prior records is required.

Compute effective pause using OR semantics:

```text
shouldPause = manualPause || isInsidePauseSchedule || quotaExhausted || timeExpired || adminBlock
```

A manual resume clears **only** the manual reason. It must not silently override active quota, time, admin, or scheduled restrictions. If no restriction remains, persist `ALLOW` and attempt native resume; otherwise explain the still-active reason and offer an explicit, authorized schedule override if the implementation supports it.

**User-facing examples:**

| Desired | Association | Native evidence | Main label | Action |
| --- | --- | --- | --- | --- |
| PAUSE (manual) | ONLINE | confirmed paused | **Pausado** | **Retomar internet** (if no other restriction) |
| PAUSE (manual) | OFFLINE | unknown/unverified | **Pausa solicitada · Offline** | **Permitir reconexão** |
| ALLOW | OFFLINE | unknown/unverified | **Liberação solicitada · Offline** | Retry validation; do not show Pausar as if still manually blocked |
| ALLOW | ONLINE | confirmed active | **Ativo** | **Pausar internet** |
| PAUSE (schedule) | ONLINE/OFFLINE | any | **Pausado por horário** or **Pausa agendada · Offline** | Show schedule and next end; do not secretly erase it |
| PAUSE (quota) | ONLINE/OFFLINE | any | **Limite atingido** plus enforcement detail | Add credits/change quota; do not silently clear manual pause |

**UI presentation principle:** ONE prominent operational chip, ONE discreet connection indicator, optional one-line reason, with details accessible under an expandable **Diagnóstico** section. Do not show `FAILED`, `PAUSED`, `manual_pause`, `WIFI_DISCONNECTED` as competing top-level labels. Debug fields remain in diagnostics.

Transient `Applying pause/resume` must have a bounded duration. After timeout, show `Aguardando confirmação`, `Offline — pendente`, or actionable `Não foi possível aplicar`, not an endless spinner.

## 3. Offline Resume: the critical fix

Requirements:

1. Keep known devices (MAC and saved policy) accessible even if absent from the current live association list. Offer explicit **Retomar/Permitir reconexão** from device detail and saved/offline clients.
2. When owner requests resume, **persist the cleared manual pause first**, creating a new monotonic `policyVersion` and a dedicated operation ID. This intent must survive browser refresh, app process death, and reboot.
3. Attempt native `setWifiApClientDataPaused(mac, false)` even when not currently associated **if permitted by firmware**. Do not preemptively reject purely because the client is offline. Distinguish framework rejection from unverified post-state.
4. If native returns without exception but cannot read back the state, report `RESUME_REQUESTED` / `UNVERIFIED`, not verified active. A `void` return is not proof of restoration.
5. On next association/reconnection or an authorized on-demand check, reconcile latest `policyVersion`: if desired is ALLOW and no restriction is active, verify and, if necessary, retry **resume** once within bounded rules; never reapply a stale pause. Protect against retry loops and contradictory concurrent requests.
6. If Samsung blocks unpausing an offline MAC or continues to reject re-association despite desired ALLOW, show **"Could not confirm native release"** with actionable recovery through Samsung's Hotspot / Pause Sharing UI. Do NOT falsely claim app-side policy alone unlocked the device. If Samsung lists paused clients independently of association, investigate a read-only query for that persistent list before attempting another call.
7. Introduce idempotent requests and per-MAC locking across Android UI, REST API, schedule engine, auto-quota, and reconciliation. Newer intent supersedes in-flight older operations: discard stale completion updates by `policyVersion` and operation generation.
8. Avoid `409` for every unverified state. A persisted intent with deferred verification can return structured `202 Accepted` (or clearly defined equivalent) with `policy_saved=true`, `native_verification=UNVERIFIED`, `next_retry`, `operation_id`, `reason`; a genuine native exception can remain a machine-readable actionable error. Preserve compatibility for existing clients.
9. Do not automatically repeat pause attempts on offline clients without a useful new observation. Never treat `OFFLINE` as `CONFIRMED_PAUSED`.
10. Provide a user-visible way to **clear a stranded manual pause** regardless of the current client list; if multiple restriction reasons remain, enumerate those reasons and indicate what must be cleared to restore internet.

**Critical tests:** pause while client is online; observe disconnection; use *Resume* while offline; attempt reconnect from client; examine Samsung hotspot native state; verify other hotspot clients unaffected; repeat after app restart; repeat after phone reboot; test no Shizuku; test native error; test two consecutive pause clicks (must be idempotent/no confusing 409).

## 4. Rethink pause verification semantics

Update `VerificationMonitor.verifyPauseSharing` and the repository outcome mapping:

- Keep `WIFI_DISCONNECTED` as **connectivity evidence**, not automatically as a final enforcement verdict.
- Evaluate independently: (a) did API invoke/throw? (b) is a native paused state readable and trustworthy? (c) is hotspot still running? (d) is client associated? (e) can client reconnect and pass internet? (f) are other connected clients unaffected?
- If client disappeared and `platformPausedByMac` is unavailable/false, classify as `UNVERIFIED_DISCONNECTED`, not proven success. If a reliable Samsung native readback confirms PAUSED despite disconnection, classify separately (`NATIVE_PAUSED_CONFIRMED`, association OFFLINE); do not require Wi-Fi continuity as the sole success condition.
- If Samsung readback specifically confirms not paused, record `NATIVE_NOT_PAUSED` and the contradiction without incorrectly assuming a successful pause.
- After resume, only `CONFIRMED_ACTIVE` when native evidence supports it. Offline ALLOW intent must be visibly pending verification.
- Add explicit test matrix for `preCallPaused=false/true/null`, `postCallPaused=false/true/null`, association LOST/ONLINE, API exception/nonexception, and firmware states.
- Keep intent and observed state separated in REST responses, Android ViewModel, and web renderer; telemetry should never invent a successful unblock.
- Preserve bounded polling, last state, evidence timestamp, and logs. Do not assume an absent client is forgotten or erase their policy.

## 5. Scheduled per-device pause and automatic resume

Implement an **Access Schedule** feature for each known client, with a consistent Android UI + web UI + REST API.

### Data model

- Stable schedule ID, target MAC, enabled flag, local `startTime`, local `endTime`, selected weekdays (Mon–Sun), IANA timezone (default device timezone; explicit UI display), created/updated timestamp, optional short label, and optional exception/override expiration.
- Support cross-midnight windows, e.g. **22:00 to 07:00 the next morning**, with correct weekday assignment to the **start day**.
- At least one recurring schedule per client; preferably allow multiple independently enabled windows and safely OR their matches.
- Validate overlapping windows, equal start/end (reject unless explicitly defined as 24 hours), invalid values, DST transitions, timezone changes, and weekday boundaries.
- Persist using existing storage conventions and add migration / backup / restore support if present in the current branch.

### Enforcement contract

- At schedule start: add `SCHEDULE` reason, recompute desired state, call the same **Samsung native Pause Sharing** path as manual pause.
- At schedule end: clear only the `SCHEDULE` reason. Resume native sharing **only if no other active reason remains**.
- If the client is offline when the schedule ends, persist desired ALLOW and prepare an offline-safe resume reconciliation. Never keep the old pause indefinitely just because client disappeared from a live list.
- Do not grant credits, reset quota, or clear manual pause when schedules end.
- Show next transition time, timezone, schedule origin, last execution time/outcome, and any pending native verification.
- Serialize boundary transitions by MAC with policy versions; handle app restart, reboot, clock/timezone change, hotspot toggle, Shizuku disconnect/reconnect, and missed boundary catch-up. Recompute desired state from current wall-clock time, not only from past alarm events.
- Never auto-start or force-stop the user's hotspot merely to execute a schedule; when hotspot is off or privileges unavailable, queue intent, surface failure, and reconcile safely later.

### Reliable scheduling on Android 14

- Choose Android scheduling APIs **after inspecting targetSdk, installed dependencies, battery constraints and app foreground service architecture**.
- `WorkManager` recurring work is inexact with a minimum 15-minute interval; it cannot promise a pause exactly at 22:00. For precise boundaries investigate `AlarmManager` with `canScheduleExactAlarms()` and correct special-access UX if justified and allowed. Android 14 denies `SCHEDULE_EXACT_ALARM` by default for many newly installed apps. Provide an honest inexact fallback and display degraded precision; never claim exact timing without permission.
- Schedule next distinct start/end transitions instead of polling every second. Recalculate on boot/timezone/time changes and on reconnect to privileged service. Do not silently bypass background-start restrictions.
- Document Samsung battery optimization and limitations; log the actual execution and native verification timestamps.

### UI example

```
Access schedule                       Enabled [on]
Name: Night pause
Days: Mon Tue Wed Thu Fri Sat Sun
From: 22:00                  Until: 07:00 (+1 day)
Timezone: America/Sao_Paulo
Next change: Today 22:00 — Pause
After window ends: Allow access if no other restriction remains
[Save schedule] [Disable]
```

### Scheduling acceptance cases

- 21:59 eligible client ACTIVE -> 22:00 PAUSE requested -> 07:00 next day ALLOW requested.
- Manually paused client remains paused after schedule ends.
- Quota exhausted client remains paused after schedule ends.
- Resume while client is offline at 07:00 persists desired ALLOW and is reconciled when client reappears.
- Weekend-only window starting Saturday 23:00 ending Sunday 08:00 attributed correctly.
- Overlap two schedules; ending one does not resume while the other still applies.
- Offline hotspot / Shizuku disconnected / phone reboot: no false native-success claims; eventual policy catch-up.

## 6. Web UI redesign — professional product, not generic AI dashboard

The user finds the current web UI too formulaic, dark-glowing, badge-heavy and filled with repetitive nested cards, chunky outlined buttons and raw diagnostics. Implement a **substantially modernized, restrained, responsive application design** while preserving existing functionality.

### Visual design direction

- A polished, pragmatic **network management console** with clear hierarchy, generous but controlled whitespace, consistent typography, understated borders, subtle elevation, near-neutral dark palette and one teal/green accent. Avoid gradients/glows on every component, animated decorations, excessive rounded pills, giant heading padding, and repeated status badges.
- Use a coherent spacing scale and type scale; restrained capitalization; clear button hierarchy: primary / secondary / destructive / text. Reserve strong red for actual errors, not merely offline/unverified.
- Desktop: compact left sidebar or well-proportioned top navigation; device list as an informative responsive table, with filters for Online / Offline / Paused / Needs attention; device detail with a clear identity/status header, one primary action, compact consumption summary, schedule section, historical chart and accordion diagnostics.
- Mobile: compact cards, sticky bottom navigation with max five destinations, primary action easy to reach, no horizontally overflowing tables or modals.
- Do not duplicate a top-right global Connected indicator on every page if a single server status is already visible. Keep network/session status discoverable in Server.
- Move About to Server (or settings subpage); move Shizuku state/diagnostics to Server. Keep core dashboard KPIs meaningful (connected devices, cycle traffic, upstream). Avoid duplicated online count.
- Collapse raw strings such as `WIFI_DISCONNECTED`, `SemWifiManager.getWifiApClientDetails(...)`, MAC diagnostics, `policyVersion`, and counters into optional Diagnostics. Show human readable copy with a timestamp and provide a copy diagnostics action.
- Combine quota and remaining intelligently. When unlimited, show **Available: Unlimited** rather than `0 B`. For finite limits show quota total, usage, remaining, credits and a restrained progress bar. Baseline is advanced telemetry; do not put it next to everyday usage KPIs. Historical 30-day total may differ from current cycle; label both windows clearly.
- Show `Wi-Fi Sharing: no measurement available` when telemetry is partial/unsupported, not numeric zero unless zero is truly observed. Preserve exports.
- Device page example: `Baby shookie` / `Galaxy J5 Prime` / connection `Offline`, policy `Manual pause requested`, native check `Not confirmed`. Main button **Allow reconnect**. Secondary actions grouped under a single `More` menu.
- Avoid duplicate explanatory labels `Pausa manual` plus `Falha na verificação`. One status, one reason, one concise verification note.
- Add Access Schedule UI to device detail and known-client list. Provide a compact `Next change` line.
- Add new DNS + global domain-blocking navigation/settings from previous v0.12 specification, without regressions; make unsupported/enforcement-unverified capabilities conspicuous without flooding the main screen.
- Use robust focus states, screen-reader semantics, keyboard navigation, AA contrast, dialog escape/outside-click semantics, and prefers-reduced-motion support. Don't render decorative controls that do nothing.

### Component behavior / information architecture

1. **Overview** — 3-4 useful KPIs, concise server/host status, quick link to clients requiring attention, traffic history; no repeated Shizuku card.
2. **Clients** — name, connection, effective access state, usage, next schedule transition; filter/sort/search; offline known-client management. Contextual action `Pause` *or* `Resume/Allow reconnect`, never both in conflict.
3. **Client detail** — one action, access policy (with independent pause reasons), usage summary, **Access Schedule**, 7/30-day report, collapsed Technical diagnostics.
4. **Reports** — preserve time filters/export and make partial telemetry meaningful.
5. **Server** — bind addresses/listeners, browser sessions, master password, Shizuku status, host battery %, charging status, battery temperature (clearly labeled; do not imply CPU temperature). Show `Unavailable` if the API cannot report it.
6. **Settings** — DNS and global domain blocking if available, advanced operational settings, About linked from Server. Maintain routing/back-navigation and session/CSRF security.

Create lightweight design tokens or a small reusable CSS component system; avoid bolting on an oversized UI framework unnecessarily. Keep backend and frontend build paths intact, and ensure asset cache invalidation after shipping updates.

## 7. REST + Android integration

- Share **one policy/scheduling engine** across Android native screens and embedded Web REST: no independent JavaScript timers as the enforcement authority.
- Add versioned authenticated endpoints for GET/PUT/DELETE schedule(s) per MAC, and route to existing shared backend, e.g. `/api/v1/clients/{mac}/schedules` (verify routing conflicts before implementation). Preserve CSRF, cookies, rate limits, idempotency, input validation, and session authorization. Do not expose schedule changes anonymously.
- Return explicit fields `desired_access`, `pause_reasons[]`, `association`, `native_enforcement`, `verification_timestamp`, `operation_status`, `next_schedule_transition`, and structured warnings; preserve old fields when backward compatibility requires them.
- Existing pause/resume endpoints remain usable; 202/deferred outcomes are well-defined and must not break older clients. No infinite `Applying...` status when the browser revisits the page later.
- Update Android Compose UI with the same conditional pause/resume action, offline client policy handling and schedule editor. Test web and native workflows interchangeably.
- Maintain single authoritative policy version; concurrency-safe updates from web, local UI, quota exhaustion, schedules, and Shizuku service callbacks. Events need operation ID, source and outcome; do not log sensitive browser secrets.

## 8. Regression checklist and device acceptance plan

1. **Pause while online**, observe Samsung API call and platform state; if Wi-Fi disconnects, label honest unverified result, keep resume possible.
2. **Resume while offline**, persist ALLOW, try Samsung native unpause, reconnect device, verify actual internet. Include recovery path when Samsung refuses offline update.
3. **Pause twice**; second invocation is idempotent/no repeated false 409 and no destroyed status.
4. **Two simultaneous clients**; pausing Baby shookie must not pause another device.
5. **Separate pause reasons**: manual + schedule + quota; removing one cannot erase others. Granting credits must not wipe manual/schedule pause.
6. **Schedule crossing midnight**; start/end and weekdays; reboot and service reconnect; inexact timing disclosure.
7. **Unknown native state**: never display `Pausado` or `Ativo` as verified without evidence.
8. **Web/Android parity**: same policy and actions with proper user-friendly labels; exercise mobile and desktop responsive design.
9. **DNS/global domain filters**: preserve v0.12 code; functionality **not yet validated by user**. Test 4G/5G vs Wi-Fi Sharing separately, and check native pause and Tailscale unchanged. Do not claim blocking is verified based solely on saved rules.
10. **Report integrity**: current-cycle usage and 30-day usage labeled separately, partial or unsupported Wi-Fi-sharing counters not presented as measured 0; CSV/JSON exports unchanged.
11. **Security**: authenticated session, CSRF, request idempotency, saved policies and schedules persist; no unauthorized route changes.
12. **Host telemetry**: real battery, charging status and battery temperature if provided; not guessed CPU values; loading and unavailable states.

Add deterministic JVM tests for policy reasons, offline resume intents, verification matrix, scheduler windows/timezone/weekdays, idempotency/version races, and backward migrations. Add integration or instrumentation tests for REST/UI where feasible. Real-device tests remain mandatory for Samsung native behavior. Make no claims of hardware validation if a device test was not actually run.

## 9. Delivery contract for the implementing LLM

1. Inspect actual working branch, `git status`, version, local changes, and installed tests first. Protect unpublished v0.11/v0.12 changes; don't reset/hard-reset/rebase or alter unrelated project code.
2. Implement fixes in the app code: policy storage, reconciliation, native verification, Android UI, REST, modern Web, and schedules. Do not stop at adding placeholder screens or a feasibility report.
3. Avoid replacing native Samsung Pause Sharing. Do not install root rules, VPN forwarding or new TUN paths as part of the pause/scheduling fix.
4. Keep DNS/domain functionality from the existing v0.12 scope; do not mark it validated unless tested.
5. Run compilation and tests, report failures and reproducible commands, create a debug APK if environment allows; do not claim a successful APK without an actual artifact.
6. Report: changed files, relevant architecture decisions, screenshots of redesigned desktop/mobile if possible, policy/schedule test matrix, Android 14 scheduling limitations, firmware questions requiring S23 Ultra verification, and a concise manual test protocol.
7. Flag the difference between *policy accepted*, *native invocation returned*, *native state observed*, and *client really reconnects and navigates*. These must remain distinct through UI and API.

## References

- Target: https://github.com/geraldotech/hotspot-poc
- Samsung pause inspector: https://github.com/geraldotech/hotspot-poc/blob/main/app/src/main/java/com/example/shizuku/SamsungPauseSharingInspector.kt
- Verification monitor (older public main): https://github.com/geraldotech/hotspot-poc/blob/main/app/src/main/java/com/example/verification/VerificationMonitor.kt
- Repository policy integration (older public main): https://github.com/geraldotech/hotspot-poc/blob/main/app/src/main/java/com/example/data/HotspotRepository.kt
- Shared policy store (older public main): https://github.com/geraldotech/hotspot-poc/blob/main/app/src/main/java/com/example/data/ClientPolicyStore.kt
- Reference DNS and domain filter: https://github.com/geraldotech/shizzyluna2/blob/main/app/src/main/java/dev/shizzi/DomainBlockingEngine.kt
- Android alarm APIs: https://developer.android.com/develop/background-work/services/alarms
- Android 14 exact-alarm restrictions: https://developer.android.com/about/versions/14/changes/schedule-exact-alarms
