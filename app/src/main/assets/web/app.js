(() => {
  'use strict';

  const BASE = '/api/v1';
  const $ = (id) => document.getElementById(id);
  const MAC_REGEX = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

  // Kept strictly in JS memory (never localStorage/URL/hash/HTML).
  let csrfToken = '';
  let sessionInfo = null;
  let clients = [];
  let status = null;
  let aboutInfo = null;
  let modalAction = null;
  let busy = false;
  let pollSeq = 0;

  let currentRoute = { view: 'home', mac: null };
  let activePairing = null;
  let pairingPollTimer = null;

  let clientFilterMode = 'all'; // 'all' | 'online' | 'offline' | 'paused' | 'attention'
  let clientSearchTerm = '';
  let clientSortMode = 'status'; // 'status' | 'name' | 'usage'

  let reportRangeMode = '30';
  let reportClientMac = '';
  let reportCustomFrom = '';
  let reportCustomTo = '';
  let reportData = null;
  let detailReportData = null;
  let detailScheduleData = null;
  let detailRangeMode = '30';

  let dnsStatusData = null;
  let selectedDnsPreset = 'SYSTEM';
  let domainRulesList = [];
  let domainEventsList = [];
  let hostDeviceData = null;
  let hostUptimeAnchor = {
    perfMs: 0,
    deviceMs: null,
    deviceBootApproxMs: null,
    hotspotMs: null,
    hotspotProv: 'UNAVAILABLE',
    hotspotStale: false,
    serverMs: null,
    serverRunning: false,
  };
  let hostHistoryLoaded = false;
  let hostHistoryLoading = false;
  let editRuleTarget = null;
  let scheduleModalList = [];
  let scheduleEditIndex = -1;

  const esc = (s) =>
    String(s ?? '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[c]));

  const display = (s) => (s === undefined || s === null || s === '' ? '—' : String(s));

  const fmtBytes = (n) => {
    if (n === null || n === undefined || n === '') return '—';
    n = Number(n);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${Math.round(n)} B`;
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do {
      n /= 1024;
      i++;
    } while (n >= 1024 && i < u.length - 1);
    return `${n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2)} ${u[i]}`;
  };

  const fmtRemainingTime = (sec, fallbackMin) => {
    if (sec !== null && sec !== undefined && Number.isFinite(Number(sec))) {
      const s = Math.max(0, Math.floor(Number(sec)));
      if (s === 0) return '0 min';
      if (s < 60) return `${s} s`;
      const mins = Math.ceil(s / 60);
      if (mins < 60) return `${mins} min`;
      const h = Math.floor(mins / 60);
      const m = mins % 60;
      return m > 0 ? `${h}h ${m}m` : `${h}h`;
    }
    if (fallbackMin !== null && fallbackMin !== undefined) {
      return `${fallbackMin} min`;
    }
    return 'Unlimited';
  };

  const fmtTimestamp = (ms) => {
    if (!ms || Number(ms) <= 0) return 'Never checked';
    try {
      return new Date(Number(ms)).toLocaleString();
    } catch {
      return String(ms);
    }
  };

  const niceUp = (s) =>
    ({ CELLULAR: '4G / 5G', WIFI_SHARING: 'Wi-Fi Sharing', WIFI: 'Wi-Fi', MOBILE: '4G / 5G' }[s] ||
    display(s));

  const formatDurationMs = (ms) => {
    if (ms === null || ms === undefined || !Number.isFinite(Number(ms)) || Number(ms) < 0) return 'Unavailable';
    const totalSec = Math.floor(Number(ms) / 1000);
    const days = Math.floor(totalSec / 86400);
    const hours = Math.floor((totalSec % 86400) / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    if (days > 0) return `${days}d ${hours}h ${mins}m`;
    if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
    if (mins > 0) return `${mins}m ${secs}s`;
    return `${secs}s`;
  };

  const fmtBytesPair = (avail, total) => {
    if (avail === null || avail === undefined || total === null || total === undefined) return 'Unavailable';
    const a = Number(avail);
    const t = Number(total);
    if (!Number.isFinite(a) || !Number.isFinite(t) || t <= 0) return 'Unavailable';
    const used = Math.max(0, t - a);
    return `${fmtBytes(a)} free / ${fmtBytes(t)} (${Math.round((used / t) * 100)}% used)`;
  };

  const fmtRate = (bps) => {
    if (bps === null || bps === undefined || !Number.isFinite(Number(bps)) || Number(bps) < 0) return 'Unavailable';
    const v = Number(bps);
    if (v < 1024) return `${Math.round(v)} B/s`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(v >= 102400 ? 0 : 1)} KB/s`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB/s`;
  };

  const normalizeEnforcementActive = (enf) => {
    if (!enf || typeof enf !== 'object') return false;
    if (typeof enf.active === 'boolean') return enf.active;
    if (typeof enf.applied === 'boolean') return enf.applied;
    return false;
  };

  const toast = (msg, error = false) => {
    const e = $('toast');
    e.textContent = msg;
    e.className = `toast${error ? ' error' : ''}`;
    e.style.display = 'block';
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => {
      e.style.display = 'none';
    }, 5200);
  };

  function makeIdempotencyKey(op) {
    return `web_${op}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  }

  function suggestBrowserLabel() {
    const ua = navigator.userAgent || '';
    const browser = /Edg\//.test(ua)
      ? 'Edge'
      : /Firefox\//.test(ua)
      ? 'Firefox'
      : /SamsungBrowser\//.test(ua)
      ? 'Samsung Internet'
      : /Chrome\/|CriOS\//.test(ua)
      ? 'Chrome'
      : /Safari\//.test(ua)
      ? 'Safari'
      : 'Browser';
    const os = /Windows/.test(ua)
      ? 'Windows'
      : /Android/.test(ua)
      ? 'Android'
      : /iPhone|iPad/.test(ua)
      ? 'iOS'
      : /Mac/.test(ua)
      ? 'macOS'
      : /Linux/.test(ua)
      ? 'Linux'
      : '';
    return os ? `${browser} · ${os}` : browser;
  }

  function updateVersionLabels(versionStr) {
    if (!versionStr) return;
    $('brandVersion').textContent = `CONTROL CENTER v${versionStr}`;
  }

  function setStatusIndicator(mode, label, sideNote) {
    const dot = $('statusDot');
    dot.classList.remove('online', 'warn');
    if (mode === 'online') dot.classList.add('online');
    else if (mode === 'warn') dot.classList.add('warn');

    $('connectionStatus').textContent = label;
    $('sideConn').textContent = sideNote || label;

    const badge = $('serverBadge');
    if (mode === 'online') {
      badge.textContent = 'Session approved';
      badge.className = 'chip';
    } else if (mode === 'warn') {
      badge.textContent = 'Approval required';
      badge.className = 'chip warn';
    } else {
      badge.textContent = 'Unauthenticated';
      badge.className = 'chip off';
    }
  }

  function parseJson(s) {
    try {
      return JSON.parse(s);
    } catch {
      return null;
    }
  }

  async function api(path, { method = 'GET', body, idempotencyOp, signal } = {}) {
    const timeoutMs = Math.max(2, Math.min(60, Number($('timeoutInput').value) || 8)) * 1000;
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), timeoutMs);
    if (signal) signal.addEventListener('abort', () => abort.abort(), { once: true });

    const headers = { Accept: 'application/json' };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const upperMethod = method.toUpperCase();
    if (upperMethod !== 'GET' && upperMethod !== 'HEAD') {
      if (csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
      }
      if (idempotencyOp) {
        headers['Idempotency-Key'] = makeIdempotencyKey(idempotencyOp);
      }
    }

    try {
      const r = await fetch(BASE + path, {
        method: upperMethod,
        credentials: 'same-origin',
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: abort.signal,
        cache: 'no-store',
      });
      const raw = await r.text();
      const json = parseJson(raw);
      if (!r.ok) {
        const code = json?.error?.code || '';
        const errMsg =
          json?.error?.message || json?.message || json?.error || raw.slice(0, 160) || r.statusText;
        const e = new Error(`HTTP ${r.status}: ${typeof errMsg === 'string' ? errMsg : JSON.stringify(errMsg)}`);
        e.httpStatus = r.status;
        e.apiCode = code;
        e.payload = json;
        e.retryAfter = Number(r.headers.get('Retry-After') || 0);
        throw e;
      }
      const result = json ?? { raw };
      result._httpStatus = r.status;
      return result;
    } catch (err) {
      if (err.name === 'AbortError') {
        throw new Error('Request timed out communicating with Galaxy Hotspot Manager.');
      }
      if (err instanceof TypeError) {
        throw new Error('Cannot reach Galaxy Hotspot Manager server. Verify hotspot & REST server.');
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function normClient(c) {
    const mac = (c.mac ?? c.mac_address ?? '').toLowerCase();
    const customName = c.custom_name ?? null;
    const detectedName = c.detected_name ?? null;
    const displayName = c.device_name ?? customName ?? detectedName ?? c.name ?? c.hostname ?? 'Device';
    const connected = c.wifi_associated ?? c.connected ?? false;
    return {
      mac,
      name: displayName,
      customName,
      detectedName,
      ip: c.ip_address ?? c.ip ?? '',
      connected,
      association: c.association ?? (connected ? 'ONLINE' : 'OFFLINE'),
      desiredState: c.desired_state ?? (c.paused ? 'PAUSED' : 'ACTIVE'),
      desiredAccess: c.desired_access ?? (c.desired_state === 'PAUSED' ? 'PAUSE' : 'ALLOW'),
      operationalStatus: String(c.operational_status ?? '').toUpperCase(),
      operationalLabel: c.operational_label ?? '',
      operationStatus: String(c.operation_status ?? '').toUpperCase(),
      observedNativeState: String(c.observed_native_state ?? '').toUpperCase(),
      nativeEnforcement: String(c.native_enforcement ?? 'UNVERIFIED').toUpperCase(),
      verificationTimestamp: c.verification_timestamp ?? null,
      verificationProvenance: c.verification_provenance ?? null,
      offlineResumePending: Boolean(c.offline_resume_pending),
      pendingNativeAction: c.pending_native_action ? String(c.pending_native_action).toUpperCase() : null,
      pendingActionHalted: Boolean(c.pending_action_halted),
      pendingActionAttempts: Number(c.pending_action_attempts || 0),
      pendingActionReason: c.pending_action_reason ?? null,
      pendingActionDeliveryState: c.pending_action_delivery_state ? String(c.pending_action_delivery_state).toUpperCase() : null,
      lastReleaseOutcome: c.last_release_outcome ? String(c.last_release_outcome).toUpperCase() : null,
      lastReleaseOutcomeAtMs: c.last_release_outcome_at_ms ?? null,
      nativeApiCallStatus: String(c.native_api_call_status ?? 'NOT_REQUESTED').toUpperCase(),
      releaseState: c.release_state ? String(c.release_state).toUpperCase() : null,
      retryReleaseAllowed: typeof c.retry_release_allowed === 'boolean' ? c.retry_release_allowed : null,
      operationInFlight: c.operation_in_flight === true,
      attentionRequired: typeof c.attention_required === 'boolean' ? c.attention_required : null,
      actionLabel: c.action_label ?? null,
      actionOp: c.action_op ?? null,
      nativeStateNote: c.native_state_note ?? null,
      enforcement: c.enforcement_status ?? c.enforcement ?? 'NOT_REQUESTED',
      connectivityVerified: c.connectivity_verified ?? 'UNKNOWN',
      policyVersion: Number(c.policy_version || 1),
      usage: c.consumed_bytes ?? c.usage_bytes ?? null,
      baselineBytes: c.quota_baseline_bytes ?? c.baseline_bytes ?? null,
      remaining: c.remaining_quota_bytes ?? c.remaining_bytes ?? null,
      desiredQuotaMb: c.desired_quota_mb ?? c.policy_quota_mb ?? null,
      quota: c.effective_quota_mb ?? c.policy_quota_mb ?? c.quota_mb ?? null,
      desiredTimeMin: c.policy_time_minutes ?? null,
      effectiveTimeMin: c.effective_time_minutes ?? null,
      bonusMb: c.bonus_credit_mb ?? 0,
      bonusMin: c.bonus_credit_minutes ?? 0,
      timeSeconds: c.remaining_time_seconds ?? null,
      timeMinutesFallback: c.time_remaining_minutes ?? null,
      isExpired: Boolean(c.is_expired),
      expiredReason: c.expired_reason ?? null,
      pauseReasons: Array.isArray(c.pause_reasons) ? c.pause_reasons.map((x) => String(x).toUpperCase()) : [],
      scheduleSummary: c.schedule_summary ?? null,
      nextScheduleTransition: c.next_schedule_transition ?? null,
      telemetryUnavailable: Boolean(c.telemetry_unavailable),
      counterSource: c.counter_source ?? null,
      discontinuityCount: Number(c.discontinuity_count || 0),
      lastSeenAtMs: c.last_seen_at_ms ?? null,
      raw: c,
    };
  }

  function reasonLabelText(code) {
    switch (String(code || '').toUpperCase()) {
      case 'MANUAL_PAUSE': return 'Manual pause';
      case 'SCHEDULE': return 'Schedule active';
      case 'DATA_QUOTA_EXHAUSTED': return 'Data quota reached';
      case 'TIME_LIMIT_EXPIRED': return 'Time limit reached';
      case 'ADMIN_HOLD': return 'Admin hold';
      default: return String(code || '');
    }
  }

  function presentClientState(c) {
    const reasons = c.pauseReasons || [];
    const hasManual = reasons.includes('MANUAL_PAUSE');
    const hasSchedule = reasons.includes('SCHEDULE');
    const hasQuota = reasons.includes('DATA_QUOTA_EXHAUSTED') || reasons.includes('TIME_LIMIT_EXPIRED');
    const hasAdmin = reasons.includes('ADMIN_HOLD');
    const online = c.association === 'ONLINE' || c.connected === true;
    const isPausedDesired = c.desiredAccess === 'PAUSE' || c.desiredState === 'PAUSED' || reasons.length > 0;
    const apiStatus = String(c.nativeApiCallStatus || 'NOT_REQUESTED').toUpperCase();
    const delivery = c.pendingActionDeliveryState;
    const inFlight =
      c.operationInFlight === true ||
      c.operationalStatus === 'APPLYING_PAUSE' ||
      c.operationalStatus === 'PAUSE_REQUESTED' ||
      c.operationalStatus === 'APPLYING_RESUME' ||
      c.operationalStatus === 'RESUME_REQUESTED';

    const nativeConfirmedPaused = c.nativeEnforcement === 'CONFIRMED_PAUSED' || c.observedNativeState === 'PAUSED_VERIFIED';
    const nativeConfirmedActive = c.nativeEnforcement === 'CONFIRMED_ACTIVE' || c.observedNativeState === 'SHARING_ACTIVE';
    const nativeFailed =
      apiStatus === 'CALL_FAILED' ||
      apiStatus === 'PERMISSION_DENIED' ||
      apiStatus === 'UNAVAILABLE' ||
      c.nativeEnforcement === 'CALL_FAILED' ||
      c.enforcement === 'FAILED' ||
      c.observedNativeState === 'NATIVE_NOT_PAUSED' ||
      c.observedNativeState === 'PERMISSION_DENIED' ||
      c.observedNativeState === 'FAILED';

    let badgeLabel = 'Unknown';
    let badgeTone = 'neutral';
    let reasonText = 'No active restriction';
    let nativeNote = '';
    let cta = { op: 'pause', label: 'Pause access', cls: 'danger', disabled: false };
    let needsAttention = false;
    let suppressConflictingActions = false;

    // 1. Operation in flight or inside its bounded verification window
    if (inFlight) {
      const pausing = c.operationalStatus === 'APPLYING_PAUSE' || c.operationalStatus === 'PAUSE_REQUESTED' || isPausedDesired;
      badgeLabel = pausing ? 'Pausing…' : 'Resuming…';
      badgeTone = 'warn';
      reasonText = 'Waiting for bounded native confirmation';
      nativeNote = 'Command in flight — duplicate and conflicting actions disabled';
      cta = { op: 'none', label: badgeLabel, cls: 'secondary', disabled: true };
      needsAttention = false;
      suppressConflictingActions = true;
      return { badgeLabel, badgeTone, reasonText, nativeNote, cta, online, needsAttention, isPausedDesired, suppressConflictingActions };
    }

    // 2. Effective hold remains (OR semantics across all 5 PauseReasons)
    if (isPausedDesired) {
      const reasonParts = reasons.map(reasonLabelText).filter(Boolean);
      reasonText = reasonParts.length ? reasonParts.join(' · ') : 'Pause requested';

      if (hasQuota) {
        badgeLabel = online ? 'Limit reached' : 'Limit reached · Offline';
        badgeTone = 'off';
      } else if (hasSchedule && !hasManual && !hasAdmin) {
        badgeLabel = online ? 'Paused by schedule' : 'Scheduled pause · Offline';
        badgeTone = online ? 'warn' : 'neutral';
      } else if (online) {
        badgeLabel = nativeConfirmedPaused ? 'Paused' : nativeFailed ? 'Pause failed' : 'Paused';
        badgeTone = nativeFailed ? 'off' : 'warn';
      } else {
        badgeLabel = hasSchedule ? 'Scheduled pause · Offline' : 'Paused · Offline';
        badgeTone = 'neutral';
      }

      if (nativeConfirmedPaused) {
        nativeNote = 'Native check: confirmed paused';
      } else if (nativeFailed) {
        nativeNote = c.nativeStateNote || 'Native check: platform reported active or call failed';
        needsAttention = true;
      } else if (!online) {
        nativeNote = 'Native check: unconfirmed while offline';
      } else {
        nativeNote = 'Native state unavailable';
      }

      if (hasQuota) {
        cta = { op: 'credits', label: '+ Add credits', cls: 'primary', disabled: false };
      } else if (!online && (hasManual || !reasons.length)) {
        cta = { op: 'allowReconnect', label: 'Allow reconnect', cls: 'green', disabled: false };
      } else if (hasSchedule && !hasManual && !hasAdmin) {
        cta = { op: 'overrideSchedule', label: 'Override (1h)', cls: 'secondary', disabled: false };
      } else {
        cta = { op: 'resume', label: 'Resume access', cls: 'green', disabled: false };
      }
    } else {
      // All remaining rows assume ALLOW (no effective hold).
      const isDispatchedUnverified =
        delivery === 'DISPATCHED_UNVERIFIED' ||
        c.lastReleaseOutcome === 'APPLIED_UNVERIFIED' ||
        c.releaseState === 'APPLIED_UNVERIFIED';
      const isLegacyAmbiguous = delivery === 'LEGACY_AMBIGUOUS' || c.releaseState === 'LEGACY_AMBIGUOUS';
      const hasGenuineUndeliveredOfflineRelease =
        !online &&
        !isDispatchedUnverified &&
        !isLegacyAmbiguous &&
        (c.offlineResumePending || c.pendingNativeAction === 'RESUME') &&
        (delivery == null || delivery === 'NOT_DISPATCHED' || delivery === 'FAILED');

      const callSucceededUnverified =
        online &&
        (apiStatus === 'CALL_SUCCEEDED' ||
          isDispatchedUnverified ||
          c.observedNativeState === 'CALL_SUCCEEDED_PAUSE_UNVERIFIED' ||
          c.enforcement === 'APPLIED_UNVERIFIED');

      if (hasGenuineUndeliveredOfflineRelease) {
        // 3. Offline with genuine undelivered release
        badgeLabel = 'Release pending · Offline';
        badgeTone = 'warn';
        reasonText = 'Saved release intent will reconcile on reconnect';
        nativeNote = 'Offline with undelivered release intent';
        cta = { op: 'allowReconnect', label: 'Retry release', cls: 'green', disabled: false };
        needsAttention = true;
      } else if (online && nativeConfirmedActive) {
        // 4. Online, fresh trusted paused=false
        badgeLabel = 'Active';
        badgeTone = '';
        reasonText = 'Sharing active';
        nativeNote = 'Native check: confirmed active';
        cta = { op: 'pause', label: 'Pause access', cls: 'danger', disabled: false };
      } else if (online && nativeConfirmedPaused) {
        // 5. Online, fresh stable paused=true despite ALLOW
        badgeLabel = 'Still paused on Samsung';
        badgeTone = 'off';
        reasonText = 'Desired: Allow · Samsung still reports paused';
        nativeNote = 'Native check: still paused on Samsung despite Allow policy';
        cta = { op: 'resume', label: 'Retry release', cls: 'green', disabled: false };
        needsAttention = true;
      } else if (nativeFailed) {
        // 6. Definite invocation failure, bridge unavailable, or permission denied
        const permDenied = apiStatus === 'PERMISSION_DENIED' || c.observedNativeState === 'PERMISSION_DENIED';
        const svcUnavailable = apiStatus === 'UNAVAILABLE';
        badgeLabel = permDenied ? 'Permission denied' : svcUnavailable ? 'Waiting for Shizuku' : 'Release failed';
        badgeTone = 'off';
        reasonText = c.nativeStateNote || 'Native call reported failure';
        nativeNote = reasonText;
        const canRetry = !permDenied && !svcUnavailable;
        cta = canRetry
          ? { op: online ? 'resume' : 'allowReconnect', label: 'Retry release', cls: 'green', disabled: false }
          : { op: 'pause', label: 'Pause access', cls: 'danger', disabled: svcUnavailable };
        needsAttention = true;
      } else if (callSucceededUnverified) {
        // 7. Online, call succeeded, no reliable bit or contradiction after bounded checks
        badgeLabel = 'Allowed by policy';
        badgeTone = '';
        reasonText = 'Allowed by policy';
        nativeNote = 'Native state unavailable';
        cta = { op: 'pause', label: 'Pause access', cls: 'danger', disabled: false };
        needsAttention = false;
      } else if (isLegacyAmbiguous && online) {
        // 7b. Ambiguous legacy flags (passive checks, no permanent warning)
        badgeLabel = 'Allowed by policy';
        badgeTone = '';
        reasonText = 'Legacy release state · passive checks active';
        nativeNote = 'Previous version left ambiguous release flags; no automatic unpause performed';
        cta = { op: 'pause', label: 'Pause access', cls: 'danger', disabled: false };
        needsAttention = false;
      } else {
        // 8. Default ALLOW, no evidence of pause
        badgeLabel = online ? 'Allowed by policy' : 'Offline';
        badgeTone = online ? '' : 'neutral';
        reasonText = online ? 'No active restriction' : 'Offline — no pending release';
        nativeNote = online ? 'No pause evidence observed' : 'Device offline';
        cta = { op: 'pause', label: 'Pause access', cls: 'danger', disabled: false };
      }
    }

    if (c.nextScheduleTransition?.display_label && hasSchedule) {
      reasonText += ` · Next change: ${c.nextScheduleTransition.display_label}`;
    }

    return { badgeLabel, badgeTone, reasonText, nativeNote, cta, online, needsAttention, isPausedDesired, suppressConflictingActions };
  }

  function quotaCellHtml(c) {
    const hasFinite = c.quota != null && Number(c.quota) > 0;
    const consumedStr = c.telemetryUnavailable && c.usage == null ? 'Unavailable' : fmtBytes(c.usage);
    if (!hasFinite) {
      return `
        <div class="quota-mini">
          <div><strong>${esc(consumedStr)}</strong> <span class="note">used (cycle)</span></div>
          <div class="note">Available: Unlimited</div>
        </div>
      `;
    }
    const totalBytes = Number(c.quota) * 1024 * 1024;
    const usedBytes = Number(c.usage || 0);
    const pct = Math.min(100, Math.max(0, Math.round((usedBytes / Math.max(1, totalBytes)) * 100)));
    const barCls = pct >= 95 ? 'danger' : pct >= 80 ? 'warn' : '';
    const remStr = c.remaining == null ? '—' : fmtBytes(c.remaining);
    return `
      <div class="quota-mini">
        <div><strong>${esc(consumedStr)}</strong> / ${esc(c.quota)} MB</div>
        <div class="quota-bar"><div class="quota-bar-fill ${barCls}" style="width:${pct}%"></div></div>
        <div class="note">Available: ${esc(remStr)}</div>
      </div>
    `;
  }

  function moreMenuHtml(c, presOverride) {
    const hasMac = Boolean(c.mac);
    const pres = presOverride || presentClientState(c);
    const suppress = Boolean(pres.suppressConflictingActions);
    const detailHash = `#clients/${encodeURIComponent(c.mac)}`;
    const disAttr = suppress ? 'disabled' : '';
    return `
      <div class="more-menu-wrap">
        <button class="button small secondary" type="button" data-more-toggle="${esc(c.mac)}" aria-haspopup="menu" aria-expanded="false" ${!hasMac ? 'disabled' : ''}>More ▾</button>
        <div class="more-dropdown" role="menu">
          <button type="button" data-jump="${esc(detailHash)}">Details &amp; diagnostics</button>
          <button type="button" data-op="schedule" data-mac="${esc(c.mac)}" ${disAttr}>Access schedule</button>
          <button type="button" data-op="credits" data-mac="${esc(c.mac)}" ${disAttr}>+ Add credits</button>
          <button type="button" data-op="policy" data-mac="${esc(c.mac)}" ${disAttr}>Limits &amp; policy</button>
          <button type="button" data-op="rename" data-mac="${esc(c.mac)}">Rename device</button>
          <button type="button" data-op="pause" data-mac="${esc(c.mac)}" ${disAttr}>Pause access</button>
          <button type="button" data-op="resetUsage" data-mac="${esc(c.mac)}" class="danger-item" ${disAttr}>Reset cycle baseline</button>
        </div>
      </div>
    `;
  }

  function filteredSortedClients() {
    const term = clientSearchTerm.trim().toLowerCase();
    let list = clients.filter((c) => {
      const pres = presentClientState(c);
      if (clientFilterMode === 'online' && !pres.online) return false;
      if (clientFilterMode === 'offline' && pres.online) return false;
      if (clientFilterMode === 'paused' && !pres.isPausedDesired) return false;
      if (clientFilterMode === 'attention' && !pres.needsAttention) return false;
      if (term) {
        const hay = `${c.name} ${c.detectedName || ''} ${c.mac} ${c.ip || ''}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });

    list = [...list].sort((a, b) => {
      if (clientSortMode === 'name') {
        return a.name.localeCompare(b.name);
      }
      if (clientSortMode === 'usage') {
        return (Number(b.usage) || 0) - (Number(a.usage) || 0);
      }
      // status sort: online first, then attention, then name
      const pa = presentClientState(a);
      const pb = presentClientState(b);
      if (pa.online !== pb.online) return pa.online ? -1 : 1;
      if (pa.needsAttention !== pb.needsAttention) return pa.needsAttention ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    return list;
  }

  function renderHomeClientRow(c) {
    const pres = presentClientState(c);
    const detailHash = `#clients/${encodeURIComponent(c.mac)}`;
    return `
      <div class="home-client-row">
        <div class="device-cell">
          <button class="link-btn" type="button" data-jump="${esc(detailHash)}">${esc(c.name)}</button>
          <span class="conn-line">
            <i class="dot ${pres.online ? 'online' : 'offline'}"></i>
            ${pres.online ? 'Online' : 'Offline'} · ${esc(display(c.ip))}
          </span>
        </div>
        <div class="row">
          <span class="chip ${pres.badgeTone}">${esc(pres.badgeLabel)}</span>
          <button class="button small ${pres.cta.cls}" type="button" data-op="${esc(pres.cta.op)}" data-mac="${esc(c.mac)}" ${(!c.mac || pres.cta.disabled) ? 'disabled' : ''}>${esc(pres.cta.label)}</button>
        </div>
      </div>
    `;
  }

  function renderClientsView() {
    const container = $('allClients');
    if (!csrfToken && !clients.length) {
      container.innerHTML = '<div class="panel empty">Authorize this browser to load connected and saved clients.</div>';
      return;
    }
    const list = filteredSortedClients();
    if (!list.length) {
      container.innerHTML = '<div class="panel empty">No clients match the current filter.</div>';
      return;
    }

    const tableRows = list.map((c) => {
      const pres = presentClientState(c);
      const detailHash = `#clients/${encodeURIComponent(c.mac)}`;
      const nextSched = c.nextScheduleTransition?.display_label
        ? `<div class="reason-sub">Next change: ${esc(c.nextScheduleTransition.display_label)}</div>`
        : '';
      return `
        <tr>
          <td>
            <div class="device-cell">
              <button class="link-btn" type="button" data-jump="${esc(detailHash)}">${esc(c.name)}</button>
              ${c.detectedName && c.detectedName !== c.name ? `<span class="note">Detected: ${esc(c.detectedName)}</span>` : ''}
              <span class="device-meta">${esc(c.mac)}${c.ip ? ` · ${esc(c.ip)}` : ''}</span>
            </div>
          </td>
          <td>
            <span class="conn-line"><i class="dot ${pres.online ? 'online' : 'offline'}"></i> ${pres.online ? 'Online' : 'Offline'}</span>
            <div style="margin-top:4px;"><span class="chip ${pres.badgeTone}">${esc(pres.badgeLabel)}</span></div>
            <div class="reason-sub">${esc(pres.reasonText)}</div>
            ${nextSched}
          </td>
          <td>${quotaCellHtml(c)}</td>
          <td>
            <div class="client-actions">
              <button class="button small ${pres.cta.cls}" type="button" data-op="${esc(pres.cta.op)}" data-mac="${esc(c.mac)}" ${(!c.mac || pres.cta.disabled) ? 'disabled' : ''}>${esc(pres.cta.label)}</button>
              ${moreMenuHtml(c, pres)}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    const mobileCards = list.map((c) => {
      const pres = presentClientState(c);
      const detailHash = `#clients/${encodeURIComponent(c.mac)}`;
      const availStr = c.quota != null && Number(c.quota) > 0
        ? (c.remaining != null ? fmtBytes(c.remaining) : `${c.quota} MB`)
        : 'Unlimited';
      const usedStr = c.telemetryUnavailable && c.usage == null ? 'Unavailable' : fmtBytes(c.usage);
      return `
        <article class="client-card">
          <div class="client-card-head">
            <div class="device-cell">
              <button class="link-btn" type="button" data-jump="${esc(detailHash)}">${esc(c.name)}</button>
              <span class="device-meta">${esc(c.mac)}${c.ip ? ` · ${esc(c.ip)}` : ''}</span>
              <span class="conn-line"><i class="dot ${pres.online ? 'online' : 'offline'}"></i> ${pres.online ? 'Online' : 'Offline'}</span>
            </div>
            <span class="chip ${pres.badgeTone}">${esc(pres.badgeLabel)}</span>
          </div>
          <div class="reason-sub">${esc(pres.reasonText)}</div>
          <div class="client-card-stats">
            <div><span>Used (cycle)</span><strong>${esc(usedStr)}</strong></div>
            <div><span>Available</span><strong>${esc(availStr)}</strong></div>
            <div><span>Time remaining</span><strong>${esc(fmtRemainingTime(c.timeSeconds, c.timeMinutesFallback))}</strong></div>
            <div><span>Next change</span><strong>${esc(c.nextScheduleTransition?.display_label || 'None')}</strong></div>
          </div>
          <div class="client-actions">
            <button class="button small ${pres.cta.cls}" type="button" data-op="${esc(pres.cta.op)}" data-mac="${esc(c.mac)}" ${(!c.mac || pres.cta.disabled) ? 'disabled' : ''}>${esc(pres.cta.label)}</button>
            ${moreMenuHtml(c, pres)}
          </div>
        </article>
      `;
    }).join('');

    container.innerHTML = `
      <div class="client-table-wrap">
        <table class="client-table">
          <thead>
            <tr>
              <th>Device</th>
              <th>Status &amp; schedule</th>
              <th>Cycle usage &amp; allowance</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${tableRows}</tbody>
        </table>
      </div>
      <div class="client-mobile-cards">${mobileCards}</div>
    `;
  }

  function eventsHTML(e) {
    const list = Array.isArray(e?.events) ? e.events : Array.isArray(e) ? e : [];
    if (!list.length) {
      return '<div class="empty">No events reported by API.</div>';
    }
    return list
      .slice(0, 12)
      .map((v) => {
        const msg = v.message ?? v.description ?? 'Event';
        const cat = v.category ? `[${v.category}] ` : '';
        const when = v.timestamp_ms
          ? new Date(Number(v.timestamp_ms)).toLocaleTimeString()
          : v.timestamp ?? '';
        return `<div class="event"><i class="event-dot"></i><div><strong>${esc(cat + msg)}</strong><span>${esc(when)}</span></div></div>`;
      })
      .join('');
  }

  function updateMasterPasswordGateUi(info) {
    const configured = Boolean(info?.master_password_configured);
    const lockoutActive = Boolean(info?.master_password_lockout_active);
    const retryAfter = Number(info?.master_password_retry_after_seconds) || 0;

    $('masterPasswordSection').classList.toggle('hidden', !configured);
    $('masterPasswordNotConfiguredNote').classList.toggle('hidden', configured);
    $('masterPasswordLoginBtn').disabled = !configured || lockoutActive;

    const lockoutNote = $('masterPasswordLockoutNote');
    if (configured && lockoutActive && retryAfter > 0) {
      lockoutNote.textContent = `Too many failed attempts. Retry in ${retryAfter}s.`;
      lockoutNote.classList.remove('hidden');
    } else {
      lockoutNote.textContent = '';
      lockoutNote.classList.add('hidden');
    }

    $('serverMasterPasswordStatus').textContent = configured
      ? lockoutActive
        ? `Configured (temporary lockout: ${retryAfter}s)`
        : 'Configured in Android app (PBKDF2-HMAC-SHA256)'
      : 'Not set (configure in Server tab of the Android app)';
    $('serverMasterPasswordChip').textContent = configured ? 'Configured' : 'Not set';
    $('serverMasterPasswordChip').className = configured ? 'chip' : 'chip warn';
  }

  function updateSessionUi() {
    const authed = Boolean(sessionInfo && sessionInfo.authenticated && csrfToken);
    $('pairingGate').classList.toggle('hidden', authed);
    $('logoutBtn').disabled = !authed;

    if (sessionInfo?.app_version) {
      updateVersionLabels(sessionInfo.app_version);
    }
    updateMasterPasswordGateUi(sessionInfo);

    if (authed) {
      const minsLeft = Math.max(1, Math.ceil((Number(sessionInfo.remaining_seconds) || 0) / 60));
      $('sessionDetailText').textContent =
        `Session ${sessionInfo.session_id || ''} (${sessionInfo.browser_label || 'Browser'}) · HttpOnly cookie + X-CSRF-Token active.`;
      $('sessionTtlChip').textContent = `Expires in ~${minsLeft}m`;
      $('sessionTtlChip').className = 'chip';
    } else {
      $('sessionDetailText').textContent = 'No active approved session in this browser.';
      $('sessionTtlChip').textContent = 'Unauthenticated';
      $('sessionTtlChip').className = 'chip warn';
    }
  }

  function populateReportClientSelect() {
    const select = $('reportClientFilter');
    const previous = reportClientMac || '';
    const seen = new Set();
    const opts = ['<option value="">All devices</option>'];
    clients.forEach((c) => {
      const mac = c.mac.toLowerCase();
      if (!mac || seen.has(mac)) return;
      seen.add(mac);
      opts.push(`<option value="${esc(mac)}">${esc(c.name)} (${esc(mac)})</option>`);
    });
    if (previous && !seen.has(previous.toLowerCase())) {
      opts.push(`<option value="${esc(previous)}">${esc(previous)}</option>`);
    }
    select.innerHTML = opts.join('');
    select.value = previous;
  }

  function nowPerfMs() {
    return typeof performance !== 'undefined' && typeof performance.now === 'function'
      ? performance.now()
      : Date.now();
  }

  function formatHotspotProvLabel(prov, stale) {
    const base =
      prov === 'EXACT' ? 'Exact start time' :
      prov === 'OBSERVED_FOR' ? 'Observed running for' :
      prov === 'UNKNOWN' ? 'Unknown start time' :
      'Unavailable';
    return stale ? `${base} (stale)` : base;
  }

  function updateUptimeTicks() {
    const devEl = $('hostDeviceUptime');
    const hsEl = $('hostHotspotUptime');
    const srvEl = $('hostServerUptime');
    if (!devEl || !hsEl || !srvEl) return;
    const elapsed = Math.max(0, nowPerfMs() - hostUptimeAnchor.perfMs);

    devEl.textContent = hostUptimeAnchor.deviceMs != null
      ? formatDurationMs(hostUptimeAnchor.deviceMs + elapsed)
      : 'Unavailable';
    const bootEl = $('hostDeviceBootApprox');
    if (bootEl) {
      bootEl.textContent = hostUptimeAnchor.deviceBootApproxMs
        ? `Boot ~${new Date(Number(hostUptimeAnchor.deviceBootApproxMs)).toLocaleString()}`
        : 'Boot: Unavailable';
    }

    hsEl.textContent = hostUptimeAnchor.hotspotMs != null
      ? formatDurationMs(hostUptimeAnchor.hotspotMs + (hostUptimeAnchor.hotspotStale ? 0 : elapsed))
      : 'Unavailable';
    const hsProvEl = $('hostHotspotUptimeProv');
    if (hsProvEl) {
      hsProvEl.textContent = formatHotspotProvLabel(hostUptimeAnchor.hotspotProv, hostUptimeAnchor.hotspotStale);
    }

    srvEl.textContent = hostUptimeAnchor.serverMs != null
      ? formatDurationMs(hostUptimeAnchor.serverMs + (hostUptimeAnchor.serverRunning ? elapsed : 0))
      : 'Unavailable';
    const srvProvEl = $('hostServerUptimeProv');
    if (srvProvEl) {
      srvProvEl.textContent = hostUptimeAnchor.serverRunning ? 'Current listener instance' : 'Listener stopped';
    }
  }

  function renderHostDeviceCard(hd) {
    const data = hd || hostDeviceData || status?.host_device;
    const srv = status?.rest_server;
    const conn = status?.connectivity;
    const alerts = Array.isArray(status?.host_alerts) ? status.host_alerts : [];

    // Anchor monotonic display timers on snapshot refresh
    hostUptimeAnchor = {
      perfMs: nowPerfMs(),
      deviceMs: typeof data?.device_uptime_ms === 'number' ? data.device_uptime_ms : null,
      deviceBootApproxMs: typeof data?.device_boot_approx_ms === 'number' ? data.device_boot_approx_ms : null,
      hotspotMs: typeof status?.hotspot_uptime_ms === 'number' ? status.hotspot_uptime_ms : null,
      hotspotProv: status?.hotspot_uptime_provenance || (status?.hotspot_state === 'RUNNING' ? 'UNKNOWN' : 'UNAVAILABLE'),
      hotspotStale: Boolean(status?.hotspot_uptime_stale),
      serverMs: typeof srv?.uptime_ms === 'number' ? srv.uptime_ms : null,
      serverRunning: srv?.status === 'RUNNING',
    };
    updateUptimeTicks();

    const alertBox = $('hostAlertsContainer');
    if (alertBox) {
      if (!alerts.length) {
        alertBox.style.display = 'none';
        alertBox.innerHTML = '';
      } else {
        alertBox.style.display = 'flex';
        alertBox.innerHTML = alerts.map((a) => {
          const sev = a.severity === 'err' ? 'err' : 'warn';
          return `<div class="host-alert-item ${sev}"><strong>${esc(a.title || a.code)}</strong><span>${esc(a.message || '')}</span></div>`;
        }).join('');
      }
    }

    if (!data) {
      $('hostBatteryPct').textContent = '—';
      $('hostChargingState').textContent = '—';
      $('hostBatteryTemp').textContent = 'Unavailable';
      $('hostThermalStatus').textContent = 'Unavailable';
      $('hostPowerSave').textContent = 'Unavailable';
      $('hostInteractive').textContent = 'Unavailable';
      $('hostModel').textContent = 'Unavailable';
      $('hostOs').textContent = 'Unavailable';
      $('hostRam').textContent = 'Unavailable';
      $('hostStorage').textContent = 'Unavailable';
      $('hostDeviceNote').textContent = 'Waiting for host device telemetry...';
    } else {
      const pct = data.battery_percent_label;
      const chg = data.charging_state;
      const temp = data.battery_temperature_label;
      $('hostBatteryPct').textContent = (!pct || pct === 'Unknown') ? 'Unavailable' : pct;
      $('hostChargingState').textContent = (!chg || chg === 'Unknown') ? 'Unavailable' : `${chg}${data.plugged_source && data.plugged_source !== 'Unknown' ? ` (${data.plugged_source})` : ''}`;
      $('hostBatteryTemp').textContent = (!temp || temp === 'Unknown') ? 'Unavailable' : temp;
      $('hostThermalStatus').textContent = data.thermal_status_label || 'Unavailable';
      $('hostPowerSave').textContent = typeof data.power_save_mode === 'boolean' ? (data.power_save_mode ? 'On' : 'Off') : 'Unavailable';
      $('hostInteractive').textContent = typeof data.interactive_state === 'boolean' ? (data.interactive_state ? 'Screen active' : 'Idle / screen off') : 'Unavailable';

      const hw = [data.manufacturer, data.model].filter(Boolean).join(' ');
      $('hostModel').textContent = hw || 'Unavailable';
      const osParts = [];
      if (data.android_release) osParts.push(`Android ${data.android_release}`);
      if (data.android_api != null) osParts.push(`API ${data.android_api}`);
      if (data.one_ui_version) osParts.push(`One UI ${data.one_ui_version}`);
      $('hostOs').textContent = osParts.length ? osParts.join(' · ') : 'Unavailable';
      $('hostRam').textContent = fmtBytesPair(data.ram_available_bytes, data.ram_total_bytes);
      $('hostStorage').textContent = fmtBytesPair(data.storage_available_bytes, data.storage_total_bytes);
      $('hostDeviceNote').textContent = data.note || 'Host telemetry read from Android system APIs without invasive permissions.';
    }

    // Connectivity & live traffic
    const upstreamLabel = conn?.upstream_label || (status?.upstream_mode ? niceUp(status.upstream_mode) : 'Unknown');
    $('hostUpstream').textContent = upstreamLabel;
    if (conn?.last_upstream_change_at_ms) {
      $('hostUpstreamChange').textContent = `${conn.last_upstream_change_from || '?'} → ${conn.last_upstream_change_to || '?'} (${new Date(Number(conn.last_upstream_change_at_ms)).toLocaleTimeString()})`;
    } else {
      $('hostUpstreamChange').textContent = 'None recorded';
    }
    $('hostInterface').textContent = conn?.downstream_interface || status?.hotspot_interface || 'Unavailable';
    const maxC = conn?.max_clients != null ? ` / max ${conn.max_clients}` : '';
    const connCount = conn?.connected_clients ?? status?.clients_summary?.connected_count;
    $('hostClientsCount').textContent = connCount != null ? `${connCount}${maxC}` : '—';
    $('hostBand').textContent = conn?.band_summary || 'Unknown';
    const tsIp = conn?.tailscale_ip || srv?.tailscale_ip;
    $('hostTailscale').textContent = tsIp ? `Active (${tsIp})` : (conn?.tailscale_status || srv?.tailscale_status_note || 'Not detected');

    const lt = conn?.live_traffic;
    if (!lt || lt.status === 'UNAVAILABLE') {
      $('hostLiveTraffic').textContent = 'Unavailable';
    } else if (lt.status === 'REBASELINED') {
      $('hostLiveTraffic').textContent = 'Rebaselining...';
    } else if (lt.status === 'LIVE') {
      $('hostLiveTraffic').textContent = `↓ ${fmtRate(lt.rx_bytes_per_sec)} · ↑ ${fmtRate(lt.tx_bytes_per_sec)}`;
    } else if (lt.status === 'TOTAL_ONLY') {
      $('hostLiveTraffic').textContent = `${fmtRate(lt.total_bytes_per_sec)} (total)`;
    } else {
      $('hostLiveTraffic').textContent = lt.status;
    }

    // Server health
    $('hostServerStatus').textContent = srv ? `${srv.status || '—'}${srv.bound_port ? ` :${srv.bound_port}` : ''}` : '—';
    $('hostAppVersion').textContent = status?.app_version ? `v${status.app_version}` : '—';
    const sh = status?.shizuku;
    $('hostShizukuReady').textContent = sh
      ? `${sh.user_service_bound ? 'Connected' : (sh.status || 'Disconnected')}${sh.execution_uid != null ? ` (UID ${sh.execution_uid})` : ''}`
      : '—';
    $('hostSessionsCount').textContent = srv?.browser_sessions_count != null ? String(srv.browser_sessions_count) : '—';
    const snapAge = status?.last_snapshot_age_ms;
    $('hostSnapshotAge').textContent = typeof snapAge === 'number' ? `${formatDurationMs(snapAge)} ago` : 'Unavailable';
    const apiToday = srv?.api_today;
    if (apiToday) {
      const errStr = (apiToday.errors_4xx || apiToday.errors_5xx)
        ? ` (${apiToday.errors_4xx || 0} 4xx / ${apiToday.errors_5xx || 0} 5xx)`
        : '';
      const partStr = apiToday.partial_coverage ? ' · partial' : '';
      $('hostApiToday').textContent = `${apiToday.requests ?? 0}${errStr}${partStr}`;
    } else {
      $('hostApiToday').textContent = '0';
    }
    $('hostApiLifetime').textContent = srv?.total_requests != null ? String(srv.total_requests) : '0';
  }

  function buildHostHistorySvg(samples) {
    const valid = samples.filter((s) => s.battery_percent != null || s.battery_temperature_celsius != null);
    if (!valid.length) {
      return '<div class="empty">No 5-minute history samples collected yet. Leave the app running to record trends.</div>';
    }
    const w = 640;
    const h = 130;
    const padL = 36;
    const padR = 36;
    const padT = 12;
    const padB = 22;
    const minT = Math.min(...samples.map((s) => Number(s.bucket_start_ms) || 0));
    const maxT = Math.max(...samples.map((s) => Number(s.bucket_start_ms) || 0));
    const spanT = Math.max(300000, maxT - minT);
    const xOf = (ts) => padL + ((ts - minT) / spanT) * (w - padL - padR);
    const yPct = (p) => padT + ((100 - Math.max(0, Math.min(100, p))) / 100) * (h - padT - padB);
    const yTmp = (c) => padT + ((60 - Math.max(0, Math.min(60, c))) / 60) * (h - padT - padB);

    const buildSegmentedPath = (getter, yFn) => {
      let d = '';
      let prevTs = null;
      for (const s of samples) {
        const val = getter(s);
        const ts = Number(s.bucket_start_ms) || 0;
        if (val == null || !Number.isFinite(Number(val))) {
          prevTs = null;
          continue;
        }
        const x = xOf(ts).toFixed(1);
        const y = yFn(Number(val)).toFixed(1);
        // Preserve gaps larger than 10 minutes without inventing lines across missing intervals
        if (prevTs == null || ts - prevTs > 600000) {
          d += `M${x},${y} `;
        } else {
          d += `L${x},${y} `;
        }
        prevTs = ts;
      }
      return d.trim();
    };

    const pctPath = buildSegmentedPath((s) => s.battery_percent, yPct);
    const tmpPath = buildSegmentedPath((s) => s.battery_temperature_celsius, yTmp);
    const last = valid[valid.length - 1];
    const summaryText = `${valid.length} bucket(s) · Latest: ${last.battery_percent != null ? `${last.battery_percent}%` : '—'}${last.battery_temperature_celsius != null ? ` / ${Number(last.battery_temperature_celsius).toFixed(1)}°C` : ''}`;

    return `
      <div class="note" style="margin-bottom:6px;">${esc(summaryText)} · Gaps > 10m are left blank.</div>
      <svg class="host-history-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="24-hour battery percent and temperature history chart">
        <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${h - padB}" stroke="currentColor" stroke-opacity="0.25"/>
        <line x1="${padL}" y1="${h - padB}" x2="${w - padR}" y2="${h - padB}" stroke="currentColor" stroke-opacity="0.25"/>
        <text x="4" y="${padT + 8}" font-size="10" fill="currentColor" opacity="0.65">100%</text>
        <text x="10" y="${h - padB}" font-size="10" fill="currentColor" opacity="0.65">0%</text>
        <text x="${w - padR + 4}" y="${padT + 8}" font-size="10" fill="currentColor" opacity="0.65">60°C</text>
        <text x="${w - padR + 4}" y="${h - padB}" font-size="10" fill="currentColor" opacity="0.65">0°C</text>
        ${pctPath ? `<path d="${pctPath}" fill="none" stroke="#4f8cff" stroke-width="2" />` : ''}
        ${tmpPath ? `<path d="${tmpPath}" fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="4 3" />` : ''}
      </svg>
      <div class="note">Blue solid: Battery % · Amber dashed: Battery °C</div>
    `;
  }

  async function loadHostHistory() {
    if (!csrfToken || hostHistoryLoading) return;
    const body = $('hostHistoryBody');
    if (!body) return;
    hostHistoryLoading = true;
    body.textContent = 'Loading 24-hour history...';
    try {
      const res = await api('/server/host-device/history');
      const samples = Array.isArray(res?.history?.samples) ? res.history.samples : [];
      hostHistoryLoaded = true;
      body.innerHTML = buildHostHistorySvg(samples);
    } catch (e) {
      body.innerHTML = `<div class="note">Failed to load history: ${esc(e.message)}</div>`;
    } finally {
      hostHistoryLoading = false;
    }
  }

  function render() {
    const activeClients = clients;
    const connectedCount =
      status?.clients_summary?.connected_count ??
      activeClients.filter((x) => x.connected === true).length;

    if (status?.app_version) {
      updateVersionLabels(status.app_version);
    }

    $('metricClients').textContent = status ? String(connectedCount) : '—';
    $('metricClientsHint').textContent = status
      ? `${status.clients_summary?.total_known_count ?? activeClients.length} known device(s)`
      : 'Active associations';

    const allCountersUnavailable =
      activeClients.length > 0 &&
      activeClients.every((c) => c.telemetryUnavailable && c.usage == null);
    if (!status) {
      $('metricUsage').textContent = '—';
      $('metricUsageHint').textContent = 'Current cycle sum';
    } else if (allCountersUnavailable) {
      $('metricUsage').textContent = 'Unavailable';
      $('metricUsageHint').textContent = 'No per-client counter available';
    } else {
      $('metricUsage').textContent = fmtBytes(status?.clients_summary?.total_consumed_bytes);
      $('metricUsageHint').textContent = 'Current cycle across known clients';
    }

    $('metricUpstream').textContent = status ? niceUp(status?.upstream_mode) : '—';

    const nextSched = status?.next_schedule_transition;
    const exactGranted = status?.exact_alarm_granted === true;
    const schedPrecChip = $('schedulePrecisionTopChip');
    if (status) {
      schedPrecChip.classList.remove('hidden');
      schedPrecChip.textContent = exactGranted ? 'Exact schedules' : 'Inexact schedule fallback';
      schedPrecChip.className = exactGranted ? 'chip' : 'chip warn';
      $('metricSchedules').textContent = nextSched?.display_label || 'None pending';
      $('metricSchedulesHint').textContent = exactGranted ? 'Android 14 Exact Alarms granted' : 'Inexact AlarmManager fallback';
      $('heroNextScheduleChip').textContent = nextSched?.display_label ? `Next: ${nextSched.display_label}` : 'No upcoming schedule';
      $('serverSchedulePrecisionChip').textContent = exactGranted ? 'EXACT' : 'INEXACT_FALLBACK';
      $('serverSchedulePrecisionChip').className = exactGranted ? 'chip' : 'chip warn';
      $('serverSchedulePrecisionDetail').textContent = exactGranted
        ? 'Exact alarm permission granted (SCHEDULE_EXACT_ALARM).'
        : 'Android 14 exact alarm not granted; schedules use inexact AlarmManager fallback plus catch-up evaluation.';
    } else {
      schedPrecChip.classList.add('hidden');
      $('metricSchedules').textContent = '—';
      $('heroNextScheduleChip').textContent = 'No upcoming schedule';
    }

    const shObj = status?.shizuku;
    const shBound = shObj?.user_service_bound === true;
    const showShizukuAlert = Boolean(csrfToken && status && !shBound);
    $('homeShizukuAlert').classList.toggle('hidden', !showShizukuAlert);
    if (showShizukuAlert) {
      $('homeShizukuAlertTitle').textContent = `Shizuku: ${shObj?.status || 'Disconnected'}`;
      $('homeShizukuAlertDesc').textContent =
        shObj?.permission_granted === false
          ? 'Shizuku permission pending. Open the Android app or inspect Server.'
          : 'UserService UID 2000 is not bound; native pause calls are queued until reconnected.';
    }

    const attentionClients = activeClients.filter((c) => presentClientState(c).needsAttention);
    const attentionBanner = $('homeAttentionBanner');
    if (csrfToken && attentionClients.length > 0) {
      attentionBanner.classList.remove('hidden');
      $('homeAttentionTitle').textContent = `${attentionClients.length} device(s) need attention`;
      $('homeAttentionDesc').textContent = attentionClients.slice(0, 3).map((c) => `${c.name} (${presentClientState(c).badgeLabel})`).join(' · ');
    } else {
      attentionBanner.classList.add('hidden');
    }

    if (shObj) {
      $('serverShizukuBadge').textContent = shBound ? `Connected (UID ${shObj.execution_uid ?? '2000'})` : (shObj.status || 'Inactive');
      $('serverShizukuBadge').className = shBound ? 'chip' : 'chip warn';
      $('serverShizukuSub').textContent = `Status: ${shObj.status || '—'} · Execution UID: ${shObj.execution_uid ?? '—'}`;
      $('serverShizukuDetail').textContent = `binder=${Boolean(shObj.binder_alive)} · permission=${Boolean(shObj.permission_granted)} · package=${shObj.attribution_package || '—'}`;
      const np = status?.native_pause_capability;
      $('serverNativePauseDetail').textContent = np
        ? `${np.verdict || '—'} · method=${np.preferred_method || '—'} · callable=${Boolean(np.callable)}`
        : '—';
    } else {
      $('serverShizukuBadge').textContent = '—';
      $('serverShizukuBadge').className = 'chip neutral';
      $('serverShizukuSub').textContent = 'Waiting for session...';
      $('serverShizukuDetail').textContent = '—';
      $('serverNativePauseDetail').textContent = '—';
    }

    renderHostDeviceCard(status?.host_device);

    const hotspotRunning = status?.hotspot_state === 'RUNNING';
    $('heroTitle').textContent = !csrfToken
      ? 'Browser authorization required'
      : hotspotRunning
      ? 'Samsung Hotspot Running'
      : status
      ? 'Samsung Hotspot Stopped'
      : 'Connecting to Galaxy Hotspot Manager';

    $('heroSub').textContent = status
      ? `Interface ${status.hotspot_interface || 'swlan0'}${status.hotspot_interface_ip ? ` (${status.hotspot_interface_ip})` : ''} · Origin ${window.location.host}`
      : 'Authorize this browser in Galaxy Hotspot Manager.';

    $('heroHotspotChip').textContent = status ? (hotspotRunning ? 'Hotspot ON' : 'Hotspot OFF') : '—';
    $('heroHotspotChip').className = status ? (hotspotRunning ? 'chip' : 'chip neutral') : 'chip neutral';

    const srv = status?.rest_server;
    if (srv) {
      const boundPort = srv.bound_port ?? srv.port ?? '—';
      const ipv6Note = srv.ipv6_disabled ? 'IPv4-only' : 'Dual-stack';
      $('bindModeValue').textContent = `${srv.bind_mode || '—'} · ${ipv6Note}${srv.restart_required ? ' (Restart pending)' : ''}`;
      $('effectiveBindValue').textContent = srv.bound_ip ? `Bound ${srv.bound_ip}:${boundPort}` : 'Not bound';
      $('activeListenersValue').textContent =
        Array.isArray(srv.active_listeners) && srv.active_listeners.length
          ? srv.active_listeners.join(' | ')
          : '—';
      $('selectedInterfacesValue').textContent =
        Array.isArray(srv.selected_interface_addresses) && srv.selected_interface_addresses.length
          ? srv.selected_interface_addresses.join(', ')
          : 'None selected';
      $('listenerOutcomesValue').textContent =
        Array.isArray(srv.listener_outcomes) && srv.listener_outcomes.length
          ? srv.listener_outcomes
              .map((o) => `${o.interface || 'iface'} (${o.ipv4_address}:${o.port})=${o.bound ? 'BOUND' : `FAILED: ${o.error || 'error'}`}`)
              .join(' | ')
          : '—';
      const spMode = srv.session_persistence_mode || '—';
      const spInMemory = /in-memory/i.test(spMode);
      $('sessionPersistenceValue').textContent = spInMemory
        ? `${spMode} — Keystore unavailable; sessions reset on process restart.`
        : `${spMode} — Session cookies & master secrets stored in Android Keystore.`;
      $('sessionPersistenceChip').textContent = spMode;
      $('sessionPersistenceChip').className = spInMemory ? 'chip warn' : 'chip';

      const urls = [];
      if (srv.access_urls?.hotspot) urls.push(`Hotspot: ${srv.access_urls.hotspot}`);
      if (srv.access_urls?.tailscale) urls.push(`Tailscale: ${srv.access_urls.tailscale}`);
      if (srv.access_urls?.localhost) urls.push(`Localhost: ${srv.access_urls.localhost}`);
      const verifiedUrl = srv.reachable_url ? `Reachable: ${srv.reachable_url}` : '';
      $('accessUrlsValue').textContent = [verifiedUrl, ...urls].filter(Boolean).join(' · ') || (srv.dashboard_url || '—');
      $('tailscaleStatusNoteValue').textContent = `Tailscale / VPN: ${srv.tailscale_status_note || 'Not detected.'}`;
    } else {
      $('bindModeValue').textContent = 'Waiting for session...';
      $('effectiveBindValue').textContent = '—';
      $('activeListenersValue').textContent = '—';
      $('selectedInterfacesValue').textContent = '—';
      $('listenerOutcomesValue').textContent = '—';
      $('sessionPersistenceValue').textContent = 'Waiting for session...';
      $('sessionPersistenceChip').textContent = '—';
      $('sessionPersistenceChip').className = 'chip neutral';
      $('accessUrlsValue').textContent = '—';
      $('tailscaleStatusNoteValue').textContent = 'Tailscale / VPN: —';
    }

    const dnsSum = status?.dns_summary;
    const domSum = status?.domain_summary;
    if (dnsSum || domSum) {
      $('settingsDnsSummary').textContent = dnsSum?.display_summary || 'System Default';
      const ruleCount = domSum?.rule_count ?? 0;
      const enabledCount = domSum?.enabled_rule_count ?? 0;
      const enfSt = domSum?.enforcement_status;
      $('settingsDomainSummary').textContent = `${domSum?.global_blocking_enabled ? 'Global blocking enabled' : 'Global blocking disabled'} · ${enabledCount} enabled of ${ruleCount} rules`;
      $('settingsDnsEnfChip').textContent = enfSt?.state_label || 'Not enforced';
      $('settingsDnsEnfChip').className = `chip ${enfBadgeClass(enfSt?.state)}`;
    }

    const le = status?.limit_enforcement;
    if (le) {
      $('enforcementConfiguredChip').textContent = le.configured_mode || 'AUTO';
      $('enforcementModeSelect').value = le.configured_mode || 'AUTO';
      $('effectiveDataModeValue').textContent = `${le.effective_data_mode || '—'} (native_supported=${Boolean(le.native_data_limit_supported)}, verified=${Boolean(le.native_data_limit_verified)})`;
      $('effectiveTimeModeValue').textContent = `${le.effective_time_mode || '—'} (native_supported=${Boolean(le.native_time_limit_supported)}, verified=${Boolean(le.native_time_limit_verified)})`;
      $('enforcementReasonText').textContent = le.reason || '—';
    } else {
      $('enforcementConfiguredChip').textContent = '—';
      $('effectiveDataModeValue').textContent = '—';
      $('effectiveTimeModeValue').textContent = '—';
      $('enforcementReasonText').textContent = csrfToken
        ? 'Loading enforcement policy...'
        : 'Authorize this browser to configure limit enforcement.';
    }
    $('saveEnforcementModeBtn').disabled = !csrfToken;

    $('homeClients').innerHTML = activeClients.length
      ? activeClients.slice(0, 5).map(renderHomeClientRow).join('')
      : '<div class="empty">No clients connected or session approval pending.</div>';

    renderClientsView();
    populateReportClientSelect();
    populateDomainClientMacSelect();

    if (currentRoute.view === 'clientDetail') {
      renderClientDetailView();
    }
    if (currentRoute.view === 'about' || currentRoute.view === 'server') {
      renderAboutView();
    }
    if (currentRoute.view === 'dns') {
      renderDnsView();
    }
    if (currentRoute.view === 'domains') {
      renderDomainsView();
    }
  }

  function buildDailyChartSvg(dailySeries) {
    const series = Array.isArray(dailySeries) ? dailySeries : [];
    if (!series.length) {
      return '<div class="empty">No recorded data</div>';
    }
    const maxVal = Math.max(1, ...series.map((d) => Number(d.total_bytes) || 0));
    const width = 760;
    const height = 190;
    const padBottom = 26;
    const usableH = height - padBottom - 10;
    const count = series.length;
    const step = width / count;
    const barW = Math.max(4, Math.min(24, step * 0.66));

    const bars = series
      .map((pt, idx) => {
        const total = Math.max(0, Number(pt.total_bytes) || 0);
        const cell = Math.max(0, Number(pt.cellular_bytes) || 0);
        const wifi = Math.max(0, Number(pt.wifi_sharing_bytes) || 0);
        const x = (idx * step + (step - barW) / 2).toFixed(1);
        const totalH = total > 0 ? Math.max(3, (total / maxVal) * usableH) : 0;
        const cellH = total > 0 ? (cell / total) * totalH : 0;
        const wifiH = total > 0 ? (wifi / total) * totalH : 0;
        const otherH = Math.max(0, totalH - cellH - wifiH);
        const yWifi = height - padBottom - wifiH;
        const yCell = yWifi - cellH;
        const yOther = yCell - otherH;
        const tip = `${pt.date}: Total ${fmtBytes(total)} (Cellular ${fmtBytes(cell)}, Wi-Fi Sharing ${fmtBytes(wifi)})`;

        let label = '';
        if (idx === 0 || idx === count - 1 || count <= 10 || idx % Math.ceil(count / 6) === 0) {
          const shortDate = String(pt.date || '').slice(5);
          label = `<text x="${(idx * step + step / 2).toFixed(1)}" y="${height - 6}" text-anchor="middle" fill="#93a1b5" font-size="10">${esc(shortDate)}</text>`;
        }

        return `
          <g>
            <title>${esc(tip)}</title>
            <rect x="${x}" y="${height - padBottom - usableH}" width="${barW.toFixed(1)}" height="${usableH}" fill="#171d28" rx="2" opacity="0.6"/>
            ${otherH > 0.5 ? `<rect x="${x}" y="${yOther.toFixed(1)}" width="${barW.toFixed(1)}" height="${otherH.toFixed(1)}" fill="#64748b" rx="2"/>` : ''}
            ${cellH > 0.5 ? `<rect x="${x}" y="${yCell.toFixed(1)}" width="${barW.toFixed(1)}" height="${cellH.toFixed(1)}" fill="#14b8a6" rx="2"/>` : ''}
            ${wifiH > 0.5 ? `<rect x="${x}" y="${yWifi.toFixed(1)}" width="${barW.toFixed(1)}" height="${wifiH.toFixed(1)}" fill="#60a5fa" rx="2"/>` : ''}
            ${label}
          </g>
        `;
      })
      .join('');

    return `
      <div class="chart-legend">
        <span class="legend-item"><i class="legend-swatch swatch-cell"></i> Cellular upstream</span>
        <span class="legend-item"><i class="legend-swatch swatch-wifi"></i> Wi-Fi Sharing</span>
      </div>
      <svg class="usage-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Daily usage chart">
        ${bars}
      </svg>
    `;
  }

  function fmtWifiSharingMetric(bytesVal, telemetryStatus) {
    const num = Number(bytesVal || 0);
    const st = String(telemetryStatus || 'UNAVAILABLE').toUpperCase();
    if (num === 0 && st !== 'CONFIRMED') {
      return 'Wi-Fi Sharing: no measurement available';
    }
    return fmtBytes(num);
  }

  function renderReportsView() {
    const container = $('reportsBody');
    if (!csrfToken) {
      container.innerHTML = '<div class="panel empty">Authorize this browser to query persistent reports.</div>';
      return;
    }
    if (!reportData) {
      container.innerHTML = '<div class="panel empty">Loading reports...</div>';
      return;
    }

    const r = reportData;
    const isSingleClient = Boolean(reportClientMac);
    const hasData = Boolean(r.has_recorded_data);
    const telStatus = String(r.telemetry_status || 'UNAVAILABLE').toUpperCase();
    const telChipCls = telStatus === 'CONFIRMED' ? '' : telStatus === 'PARTIAL' ? 'warn' : 'off';
    const discont = Number(r.discontinuity_count || 0);
    const unattr = Number(r.unattributed_bytes || 0);
    const headerNote = isSingleClient
      ? `${esc(r.device_name || r.mac)} (${esc(r.mac)}) · Window: ${esc(r.from)} to ${esc(r.to)} (${esc(r.days)} days)`
      : `All devices · Window: ${esc(r.from)} to ${esc(r.to)} (${esc(r.days)} days)`;

    const integrityRow = `
      <div class="row" style="margin-bottom:14px;">
        <span class="chip ${telChipCls}">Telemetry: ${esc(telStatus)}</span>
        ${discont > 0 ? `<span class="chip warn">Discontinuities: ${esc(discont)}</span>` : ''}
        ${unattr > 0 ? `<span class="chip info">Unattributed: ${esc(fmtBytes(unattr))}</span>` : ''}
        <span class="note">Historical report windows differ from per-client resettable cycle counters.</span>
      </div>
    `;

    const wifiSharingText = fmtWifiSharingMetric(r.wifi_sharing_bytes, telStatus);
    const kpis = `
      ${integrityRow}
      <div class="metrics metrics-3">
        <div class="panel metric">
          <div class="label">Total (${esc(r.days)}d window)</div>
          <div class="value">${fmtBytes(r.total_bytes || 0)}</div>
          <div class="hint">${headerNote}</div>
        </div>
        <div class="panel metric">
          <div class="label">Cellular</div>
          <div class="value">${fmtBytes(r.cellular_bytes || 0)}</div>
          <div class="hint">Measured on cellular upstream</div>
        </div>
        <div class="panel metric">
          <div class="label">Wi-Fi Sharing</div>
          <div class="value ${wifiSharingText.length > 14 ? 'smalltext' : ''}">${esc(wifiSharingText)}</div>
          <div class="hint">${telStatus === 'CONFIRMED' ? 'Measured on Wi-Fi Sharing upstream' : 'Partial telemetry: zero not shown as proven'}</div>
        </div>
      </div>
    `;

    if (!hasData) {
      container.innerHTML =
        kpis +
        '<div class="panel empty"><strong>No recorded data</strong><br>No persisted traffic or lifecycle events in this window yet.</div>';
      return;
    }

    const chartPanel = `
      <div class="panel chart-panel">
        <div class="section-head">
          <div>
            <h2>Daily usage (${esc(r.days)} days)</h2>
            <p>${esc(r.from)} — ${esc(r.to)}</p>
          </div>
          ${
            isSingleClient
              ? `<div class="row">
                  <button class="button small secondary" data-export="csv" data-mac="${esc(r.mac)}" type="button">⬇ Export CSV</button>
                  <button class="button small secondary" data-export="json" data-mac="${esc(r.mac)}" type="button">⬇ Export JSON</button>
                </div>`
              : ''
          }
        </div>
        ${buildDailyChartSvg(r.daily)}
      </div>
    `;

    let breakdownHtml = '';
    if (!isSingleClient) {
      const rows = Array.isArray(r.clients) ? r.clients : [];
      breakdownHtml = `
        <div class="panel">
          <div class="section-head">
            <div>
              <h2>Usage by device</h2>
              <p>Select any device for policy, schedule, and per-device history</p>
            </div>
          </div>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>MAC</th>
                  <th>Total</th>
                  <th>Cellular</th>
                  <th>Wi-Fi Sharing</th>
                  <th>Export</th>
                </tr>
              </thead>
              <tbody>
                ${
                  rows.length
                    ? rows
                        .map(
                          (item) => `
                          <tr>
                            <td><button class="link-btn" data-jump="#clients/${esc(encodeURIComponent(item.mac))}" type="button">${esc(item.device_name || item.mac)}</button></td>
                            <td><code>${esc(item.mac)}</code></td>
                            <td><strong>${fmtBytes(item.total_bytes)}</strong></td>
                            <td>${fmtBytes(item.cellular_bytes)}</td>
                            <td>${esc(fmtWifiSharingMetric(item.wifi_sharing_bytes, telStatus))}</td>
                            <td>
                              <div class="row">
                                <button class="button small secondary" data-export="csv" data-mac="${esc(item.mac)}" type="button">CSV</button>
                                <button class="button small secondary" data-export="json" data-mac="${esc(item.mac)}" type="button">JSON</button>
                              </div>
                            </td>
                          </tr>`
                        )
                        .join('')
                    : '<tr><td colspan="6" class="empty">No recorded data</td></tr>'
                }
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else {
      const nonZeroDays = (Array.isArray(r.daily) ? r.daily : []).filter((d) => (Number(d.total_bytes) || 0) > 0).reverse();
      breakdownHtml = `
        <div class="panel">
          <h3>Daily breakdown (${nonZeroDays.length})</h3>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr><th>Date</th><th>Total</th><th>Cellular</th><th>Wi-Fi Sharing</th></tr>
              </thead>
              <tbody>
                ${
                  nonZeroDays.length
                    ? nonZeroDays
                        .map(
                          (d) => `<tr><td>${esc(d.date)}</td><td><strong>${fmtBytes(d.total_bytes)}</strong></td><td>${fmtBytes(d.cellular_bytes)}</td><td>${esc(fmtWifiSharingMetric(d.wifi_sharing_bytes, telStatus))}</td></tr>`
                        )
                        .join('')
                    : '<tr><td colspan="4" class="empty">No recorded data</td></tr>'
                }
              </tbody>
            </table>
          </div>
        </div>
      `;
    }

    container.innerHTML = kpis + chartPanel + breakdownHtml;
  }

  async function loadReports({ notify = false } = {}) {
    if (!csrfToken) {
      reportData = null;
      renderReportsView();
      return;
    }
    const q = buildRangeQuery(reportRangeMode, reportCustomFrom, reportCustomTo);
    const path = reportClientMac
      ? `/reports/clients/${encodeURIComponent(reportClientMac)}?${q}`
      : `/reports/summary?${q}`;
    try {
      reportData = await api(path);
      renderReportsView();
      if (notify) toast('Reports refreshed.');
    } catch (e) {
      $('reportsBody').innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
      if (notify) toast(e.message, true);
    }
  }

  function buildRangeQuery(mode, customFrom, customTo) {
    if (mode === 'custom' && customFrom && customTo) {
      return `from=${encodeURIComponent(customFrom)}&to=${encodeURIComponent(customTo)}`;
    }
    const days = mode === '7' ? 7 : 30;
    return `days=${days}`;
  }

  function formatScheduleDaysHtml(days) {
    const names = [
      [1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [7, 'Sun'],
    ];
    const set = new Set((days || []).map(Number));
    return names.map(([num, lbl]) => `<span class="day-chip ${set.has(num) ? 'on' : ''}">${lbl}</span>`).join('');
  }

  function renderScheduleSection(c, schedRes) {
    const mac = c?.mac || currentRoute.mac;
    const summary = schedRes?.summary || c?.scheduleSummary;
    const windows = Array.isArray(schedRes?.schedules) ? schedRes.schedules : [];
    const warnings = Array.isArray(schedRes?.warnings) ? schedRes.warnings : [];
    const nextLabel = summary?.next_transition?.display_label || c?.nextScheduleTransition?.display_label || 'No upcoming schedule transition';
    const prec = summary?.precision_mode || status?.schedule_precision || 'INEXACT_FALLBACK';
    const hasOverride = Boolean(summary?.override_until_ms && Number(summary.override_until_ms) > Date.now());

    return `
      <div class="panel mt-16">
        <div class="section-head">
          <div>
            <h2>Access Schedule</h2>
            <p>Scheduled pause windows preserve manual and quota locks (OR semantics). Next change: <strong>${esc(nextLabel)}</strong></p>
          </div>
          <div class="row">
            <span class="chip ${prec === 'EXACT' ? '' : 'warn'}">${prec === 'EXACT' ? 'Exact timing' : 'Inexact fallback'}</span>
            ${
              summary?.currently_paused_by_schedule
                ? `<button class="button small secondary" type="button" data-op="overrideSchedule" data-mac="${esc(mac)}">Override (1h)</button>`
                : ''
            }
            ${
              hasOverride
                ? `<button class="button small secondary" type="button" data-op="clearScheduleOverride" data-mac="${esc(mac)}">Clear override</button>`
                : ''
            }
            <button class="button small primary" type="button" data-op="scheduleAdd" data-mac="${esc(mac)}">+ Add window</button>
          </div>
        </div>
        ${warnings.length ? `<div class="security-callout" style="margin-top:0;margin-bottom:12px;">${warnings.map((w) => esc(w)).join('<br>')}</div>` : ''}
        ${
          windows.length
            ? `<div style="display:grid;gap:10px;">
                ${windows.map((w, idx) => `
                  <div class="schedule-item">
                    <div>
                      <div class="row">
                        <strong>${esc(w.label || 'Access pause window')}</strong>
                        <span class="chip ${w.enabled ? '' : 'neutral'}">${w.enabled ? 'Enabled' : 'Disabled'}</span>
                        ${w.cross_midnight ? '<span class="chip info">+1 day</span>' : ''}
                      </div>
                      <div class="note" style="margin-top:4px;">
                        ${w.full_day_24h ? 'All day (24h)' : `${esc(w.start_time)} → ${esc(w.end_time)}${w.cross_midnight ? ' (+1 day)' : ''}`}
                        · Timezone: <code>${esc(w.timezone)}</code>
                      </div>
                      <div class="schedule-days">${formatScheduleDaysHtml(w.days_of_week)}</div>
                    </div>
                    <div class="row">
                      <button class="button small secondary" type="button" data-sched-edit="${idx}" data-mac="${esc(mac)}">Edit</button>
                      <button class="button small danger" type="button" data-sched-del="${idx}" data-mac="${esc(mac)}">Delete</button>
                    </div>
                  </div>
                `).join('')}
              </div>`
            : '<div class="empty" style="padding:18px;">No access schedules configured for this device.</div>'
        }
        ${
          summary?.last_execution_at_ms
            ? `<p class="note" style="margin-top:10px;">Last schedule evaluation: ${esc(fmtTimestamp(summary.last_execution_at_ms))} (${esc(summary.last_execution_outcome || 'OK')})</p>`
            : '<p class="note" style="margin-top:10px;">After window ends: access resumes only if no manual pause or quota limit remains.</p>'
        }
      </div>
    `;
  }

  function renderClientDetailView() {
    const container = $('clientDetailContent');
    const mac = currentRoute.mac;
    if (!mac || !MAC_REGEX.test(mac)) {
      container.innerHTML = '<div class="panel empty">Invalid MAC address in route.</div>';
      return;
    }
    if (!csrfToken) {
      container.innerHTML = '<div class="panel empty">Authorize this browser to inspect device controls.</div>';
      return;
    }
    const c = clients.find((x) => x.mac.toLowerCase() === mac.toLowerCase());
    if (!c && !detailReportData) {
      container.innerHTML = '<div class="panel empty">Loading device telemetry...</div>';
      return;
    }

    const titleName = c?.name || detailReportData?.device_name || mac;
    const detected = c?.detectedName || null;
    const pres = c ? presentClientState(c) : {
      badgeLabel: 'Saved history',
      badgeTone: 'neutral',
      reasonText: 'Offline · absent from active association list',
      nativeNote: 'No live association data',
      cta: { op: 'allowReconnect', label: 'Allow reconnect', cls: 'green', disabled: false },
      online: false,
    };

    const diagPayload = c ? JSON.stringify({
      mac: c.mac,
      desired_access: c.desiredAccess,
      desired_state: c.desiredState,
      pause_reasons: c.pauseReasons,
      association: c.association,
      native_enforcement: c.nativeEnforcement,
      observed_native_state: c.observedNativeState,
      verification_provenance: c.verificationProvenance,
      verification_timestamp: c.verificationTimestamp,
      policy_version: c.policyVersion,
      offline_resume_pending: c.offlineResumePending,
      baseline_bytes: c.baselineBytes,
      counter_source: c.counterSource,
      discontinuity_count: c.discontinuityCount,
    }, null, 2) : '{}';

    const hasFinite = c && c.quota != null && Number(c.quota) > 0;
    const cycleUsed = c ? (c.telemetryUnavailable && c.usage == null ? 'Unavailable' : fmtBytes(c.usage)) : '—';
    const availText = !c ? '—' : hasFinite ? (c.remaining == null ? '—' : fmtBytes(c.remaining)) : 'Available: Unlimited';
    const quotaTitle = !c ? '—' : hasFinite ? `${c.quota} MB${c.bonusMb > 0 ? ` (+${c.bonusMb} MB credit)` : ''}` : 'Unlimited';

    const headerCard = `
      <div class="panel">
        <div class="detail-header">
          <div class="detail-identity">
            <h2>${esc(titleName)}</h2>
            <div class="detail-subline">
              <span class="conn-line"><i class="dot ${pres.online ? 'online' : 'offline'}"></i> ${pres.online ? 'Online' : 'Offline'}</span>
              <code>${esc(mac)}</code>
              ${c?.ip ? `<span>${esc(c.ip)}</span>` : ''}
              ${detected && detected !== titleName ? `<span>Detected: ${esc(detected)}</span>` : ''}
            </div>
            <div class="detail-status-strip">
              <span class="chip ${pres.badgeTone}">${esc(pres.badgeLabel)}</span>
              <span class="note">${esc(pres.reasonText)}</span>
            </div>
            <div class="note" style="margin-top:6px;">
              ${esc(pres.nativeNote)}${c?.verificationTimestamp ? ` · Last check: ${esc(fmtTimestamp(c.verificationTimestamp))}` : ''}
            </div>
          </div>

          <div class="detail-cta-group">
            <button class="button ${pres.cta.cls}" type="button" data-op="${esc(pres.cta.op)}" data-mac="${esc(mac)}" ${pres.cta.disabled ? 'disabled' : ''}>${esc(pres.cta.label)}</button>
            ${c ? moreMenuHtml(c, pres) : `<button class="button secondary" type="button" data-op="rename" data-mac="${esc(mac)}">Rename</button>`}
          </div>
        </div>

        <div class="metrics metrics-4" style="margin-top:16px;margin-bottom:0;">
          <div class="host-kpi">
            <span class="label">Current cycle usage</span>
            <strong>${esc(cycleUsed)}</strong>
          </div>
          <div class="host-kpi">
            <span class="label">Allowance (${esc(quotaTitle)})</span>
            <strong>${esc(availText)}</strong>
          </div>
          <div class="host-kpi">
            <span class="label">Time remaining</span>
            <strong>${c ? esc(fmtRemainingTime(c.timeSeconds, c.timeMinutesFallback)) : 'Unlimited'}</strong>
          </div>
          <div class="host-kpi">
            <span class="label">Next schedule change</span>
            <strong>${esc(c?.nextScheduleTransition?.display_label || 'None')}</strong>
          </div>
        </div>
      </div>
    `;

    const scheduleSection = renderScheduleSection(c || { mac }, detailScheduleData);

    let historyCard = '';
    if (!detailReportData) {
      historyCard = '<div class="panel empty mt-16">Loading 30-day usage history...</div>';
    } else if (!detailReportData.has_recorded_data) {
      historyCard = `
        <div class="panel mt-16">
          <div class="section-head">
            <div>
              <h2>Historical usage (${esc(detailReportData.days)} days)</h2>
              <p>${esc(detailReportData.from)} — ${esc(detailReportData.to)} · Distinct from current cycle usage</p>
            </div>
            <div class="row">
              <button class="button small ${detailRangeMode === '7' ? 'primary' : 'secondary'}" data-detail-range="7" type="button">7 days</button>
              <button class="button small ${detailRangeMode === '30' ? 'primary' : 'secondary'}" data-detail-range="30" type="button">30 days</button>
            </div>
          </div>
          <div class="empty"><strong>No recorded data</strong><br>No persisted traffic or lifecycle events for this MAC in this window.</div>
        </div>
      `;
    } else {
      const dr = detailReportData;
      const events = Array.isArray(dr.events) ? dr.events : [];
      const drTelStatus = String(dr.telemetry_status || 'CONFIRMED').toUpperCase();
      const drTelCls = drTelStatus === 'CONFIRMED' ? '' : drTelStatus === 'PARTIAL' ? 'warn' : 'off';
      const drWifi = fmtWifiSharingMetric(dr.wifi_sharing_bytes, drTelStatus);
      historyCard = `
        <div class="panel mt-16">
          <div class="section-head">
            <div>
              <h2>Historical usage (Last ${esc(dr.days)} days)</h2>
              <p>${esc(dr.from)} — ${esc(dr.to)} · Historical SQLite total (independent from cycle baseline)</p>
            </div>
            <div class="row">
              <span class="chip ${drTelCls}">Telemetry: ${esc(drTelStatus)}</span>
              ${Number(dr.discontinuity_count || 0) > 0 ? `<span class="chip warn">Discont.: ${esc(dr.discontinuity_count)}</span>` : ''}
              <button class="button small ${detailRangeMode === '7' ? 'primary' : 'secondary'}" data-detail-range="7" type="button">7 days</button>
              <button class="button small ${detailRangeMode === '30' ? 'primary' : 'secondary'}" data-detail-range="30" type="button">30 days</button>
              <button class="button small secondary" data-export="csv" data-mac="${esc(mac)}" type="button">⬇ CSV</button>
              <button class="button small secondary" data-export="json" data-mac="${esc(mac)}" type="button">⬇ JSON</button>
            </div>
          </div>
          <div class="metrics metrics-3">
            <div class="host-kpi">
              <span class="label">Total (${esc(dr.days)}d)</span>
              <strong>${fmtBytes(dr.total_bytes)}</strong>
            </div>
            <div class="host-kpi">
              <span class="label">Cellular</span>
              <strong>${fmtBytes(dr.cellular_bytes)}</strong>
            </div>
            <div class="host-kpi">
              <span class="label">Wi-Fi Sharing</span>
              <strong>${esc(drWifi)}</strong>
            </div>
          </div>
          ${buildDailyChartSvg(dr.daily)}
          <div class="divider"></div>
          <h3>Lifecycle events (${events.length})</h3>
          <div class="events">
            ${
              events.length
                ? events
                    .slice(0, 20)
                    .map(
                      (ev) => `<div class="event"><i class="event-dot"></i><div><strong>${esc(ev.event_type)}${ev.delta_bytes != null ? ` (${fmtBytes(ev.delta_bytes)})` : ''}</strong><span>${esc(new Date(Number(ev.timestamp_ms)).toLocaleString())} · ${esc(ev.upstream_mode)} ${ev.note ? `· ${esc(ev.note)}` : ''}</span></div></div>`
                    )
                    .join('')
                : '<div class="empty">No events in window.</div>'
            }
          </div>
        </div>
      `;
    }

    const diagnosticsDrawer = `
      <details class="diagnostics-drawer mt-16">
        <summary>
          <span>Technical diagnostics (policy v${esc(c?.policyVersion || 1)} · ${esc(c?.nativeEnforcement || 'UNVERIFIED')})</span>
          <button class="button small secondary" type="button" id="copyClientDiagBtn">Copy JSON</button>
        </summary>
        <div class="diagnostics-grid">
          <div class="diag-kv"><span>Desired access</span><code>${esc(c?.desiredAccess || '—')} (${esc(c?.desiredState || '—')})</code></div>
          <div class="diag-kv"><span>Association</span><code>${esc(c?.association || '—')}</code></div>
          <div class="diag-kv"><span>Native enforcement</span><code>${esc(c?.nativeEnforcement || '—')} (${esc(c?.observedNativeState || '—')})</code></div>
          <div class="diag-kv"><span>Provenance</span><code>${esc(c?.verificationProvenance || '—')}</code></div>
          <div class="diag-kv"><span>Checked at</span><code>${esc(fmtTimestamp(c?.verificationTimestamp))}</code></div>
          <div class="diag-kv"><span>Counter baseline</span><code>${c?.baselineBytes == null ? '—' : esc(fmtBytes(c.baselineBytes))} (${esc(c?.counterSource || '—')})</code></div>
        </div>
        <pre class="tinycode" id="clientDiagJsonBox" style="margin-top:10px;">${esc(diagPayload)}</pre>
      </details>
    `;

    container.innerHTML = headerCard + scheduleSection + historyCard + diagnosticsDrawer;
  }

  async function loadClientDetail(mac, { notify = false } = {}) {
    if (!csrfToken || !mac || !MAC_REGEX.test(mac)) {
      detailReportData = null;
      detailScheduleData = null;
      renderClientDetailView();
      return;
    }
    try {
      const [repRes, schedRes] = await Promise.allSettled([
        api(`/reports/clients/${encodeURIComponent(mac)}?days=${detailRangeMode === '7' ? 7 : 30}`),
        api(`/clients/${encodeURIComponent(mac)}/schedules`),
      ]);
      detailReportData = repRes.status === 'fulfilled' ? repRes.value : null;
      detailScheduleData = schedRes.status === 'fulfilled' ? schedRes.value : null;
      renderClientDetailView();
      if (notify) toast('Device details updated.');
    } catch (e) {
      detailReportData = null;
      $('clientDetailContent').innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
      if (notify) toast(e.message, true);
    }
  }

  function renderAboutView() {
    const aboutTargets = [$('aboutContent'), $('serverAboutContent')].filter(Boolean);
    if (!aboutTargets.length) return;
    if (!csrfToken) {
      aboutTargets.forEach((el) => {
        el.innerHTML = '<div class="empty">Authorize this browser to load version details via /api/v1/about.</div>';
      });
      return;
    }
    if (!aboutInfo) {
      aboutTargets.forEach((el) => {
        el.innerHTML = '<div class="empty">Loading application info...</div>';
      });
      return;
    }
    const a = aboutInfo;
    const notices = Array.isArray(a.open_source_notices) ? a.open_source_notices : [];
    const html = `
      <div class="setting-row">
        <div>
          <strong>${esc(a.app_name || 'Galaxy Hotspot Manager')}</strong>
          <small>Version v${esc(a.version_name)} (build ${esc(a.version_code)} · ${esc(a.build_type)})</small>
        </div>
        <span class="chip">v${esc(a.version_name)}</span>
      </div>
      <div class="setting-row">
        <div>
          <strong>Package &amp; REST API</strong>
          <small>${esc(a.application_id)} · API ${esc(a.api_version)}</small>
        </div>
      </div>
      <div class="setting-row">
        <div>
          <strong>Android Runtime</strong>
          <small>Android ${esc(a.android_release)} (SDK ${esc(a.android_sdk)} · minSdk ${esc(a.min_sdk)} / targetSdk ${esc(a.target_sdk)})</small>
        </div>
      </div>
      <div class="setting-row">
        <div>
          <strong>Shizuku Bridge</strong>
          <small>${esc(a.shizuku_version_note || a.shizuku_status)}</small>
        </div>
        <span class="chip">${esc(a.shizuku_status || '—')}</span>
      </div>
      <div class="divider"></div>
      <h3>Open-Source Notices</h3>
      ${notices
        .map(
          (n) => `
          <div class="setting-row">
            <div>
              <strong>${esc(n.name)}</strong>
              <small>${esc(n.purpose)}</small>
            </div>
            <span class="chip neutral">${esc(n.license)}</span>
          </div>`
        )
        .join('')}
    `;
    $('aboutContent').innerHTML = `<div class="panel setting-card">${html}</div>`;
    if ($('serverAboutContent')) {
      $('serverAboutContent').innerHTML = `<div class="setting-card">${html}</div>`;
    }
  }

  async function loadAbout({ notify = false } = {}) {
    if (!csrfToken) {
      renderAboutView();
      return;
    }
    try {
      const res = await api('/about');
      aboutInfo = res?.about || res;
      if (aboutInfo?.version_name) {
        updateVersionLabels(aboutInfo.version_name);
      }
      renderAboutView();
      if (notify) toast('About details refreshed.');
    } catch (e) {
      $('aboutContent').innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
      if ($('serverAboutContent')) {
        $('serverAboutContent').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
      }
      if (notify) toast(e.message, true);
    }
  }

  async function loadHostDevice({ notify = false, force = false } = {}) {
    if (!csrfToken) return;
    if (!force && status?.host_device) {
      hostDeviceData = status.host_device;
      renderHostDeviceCard(hostDeviceData);
      return;
    }
    try {
      const res = await api(force ? '/server/host-device?refresh=1' : '/server/host-device');
      hostDeviceData = res?.host_device || null;
      if (status && Array.isArray(res?.host_alerts)) {
        status.host_alerts = res.host_alerts;
      }
      renderHostDeviceCard(hostDeviceData);
      if (notify) toast('Host telemetry updated.');
    } catch (e) {
      if (notify) toast(e.message, true);
    }
  }

  function populateDomainClientMacSelect() {
    const sel = $('newRuleClientMacSelect');
    if (!sel) return;
    const prev = sel.value;
    const opts = ['<option value="">Select a connected or known client...</option>'];
    clients.forEach((c) => {
      if (!c.mac) return;
      opts.push(`<option value="${esc(c.mac)}">${esc(c.name)} (${esc(c.mac)})</option>`);
    });
    sel.innerHTML = opts.join('');
    if (prev) sel.value = prev;
  }

  function enfBadgeClass(stateName) {
    switch (stateName) {
      case 'VERIFIED_FROM_CLIENT':
      case 'APPLIED_TO_HOTSPOT':
        return '';
      case 'SAVED':
      case 'DEGRADED':
      case 'UNSUPPORTED':
        return 'warn';
      default:
        return 'off';
    }
  }

  function renderDnsView() {
    if (!csrfToken) return;
    const st = dnsStatusData;
    const dns = st?.dns || status?.dns_summary;
    const enf = st?.enforcement_status || status?.domain_summary?.enforcement_status;

    if (dns && !selectedDnsPreset) {
      selectedDnsPreset = dns.preset || 'SYSTEM';
    }

    const presets = Array.isArray(st?.presets) && st.presets.length
      ? st.presets
      : [
          { id: 'SYSTEM', label: 'System Default', description: 'Keep upstream carrier/router DNS unchanged.' },
          { id: 'GOOGLE', label: 'Google', primary_ipv4: '8.8.8.8', secondary_ipv4: '8.8.4.4', description: 'Google Public DNS.' },
          { id: 'CLOUDFLARE', label: 'Cloudflare', primary_ipv4: '1.1.1.1', secondary_ipv4: '1.0.0.1', description: 'Cloudflare 1.1.1.1.' },
          { id: 'QUAD9', label: 'Quad9', primary_ipv4: '9.9.9.9', secondary_ipv4: '149.112.112.112', description: 'Quad9 malware blocking.' },
          { id: 'ADGUARD', label: 'AdGuard', primary_ipv4: '94.140.14.14', secondary_ipv4: '94.140.15.15', description: 'AdGuard DNS filtering.' },
          { id: 'CUSTOM', label: 'Custom', description: 'Literal IPv4 / IPv6 addresses.' },
        ];

    $('dnsPresetGrid').innerHTML = presets
      .map((p) => {
        const active = selectedDnsPreset === p.id;
        const ips = [p.primary_ipv4, p.secondary_ipv4].filter(Boolean).join(' / ');
        return `<button type="button" class="dns-preset-card ${active ? 'selected' : ''}" data-dns-preset="${esc(p.id)}">
          <strong>${esc(p.label)}</strong>
          ${ips ? `<code>${esc(ips)}</code>` : '<code>—</code>'}
          <small>${esc(p.description || '')}</small>
        </button>`;
      })
      .join('');

    $('dnsCustomFields').classList.toggle('hidden', selectedDnsPreset !== 'CUSTOM');

    $('dnsConfiguredSummary').textContent = dns?.display_summary || '—';
    $('dnsEffectiveEngine').textContent = enf ? `${enf.effective_backend_label || enf.effective_backend}` : 'Config Only';
    const checkedWhen = enf?.last_checked_at_ms
      ? new Date(Number(enf.last_checked_at_ms)).toLocaleTimeString()
      : 'Never tested';
    $('dnsTransportAndCheck').textContent = `${st?.upstream_mode || status?.upstream_mode || '—'} · ${checkedWhen}`;
    const savedRules = domainRulesList.length;
    const enabledRules = domainRulesList.filter((r) => r.enabled).length;
    const enfActive = normalizeEnforcementActive(enf);
    const enfInactive = !enfActive;
    const dnsCustomConfigured = dns && dns.preset && dns.preset !== 'SYSTEM';
    const stateLabel = enf?.rollback_pending
      ? 'Rollback pending'
      : enfInactive && (enabledRules > 0 || dnsCustomConfigured)
      ? 'Saved — not enforced'
      : (enf?.state_label || 'Not enforced');
    $('dnsStateBadge').textContent = stateLabel;
    $('dnsStateBadge').className = `chip ${enfBadgeClass(enf?.state)}`;
    $('dnsEngineSummaryText').textContent = enf?.summary || 'Saved — not enforced. Config Only stores rules without mutating hotspot routing.';

    const lims = Array.isArray(enf?.limitations) ? enf.limitations : [];
    $('dnsLimitationsList').innerHTML = lims.length ? lims.map((l) => `• ${esc(l)}`).join('<br>') : '';

    const lt = st?.last_dns_test;
    if (lt) {
      $('dnsTestResultBox').classList.remove('hidden');
      $('dnsTestResultBox').textContent =
        `[${lt.target_label}] ${lt.hostname} -> ${lt.ok ? (lt.resolved_addresses || []).join(', ') : `FAILED: ${lt.error_message || 'error'}`} (${lt.latency_ms}ms)\n${lt.scope_note}`;
    }

    const cap = st?.capability_probe;
    if (cap && cap.probed_at_ms > 0) {
      const missingStr = cap.missing_prerequisite ? ` Missing: ${cap.missing_prerequisite}` : '';
      $('dnsCapabilityBox').textContent =
        `Probe (UID ${cap.execution_uid}): Samsung Native DNS=${Boolean(cap.samsung_native_dns_supported)}, ` +
        `TestNetwork=${Boolean(cap.test_network_supported)}, ` +
        `ReceiveTethered=${Boolean(cap.can_receive_tethered_queries)}, ` +
        `ForwardAllowed=${Boolean(cap.can_forward_allowed_queries)}, ` +
        `AttributeClients=${Boolean(cap.can_attribute_clients)}, ` +
        `Upstream=${cap.upstream_mode}, ` +
        `Tailscale=${Boolean(cap.tailscale_active)} (${(cap.tailscale_interfaces || []).join(',') || 'none'}). ` +
        `${cap.summary}${missingStr}`;
    }
  }

  function renderDomainsView() {
    if (!csrfToken) return;
    const st = dnsStatusData;
    const rules = domainRulesList.length ? domainRulesList : [];
    const enabledCount = rules.filter((r) => r.enabled).length;
    const globalEnabled = Boolean(st?.global_blocking_enabled ?? status?.domain_summary?.global_blocking_enabled);
    const enf = st?.enforcement_status || status?.domain_summary?.enforcement_status;
    const trafficActive = normalizeEnforcementActive(enf);
    const verifiedClient = enf?.tested_client_label || 'None recorded';

    $('domainGlobalSwitch').checked = globalEnabled;
    $('domainRulesCountSub').textContent = `${enabledCount} enabled of ${rules.length} rule(s) · Global switch: ${globalEnabled ? 'On' : 'Off'}`;
    $('domainRuleCountBadge').textContent = String(rules.length);

    const chipLabel = enf?.rollback_pending
      ? 'Rollback pending'
      : !trafficActive && enabledCount > 0
      ? 'Saved — not enforced'
      : (enf?.state_label || 'Not enforced');
    $('domainEnforcementChip').textContent = chipLabel;
    $('domainEnforcementChip').className = `chip ${enfBadgeClass(enf?.state)}`;
    $('domainEnforcementDetail').textContent =
      `Saved: ${rules.length} · Enabled: ${enabledCount} · Global: ${globalEnabled ? 'On' : 'Off'} · ` +
      `Traffic path: ${trafficActive ? (enf?.effective_backend_label || 'Running') : 'Not enforced'} · ` +
      `Verified client: ${verifiedClient}`;
    if (st?.enforcement_mode) {
      $('domainEnfModeSelect').value = st.enforcement_mode;
    }
    if (st) {
      $('domainTestTunOptIn').checked = Boolean(st.test_tun_opt_in_confirmed);
      $('domainEventLogOptIn').checked = Boolean(st.event_logging_opt_in);
    }
    if (enf) {
      $('domainCountersText').textContent =
        `Inspected: ${enf.inspected_packets || 0} · Blocked: ${enf.blocked_packets || 0} · Skipped: ${enf.skipped_packets || 0} (${enf.last_reason_code || 'NONE'})`;
    }

    $('newRuleClientMacField').classList.toggle('hidden', $('newRuleScopeSelect').value !== 'CLIENT');

    if (!rules.length) {
      $('domainRulesList').innerHTML = '<div class="empty">No domain rules configured yet.</div>';
    } else {
      $('domainRulesList').innerHTML = `
        <div class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Match</th>
                <th>Scope</th>
                <th>Enabled</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${rules
                .map(
                  (r) => `
                  <tr>
                    <td><strong>${esc(r.domain)}</strong></td>
                    <td>${esc(r.match_mode_label || r.match_mode)}</td>
                    <td>${esc(r.scope === 'CLIENT' ? `CLIENT (${r.client_mac || '?'})` : 'GLOBAL')}</td>
                    <td>
                      <label class="switch">
                        <input type="checkbox" data-rule-toggle="${esc(r.id)}" ${r.enabled ? 'checked' : ''}>
                        <span></span>
                      </label>
                    </td>
                    <td>
                      <div class="row">
                        <button class="button small secondary" type="button" data-rule-edit="${esc(r.id)}">Edit</button>
                        <button class="button small danger" type="button" data-rule-del="${esc(r.id)}">Delete</button>
                      </div>
                    </td>
                  </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
    }

    if (!domainEventsList.length) {
      $('domainEventsList').innerHTML = '<div class="empty">No domain events logged (opt-in disabled or empty).</div>';
    } else {
      $('domainEventsList').innerHTML = domainEventsList
        .slice(0, 50)
        .map(
          (ev) => `<div class="event"><i class="event-dot"></i><div>
            <strong>[${esc(ev.outcome)}] ${esc(ev.redacted_domain || '—')} · ${esc(ev.protocol || 'DNS')}</strong>
            <span>${esc(new Date(Number(ev.timestamp_ms)).toLocaleString())} · ${esc(ev.client_scope_label || 'GLOBAL')} · ${esc(ev.engine || '—')}</span>
          </div></div>`
        )
        .join('');
    }
  }

  async function loadDnsStatus({ syncInputs = false, notify = false } = {}) {
    if (!csrfToken) return;
    try {
      const [st, rulesRes] = await Promise.all([api('/dns/status'), api('/domains/rules')]);
      dnsStatusData = st;
      domainRulesList = Array.isArray(rulesRes?.rules) ? rulesRes.rules : [];
      if (syncInputs && st?.dns) {
        selectedDnsPreset = st.dns.preset || 'SYSTEM';
        $('dnsCustomPrimaryV4').value = st.dns.custom_primary_ipv4 || '';
        $('dnsCustomSecondaryV4').value = st.dns.custom_secondary_ipv4 || '';
        $('dnsCustomPrimaryV6').value = st.dns.custom_primary_ipv6 || '';
        $('dnsCustomSecondaryV6').value = st.dns.custom_secondary_ipv6 || '';
      }
      renderDnsView();
      renderDomainsView();
      if (notify) toast('DNS and domain rules updated.');
    } catch (e) {
      if (notify) toast(e.message, true);
    }
  }

  async function loadDomainEvents({ notify = false } = {}) {
    if (!csrfToken) return;
    try {
      const res = await api('/domains/events?limit=50');
      domainEventsList = Array.isArray(res?.events) ? res.events : [];
      renderDomainsView();
      if (notify) toast('Domain events refreshed.');
    } catch (e) {
      if (notify) toast(e.message, true);
    }
  }

  async function saveDnsConfig() {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    $('dnsValidationError').classList.add('hidden');
    $('dnsSaveBtn').disabled = true;
    try {
      const res = await api('/dns/config', {
        method: 'PUT',
        body: {
          preset: selectedDnsPreset,
          custom_primary_ipv4: $('dnsCustomPrimaryV4').value.trim(),
          custom_secondary_ipv4: $('dnsCustomSecondaryV4').value.trim(),
          custom_primary_ipv6: $('dnsCustomPrimaryV6').value.trim(),
          custom_secondary_ipv6: $('dnsCustomSecondaryV6').value.trim(),
        },
        idempotencyOp: 'dns_config',
      });
      dnsStatusData = res;
      renderDnsView();
      toast('DNS settings saved.');
      await refresh();
    } catch (e) {
      $('dnsValidationError').textContent = e.message;
      $('dnsValidationError').classList.remove('hidden');
      toast(e.message, true);
    } finally {
      $('dnsSaveBtn').disabled = false;
    }
  }

  async function restoreSystemDns() {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    try {
      const res = await api('/dns/restore', { method: 'POST', body: {} });
      dnsStatusData = res;
      selectedDnsPreset = 'SYSTEM';
      renderDnsView();
      toast('Restored system default DNS.');
      await refresh();
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function runDnsTest() {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    $('dnsRunTestBtn').disabled = true;
    try {
      const target = $('dnsTestTargetSelect').value;
      const hostname = $('dnsTestHostnameInput').value.trim() || 'example.com';
      const res = await api('/dns/test', { method: 'POST', body: { target, hostname } });
      if (dnsStatusData) {
        dnsStatusData.last_dns_test = res.result;
        dnsStatusData.enforcement_status = res.enforcement_status || dnsStatusData.enforcement_status;
      }
      renderDnsView();
      toast(res.result?.ok ? 'DNS test succeeded.' : `DNS test failed: ${res.result?.error_message || 'error'}`, !res.result?.ok);
    } catch (e) {
      if (e.payload?.result && dnsStatusData) {
        dnsStatusData.last_dns_test = e.payload.result;
        if (e.payload.enforcement_status) dnsStatusData.enforcement_status = e.payload.enforcement_status;
        renderDnsView();
      }
      toast(e.payload?.result?.error_message || e.message, true);
    } finally {
      $('dnsRunTestBtn').disabled = false;
    }
  }

  async function probeDomainCapabilities() {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    $('dnsProbeCapBtn').disabled = true;
    try {
      const res = await api('/domains/probe', { method: 'POST', body: {} });
      if (dnsStatusData && res?.capability_probe) {
        dnsStatusData.capability_probe = res.capability_probe;
      }
      renderDnsView();
      toast('Capability probe completed.');
    } catch (e) {
      toast(e.message, true);
    } finally {
      $('dnsProbeCapBtn').disabled = false;
    }
  }

  async function toggleGlobalDomainBlocking(enabled) {
    if (!csrfToken) return;
    try {
      const res = await api('/domains/toggle', {
        method: 'PUT',
        body: { global_blocking_enabled: Boolean(enabled) },
      });
      dnsStatusData = res;
      domainRulesList = Array.isArray(res?.rules) ? res.rules : domainRulesList;
      renderDomainsView();
      toast(`Global blocking ${enabled ? 'enabled' : 'disabled'}.`);
    } catch (e) {
      toast(e.message, true);
      await loadDnsStatus();
    }
  }

  async function addDomainRule() {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    const domain = $('newRuleDomainInput').value.trim();
    const matchMode = $('newRuleMatchSelect').value;
    const scope = $('newRuleScopeSelect').value;
    const clientMac = scope === 'CLIENT' ? $('newRuleClientMacSelect').value : null;
    try {
      const res = await api('/domains/rules', {
        method: 'POST',
        body: { domain, match_mode: matchMode, scope, client_mac: clientMac, enabled: true },
      });
      $('newRuleDomainInput').value = '';
      dnsStatusData = res;
      domainRulesList = Array.isArray(res?.rules) ? res.rules : [];
      renderDomainsView();
      toast('Domain rule added.');
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function toggleRuleEnabled(ruleId, enabled) {
    try {
      const res = await api(`/domains/rules/${encodeURIComponent(ruleId)}`, {
        method: 'PUT',
        body: { enabled: Boolean(enabled) },
      });
      dnsStatusData = res;
      domainRulesList = Array.isArray(res?.rules) ? res.rules : [];
      renderDomainsView();
    } catch (e) {
      toast(e.message, true);
      await loadDnsStatus();
    }
  }

  async function deleteRuleById(ruleId) {
    try {
      const res = await api(`/domains/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
      dnsStatusData = res;
      domainRulesList = Array.isArray(res?.rules) ? res.rules : [];
      renderDomainsView();
      toast('Domain rule removed.');
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function startDomainEnforcement(optInConfirmedOverride) {
    const mode = $('domainEnfModeSelect').value;
    const optIn = optInConfirmedOverride ?? $('domainTestTunOptIn').checked;
    if (mode === 'TEST_TUN_SHIZZY_PORT' && !optIn) {
      modalAction = { op: 'confirmTestTunStart', mac: '' };
      $('modalTitle').textContent = 'Confirm Experimental Test Network TUN';
      $('modalDesc').textContent =
        'This mode may restart hotspot tethering to test intercept behavior. Tailscale stays isolated and automatic rollback restores hotspot state on error. Continue?';
      $('modalFields').innerHTML = '';
      $('modalExtra').innerHTML = '';
      $('confirmModal').textContent = 'Confirm & Start';
      $('overlay').classList.add('show');
      return;
    }
    try {
      const res = await api('/domains/enforcement/start', {
        method: 'POST',
        body: { mode, opt_in_confirmed: optIn },
      });
      dnsStatusData = res;
      renderDomainsView();
      toast(`Backend: ${res.enforcement_status?.state_label || 'Updated'}`);
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function stopDomainEnforcement() {
    try {
      const res = await api('/domains/enforcement/stop', { method: 'POST', body: {} });
      dnsStatusData = res;
      renderDomainsView();
      toast('Domain filtering stopped.');
    } catch (e) {
      toast(e.message, true);
    }
  }

  async function downloadReportExport(mac, format) {
    if (!csrfToken) return toast('Session unauthenticated.', true);
    const q = buildRangeQuery(reportRangeMode, reportCustomFrom, reportCustomTo);
    const url = `${BASE}/reports/clients/${encodeURIComponent(mac)}/export?format=${encodeURIComponent(format)}&${q}`;
    try {
      const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
      if (!r.ok) {
        throw new Error(`Report export failed (HTTP ${r.status}).`);
      }
      const blob = await r.blob();
      const safeMac = mac.replace(/:/g, '-');
      const objUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = `hotspot-usage-${safeMac}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 2500);
      toast(`${format.toUpperCase()} export started.`);
    } catch (e) {
      toast(e.message, true);
    }
  }

  function clearPairingPoll() {
    if (pairingPollTimer) {
      clearInterval(pairingPollTimer);
      pairingPollTimer = null;
    }
  }

  function showPairingStep(pending) {
    if (pending) {
      $('pairRequestForm').classList.add('hidden');
      $('pairPendingBox').classList.remove('hidden');
      $('pairCodeValue').textContent =
        `${pending.verificationCode.slice(0, 3)} ${pending.verificationCode.slice(3)}`;
      $('pairingStatusChip').textContent = 'Code generated';
      $('pairingStatusChip').className = 'chip warn';
    } else {
      $('pairRequestForm').classList.remove('hidden');
      $('pairPendingBox').classList.add('hidden');
      $('pairingStatusChip').textContent = 'Unauthenticated';
      $('pairingStatusChip').className = 'chip warn';
    }
  }

  function resetToUnauthenticated(reasonMsg, latestSessionInfo = null) {
    csrfToken = '';
    sessionInfo = latestSessionInfo;
    status = null;
    clients = [];
    aboutInfo = null;
    reportData = null;
    detailReportData = null;
    detailScheduleData = null;
    setStatusIndicator('warn', 'Approval required', 'Waiting for authorization');
    $('connectionDetail').textContent =
      reasonMsg || 'Authorize this browser in Galaxy Hotspot Manager.';
    $('homeEvents').innerHTML = '<div class="empty">Waiting for session approval.</div>';
    updateSessionUi();
    render();
    if (currentRoute.view === 'reports') renderReportsView();
  }

  async function checkSession({ notify = false } = {}) {
    try {
      const s = await api('/auth/session');
      if (s && s.authenticated && s.csrf_token) {
        csrfToken = s.csrf_token;
        sessionInfo = s;
        activePairing = null;
        clearPairingPoll();
        showPairingStep(null);
        updateSessionUi();
        return true;
      }
      resetToUnauthenticated('Authorize this browser in Galaxy Hotspot Manager.', s);
      if (notify) toast('No active session. Authorize this browser.', true);
      return false;
    } catch (e) {
      setStatusIndicator('off', 'Server unreachable', 'No response');
      $('connectionDetail').textContent = e.message;
      if (notify) toast(e.message, true);
      return false;
    }
  }

  async function refresh({ notify = false } = {}) {
    if (busy) return;
    if (!csrfToken) {
      const ok = await checkSession({ notify: false });
      if (!ok) {
        if (notify) toast('Authorize this browser in Galaxy Hotspot Manager.', true);
        return;
      }
    }

    busy = true;
    const mySeq = ++pollSeq;
    $('refreshBtn').disabled = true;
    try {
      const [st, cl, ev] = await Promise.allSettled([
        api('/status'),
        api('/clients'),
        api('/events'),
      ]);
      if (mySeq !== pollSeq) {
        return; // Discard stale poll superseded by a newer mutation or refresh
      }

      const unauthErr = [st, cl, ev].find(
        (res) => res.status === 'rejected' && res.reason?.httpStatus === 401
      );
      if (unauthErr) {
        resetToUnauthenticated('Session expired or revoked in Galaxy Hotspot Manager.');
        if (notify) toast('Session expired or revoked.', true);
        return;
      }

      if (st.status === 'rejected' && cl.status === 'rejected') {
        throw new Error(`${cl.reason.message} | ${st.reason.message}`);
      }

      status = st.status === 'fulfilled' ? st.value : null;
      const warnings = [];
      if (st.status === 'rejected') warnings.push(`/status: ${st.reason.message}`);

      if (cl.status === 'fulfilled') {
        const arr = Array.isArray(cl.value?.clients) ? cl.value.clients : [];
        clients = arr.map(normClient);
      } else {
        clients = [];
        warnings.push(`/clients: ${cl.reason.message}`);
      }

      setStatusIndicator(
        'online',
        warnings.length ? 'Partial link' : 'Connected',
        sessionInfo?.browser_label || 'Approved session'
      );
      $('connectionDetail').textContent = warnings.length
        ? warnings.join(' | ')
        : 'Local same-origin session active.';
      $('homeEvents').innerHTML =
        ev.status === 'fulfilled'
          ? eventsHTML(ev.value)
          : '<div class="empty">Events unavailable.</div>';

      updateSessionUi();
      render();
      if (currentRoute.view === 'reports') {
        await loadReports();
      } else if (currentRoute.view === 'clientDetail' && currentRoute.mac) {
        await loadClientDetail(currentRoute.mac);
      } else if (currentRoute.view === 'about' || currentRoute.view === 'server') {
        await loadAbout();
        if (currentRoute.view === 'server') {
          await loadHostDevice({ force: false });
          if ($('hostHistoryDetails')?.open) {
            await loadHostHistory();
          }
        }
      } else if (currentRoute.view === 'dns' || currentRoute.view === 'domains') {
        await loadDnsStatus({ syncInputs: dnsStatusData == null });
        if (currentRoute.view === 'domains') await loadDomainEvents();
      }
      if (notify) {
        toast(warnings.length ? warnings.join(' | ') : 'Dashboard updated.', warnings.length > 0);
      }
    } catch (e) {
      setStatusIndicator('off', 'Connection error', 'Query failed');
      $('connectionDetail').textContent = e.message;
      render();
      if (notify) toast(e.message, true);
    } finally {
      busy = false;
      $('refreshBtn').disabled = false;
    }
  }

  async function requestBrowserPairing() {
    $('pairRequestBtn').disabled = true;
    try {
      const label = $('browserLabelInput').value.trim() || suggestBrowserLabel();
      const res = await api('/auth/pair/request', {
        method: 'POST',
        body: { browser_label: label },
      });
      activePairing = {
        pairId: res.pair_id,
        pairSecret: res.pair_secret,
        verificationCode: res.verification_code,
        expiresAtMs: res.expires_at_ms,
      };
      showPairingStep(activePairing);
      setStatusIndicator('warn', 'Waiting for approval', `Code ${res.verification_code}`);
      $('pairTimerText').textContent =
        `Confirm code ${res.verification_code} inside Galaxy Hotspot Manager (expires in ~3 min)...`;
      toast('Pairing requested. Approve the code in Galaxy Hotspot Manager.');

      clearPairingPoll();
      pairingPollTimer = setInterval(pollPairingClaim, 1500);
    } catch (e) {
      toast(e.message, true);
    } finally {
      $('pairRequestBtn').disabled = false;
    }
  }

  async function loginWithMasterPassword() {
    const inputEl = $('masterPasswordInput');
    const passwordValue = inputEl.value;
    if (!passwordValue) {
      toast('Enter the configured master password.', true);
      return;
    }
    $('masterPasswordLoginBtn').disabled = true;
    try {
      const label = $('browserLabelInput').value.trim() || suggestBrowserLabel();
      const res = await api('/auth/password', {
        method: 'POST',
        body: { password: passwordValue, browser_label: label },
      });
      inputEl.value = '';
      if (res.authenticated && res.csrf_token) {
        clearPairingPoll();
        activePairing = null;
        csrfToken = res.csrf_token;
        sessionInfo = res;
        showPairingStep(null);
        updateSessionUi();
        toast('Authenticated with master password.');
        await refresh();
      }
    } catch (e) {
      inputEl.value = '';
      if (e.httpStatus === 429) {
        await checkSession({ notify: false });
      }
      toast(e.message, true);
    } finally {
      updateMasterPasswordGateUi(sessionInfo);
    }
  }

  async function pollPairingClaim() {
    if (!activePairing) {
      clearPairingPoll();
      return;
    }
    try {
      const res = await api('/auth/pair/claim', {
        method: 'POST',
        body: { pair_id: activePairing.pairId, pair_secret: activePairing.pairSecret },
      });
      if (res.status === 'APPROVED' && res.authenticated && res.csrf_token) {
        clearPairingPoll();
        activePairing = null;
        csrfToken = res.csrf_token;
        sessionInfo = res;
        showPairingStep(null);
        updateSessionUi();
        toast('Browser approved.');
        await refresh();
      } else if (res.status === 'PENDING') {
        const rem = Number(res.remaining_seconds) || 0;
        $('pairTimerText').textContent = `Waiting for approval in app (${rem}s left)...`;
      }
    } catch (e) {
      if (e.httpStatus === 403 || e.httpStatus === 404 || e.httpStatus === 410) {
        clearPairingPoll();
        activePairing = null;
        showPairingStep(null);
        setStatusIndicator('off', 'Pairing rejected/expired', 'Request again');
        toast(e.message, true);
      }
    }
  }

  async function logoutSession() {
    $('logoutBtn').disabled = true;
    try {
      await api('/auth/logout', { method: 'POST', body: {} });
      await checkSession({ notify: false });
      toast('Signed out.');
    } catch (e) {
      if (e.httpStatus === 401) {
        await checkSession({ notify: false });
      } else {
        toast(e.message, true);
      }
    }
  }

  function modalClose() {
    $('overlay').classList.remove('show');
    $('modalExtra').innerHTML = '';
    $('confirmModal').textContent = 'Apply';
    modalAction = null;
    editRuleTarget = null;
  }

  async function openScheduleModal(mac, editIdx = -1) {
    let windows = [];
    if (detailScheduleData && currentRoute.mac?.toLowerCase() === mac.toLowerCase() && Array.isArray(detailScheduleData.schedules)) {
      windows = detailScheduleData.schedules;
    } else {
      try {
        const res = await api(`/clients/${encodeURIComponent(mac)}/schedules`);
        windows = Array.isArray(res?.schedules) ? res.schedules : [];
      } catch (e) {
        return toast(e.message, true);
      }
    }
    scheduleModalList = windows.map((w) => ({ ...w, days_of_week: [...(w.days_of_week || [1,2,3,4,5,6,7])] }));
    scheduleEditIndex = editIdx;
    const defaultTz = (Intl.DateTimeFormat().resolvedOptions().timeZone) || 'America/Sao_Paulo';
    const existing = editIdx >= 0 && scheduleModalList[editIdx]
      ? scheduleModalList[editIdx]
      : {
          id: `sched-${Date.now().toString(36)}`,
          enabled: true,
          label: 'Night pause',
          start_time: '22:00',
          end_time: '07:00',
          full_day_24h: false,
          days_of_week: [1, 2, 3, 4, 5, 6, 7],
          timezone: defaultTz,
        };

    const tzList = Array.from(new Set([
      existing.timezone || defaultTz,
      defaultTz,
      'America/Sao_Paulo',
      'UTC',
      'America/New_York',
      'America/Los_Angeles',
      'Europe/London',
      'Europe/Berlin',
      'Asia/Tokyo',
    ].filter(Boolean)));

    const days = [
      [1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [7, 'Sun'],
    ];
    const selDays = new Set((existing.days_of_week || []).map(Number));

    const parseHhMm = (val, fallbackH, fallbackM) => {
      const m = /^(\d{2}):(\d{2})$/.exec(String(val || '').trim());
      if (!m) return [fallbackH, fallbackM];
      const h = Number(m[1]);
      const min = Number(m[2]);
      if (h < 0 || h > 23 || min < 0 || min > 59) return [fallbackH, fallbackM];
      return [m[1], m[2]];
    };
    const [initStartH, initStartM] = parseHhMm(existing.start_time, '22', '00');
    const [initEndH, initEndM] = parseHhMm(existing.end_time, '07', '00');
    const hourOpts = (sel) => Array.from({ length: 24 }, (_, i) => {
      const v = String(i).padStart(2, '0');
      return `<option value="${v}" ${v === sel ? 'selected' : ''}>${v}</option>`;
    }).join('');
    const minOpts = (sel) => Array.from({ length: 60 }, (_, i) => {
      const v = String(i).padStart(2, '0');
      return `<option value="${v}" ${v === sel ? 'selected' : ''}>${v}</option>`;
    }).join('');

    modalAction = { op: 'saveSchedule', mac };
    $('modalTitle').textContent = editIdx >= 0 ? 'Edit Access Schedule' : 'Add Access Schedule';
    $('modalDesc').textContent = `${mac} · Fixed 24-hour controls (00:00–23:59). Cross-midnight windows belong to the start day.`;
    $('modalExtra').innerHTML = '';
    $('modalFields').innerHTML = `
      <div class="field field-full">
        <label class="checkbox-row">
          <input id="schedEnabled" type="checkbox" ${existing.enabled !== false ? 'checked' : ''}>
          <span>Schedule enabled</span>
        </label>
      </div>
      <div class="field field-full">
        <label for="schedLabel">Name</label>
        <input id="schedLabel" type="text" maxlength="48" value="${esc(existing.label || '')}" placeholder="e.g. Night pause">
      </div>
      <div class="field field-full">
        <label>Start days</label>
        <div class="day-picker" id="schedDayPicker">
          ${days.map(([num, lbl]) => `<button type="button" class="day-toggle-btn ${selDays.has(num) ? 'selected' : ''}" data-sched-day="${num}">${lbl}</button>`).join('')}
        </div>
      </div>
      <div class="field">
        <label for="schedStartHour">From (24-hour HH:mm)</label>
        <div class="row" style="gap:6px;flex-wrap:nowrap;">
          <select id="schedStartHour" aria-label="Start hour (00 to 23)">${hourOpts(initStartH)}</select>
          <span aria-hidden="true">:</span>
          <select id="schedStartMin" aria-label="Start minute (00 to 59)">${minOpts(initStartM)}</select>
        </div>
      </div>
      <div class="field">
        <label for="schedEndHour">Until (24-hour HH:mm) <span id="schedNextDayBadge" class="note"></span></label>
        <div class="row" style="gap:6px;flex-wrap:nowrap;">
          <select id="schedEndHour" aria-label="End hour (00 to 23)">${hourOpts(initEndH)}</select>
          <span aria-hidden="true">:</span>
          <select id="schedEndMin" aria-label="End minute (00 to 59)">${minOpts(initEndM)}</select>
        </div>
      </div>
      <div class="field field-full">
        <label class="checkbox-row">
          <input id="schedFull24h" type="checkbox" ${existing.full_day_24h ? 'checked' : ''}>
          <span>Full 24-hour pause on selected days</span>
        </label>
      </div>
      <div class="field field-full">
        <label for="schedTimezone">Timezone (IANA)</label>
        <select id="schedTimezone">
          ${tzList.map((z) => `<option value="${esc(z)}" ${z === existing.timezone ? 'selected' : ''}>${esc(z)}</option>`).join('')}
        </select>
      </div>
      <div class="field field-full">
        <div class="tinycode" id="schedLivePreview"></div>
        <div class="help">After window ends: access resumes only if no other restriction (manual pause or quota) remains.</div>
      </div>
    `;

    const formatDurationText = (durMin) => {
      const h = Math.floor(durMin / 60);
      const m = durMin % 60;
      if (durMin === 1440) return '24 h';
      if (h === 0) return `${m} min`;
      if (m === 0) return `${h} h`;
      return `${h} h ${String(m).padStart(2, '0')} min`;
    };
    const updateCrossMidnightHint = () => {
      const sh = $('schedStartHour').value;
      const sm = $('schedStartMin').value;
      const eh = $('schedEndHour').value;
      const em = $('schedEndMin').value;
      const f24 = $('schedFull24h').checked;
      $('schedStartHour').disabled = f24;
      $('schedStartMin').disabled = f24;
      $('schedEndHour').disabled = f24;
      $('schedEndMin').disabled = f24;
      const selDayNums = Array.from(document.querySelectorAll('#schedDayPicker [data-sched-day].selected'))
        .map((el) => Number(el.dataset.schedDay)).sort((a, b) => a - b);
      const dayLabels = selDayNums.map((n) => days.find((d) => d[0] === n)?.[1] || String(n)).join(', ') || 'No days selected';
      const tz = $('schedTimezone').value;
      if (f24) {
        $('schedNextDayBadge').textContent = '';
        $('schedLivePreview').textContent = `00:00 → 24:00 · 24 h · ${dayLabels} · ${tz}`;
        return;
      }
      const sMin = Number(sh) * 60 + Number(sm);
      const eMin = Number(eh) * 60 + Number(em);
      if (sMin === eMin) {
        $('schedNextDayBadge').textContent = '';
        $('schedLivePreview').textContent = 'Start and end times must differ (or select Full 24-hour pause).';
        return;
      }
      const cross = eMin < sMin;
      const dur = cross ? (1440 - sMin) + eMin : (eMin - sMin);
      $('schedNextDayBadge').textContent = cross ? '(+1 day)' : '';
      const nowLocal = new Date();
      let nextNote = '';
      try {
        const fmt = new Intl.DateTimeFormat('en-CA', {
          timeZone: tz,
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          weekday: 'short',
        });
        const parts = fmt.formatToParts(nowLocal);
        const y = parts.find((p) => p.type === 'year')?.value;
        const mo = parts.find((p) => p.type === 'month')?.value;
        const da = parts.find((p) => p.type === 'day')?.value;
        const todayStr = `${y}-${mo}-${da}`;
        const endDate = new Date(nowLocal.getTime() + (cross ? 86400000 : 0));
        const ep = fmt.formatToParts(endDate);
        const endStr = `${ep.find((p) => p.type === 'year')?.value}-${ep.find((p) => p.type === 'month')?.value}-${ep.find((p) => p.type === 'day')?.value}`;
        nextNote = ` · Today sample: ${todayStr} ${sh}:${sm} → ${endStr} ${eh}:${em}`;
      } catch (_) {}
      $('schedLivePreview').textContent =
        `${sh}:${sm} → ${eh}:${em}${cross ? ' (+1 day)' : ''} · ${formatDurationText(dur)} · ${dayLabels} · ${tz}${nextNote}`;
    };
    updateCrossMidnightHint();
    ['schedStartHour', 'schedStartMin', 'schedEndHour', 'schedEndMin', 'schedFull24h', 'schedTimezone'].forEach((id) => {
      $(id).addEventListener('change', updateCrossMidnightHint);
    });
    $('schedDayPicker').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-sched-day]');
      if (btn) {
        btn.classList.toggle('selected');
        updateCrossMidnightHint();
      }
    });

    $('confirmModal').textContent = 'Save schedule';
    $('overlay').classList.add('show');
  }

  async function modalOpen(op, mac) {
    if (op === 'schedule' || op === 'scheduleAdd') {
      await openScheduleModal(mac, -1);
      return;
    }
    if (op === 'overrideSchedule') {
      try {
        const res = await api(`/clients/${encodeURIComponent(mac)}/schedules/override`, {
          method: 'POST',
          body: { override_minutes: 60, reason: 'web_override' },
          idempotencyOp: 'sched_override',
        });
        toast(res.policy_result?.reason || 'Schedule overridden for 60 minutes.');
        await refresh();
      } catch (e) {
        toast(e.message, true);
        await refresh();
      }
      return;
    }
    if (op === 'clearScheduleOverride') {
      try {
        await api(`/clients/${encodeURIComponent(mac)}/schedules/override`, {
          method: 'POST',
          body: { clear: true },
          idempotencyOp: 'sched_clear_override',
        });
        toast('Schedule override cleared.');
        await refresh();
      } catch (e) {
        toast(e.message, true);
        await refresh();
      }
      return;
    }

    const c = clients.find((x) => x.mac.toLowerCase() === mac.toLowerCase()) || {
      mac,
      name: mac,
      desiredState: 'ACTIVE',
      baselineBytes: null,
      usage: null,
      remaining: null,
    };

    modalAction = { op, mac };
    $('modalExtra').innerHTML = '';
    $('confirmModal').classList.remove('hidden');

    if (op === 'resetUsage') {
      $('modalTitle').textContent = 'Reset cycle baseline';
      $('modalDesc').textContent =
        `${c.name} · ${mac}. Resets the current cycle counter to 0 MB without deleting 30-day history.`;
      $('modalFields').innerHTML = '';
      $('overlay').classList.add('show');
      return;
    }

    $('modalTitle').textContent = {
      pause: 'Pause client access',
      resume: 'Resume client access',
      allowReconnect: 'Allow offline reconnect',
      rename: 'Rename device (local alias)',
      credits: 'Add bonus credits',
      policy: 'Limits & Policy',
    }[op] || 'Manage device';

    if (op === 'allowReconnect') {
      $('modalDesc').textContent =
        `${c.name} (${mac}) is currently offline. Persists desired ALLOW and attempts Samsung native unpause; if offline verification is unavailable, the release will be re-checked when it reconnects.`;
      $('modalFields').innerHTML = '';
      $('confirmModal').textContent = 'Allow reconnect';
      $('overlay').classList.add('show');
      return;
    }

    $('modalDesc').textContent = `${c.name} · ${mac}. Managed by Galaxy Hotspot Manager.`;

    let fields = '';
    if (op === 'rename') {
      const detectedNote = c.detectedName
        ? `Original detected name: ${c.detectedName}. Leave blank to restore detected name.`
        : 'Leave blank to clear custom alias.';
      fields =
        `<div class="field field-full"><label for="renameInput">Display alias</label>` +
        `<input id="renameInput" type="text" maxlength="64" value="${esc(c.customName || '')}" placeholder="e.g. Work Laptop">` +
        `<div class="help">${esc(detectedNote)} Stored locally without modifying Samsung system settings.</div></div>`;
    } else if (op === 'credits') {
      fields =
        '<div class="field"><label for="dataMb">Add data (MB)</label><input id="dataMb" type="number" min="0" max="1048576" step="1" value="250"></div>' +
        '<div class="field"><label for="minutes">Add time (minutes)</label><input id="minutes" type="number" min="0" max="525600" step="1" value="0"></div>' +
        '<div class="field field-full"><div class="help">Credits extend quota/time allowances without clearing independent manual or scheduled pauses.</div></div>';
    } else if (op === 'policy') {
      const qUnlimited = c.desiredQuotaMb == null;
      const tUnlimited = c.desiredTimeMin == null;
      const qVal = qUnlimited ? 0 : c.desiredQuotaMb;
      const tVal = tUnlimited ? 0 : c.desiredTimeMin;
      fields =
        `<div class="field"><label for="quotaMb">Base data quota (MB, 0 = unlimited)</label>` +
        `<input id="quotaMb" type="number" min="0" max="1048576" step="1" value="${esc(qVal)}">` +
        `<label class="checkbox-row"><input id="unlimitedQuotaToggle" type="checkbox" ${qUnlimited ? 'checked' : ''}> Unlimited data</label></div>` +
        `<div class="field"><label for="policyMinutes">Base time limit (min, 0 = unlimited)</label>` +
        `<input id="policyMinutes" type="number" min="0" max="525600" step="1" value="${esc(tVal)}">` +
        `<label class="checkbox-row"><input id="unlimitedTimeToggle" type="checkbox" ${tUnlimited ? 'checked' : ''}> Unlimited time</label></div>` +
        `<div class="field field-full"><label for="policyEnabled">Manual access switch</label>` +
        `<select id="policyEnabled"><option value="true" ${c.desiredState === 'ACTIVE' ? 'selected' : ''}>Allowed</option><option value="false" ${c.desiredState === 'PAUSED' ? 'selected' : ''}>Manual pause</option></select>` +
        `<div class="help">Cycle used: ${esc(fmtBytes(c.usage))} · Baseline: ${esc(c.baselineBytes == null ? '—' : fmtBytes(c.baselineBytes))}.</div></div>`;
      $('modalExtra').innerHTML =
        `<button class="button small secondary" type="button" id="modalResetUsageBtn">↺ Reset baseline</button>` +
        `<button class="button small danger" type="button" id="modalResetPolicyBtn">Reset policy</button>`;
    }

    $('modalFields').innerHTML = fields;
    if (op === 'policy') {
      const qInput = $('quotaMb');
      const qToggle = $('unlimitedQuotaToggle');
      const tInput = $('policyMinutes');
      const tToggle = $('unlimitedTimeToggle');
      qToggle.addEventListener('change', () => {
        if (qToggle.checked) qInput.value = '0';
        else if (Number(qInput.value) === 0) qInput.value = '500';
      });
      qInput.addEventListener('input', () => { qToggle.checked = Number(qInput.value) === 0; });
      tToggle.addEventListener('change', () => {
        if (tToggle.checked) tInput.value = '0';
        else if (Number(tInput.value) === 0) tInput.value = '60';
      });
      tInput.addEventListener('input', () => { tToggle.checked = Number(tInput.value) === 0; });
      $('modalResetUsageBtn').addEventListener('click', () => runSpecialClientOp('reset-usage', mac));
      $('modalResetPolicyBtn').addEventListener('click', () => runSpecialClientOp('policy/reset', mac));
    }

    $('overlay').classList.add('show');
  }

  async function runSpecialClientOp(subpath, mac) {
    try {
      const result = await api(`/clients/${encodeURIComponent(mac)}/${subpath}`, {
        method: 'POST',
        body: {},
        idempotencyOp: subpath.replace('/', '_'),
      });
      modalClose();
      pollSeq++;
      toast(`Completed: ${result.reason || result.enforcement_status || result.desired_state || 'ok'}`);
      await refresh();
    } catch (e) {
      toast(e.message, true);
    }
  }

  function uint(id) {
    const raw = $(id).value.trim();
    const n = Number(raw);
    if (!raw || !Number.isSafeInteger(n) || n < 0) {
      throw new Error('Enter a valid non-negative integer.');
    }
    return n;
  }

  async function perform() {
    if (!modalAction) return;
    const { op, mac } = modalAction;

    if (op === 'saveSchedule') {
      try {
        const selectedDays = Array.from(document.querySelectorAll('#schedDayPicker [data-sched-day].selected'))
          .map((el) => Number(el.dataset.schedDay));
        if (!selectedDays.length) throw new Error('Select at least one weekday.');

        const enabled = $('schedEnabled').checked;
        const label = $('schedLabel').value.trim();
        const full24h = $('schedFull24h').checked;
        const sh = $('schedStartHour').value;
        const sm = $('schedStartMin').value;
        const eh = $('schedEndHour').value;
        const em = $('schedEndMin').value;
        const startTime = full24h ? '00:00' : `${sh}:${sm}`;
        const endTime = full24h ? '00:00' : `${eh}:${em}`;
        if (!full24h) {
          if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(startTime) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(endTime)) {
            throw new Error('Select valid 24-hour times in HH:mm format (00:00–23:59).');
          }
          if (startTime === endTime) {
            throw new Error('Start and end times must differ (or enable Full 24-hour pause).');
          }
        }
        const timezone = $('schedTimezone').value;

        const baseObj = scheduleEditIndex >= 0 && scheduleModalList[scheduleEditIndex]
          ? scheduleModalList[scheduleEditIndex]
          : { id: `sched-${Date.now().toString(36)}` };
        const updated = {
          ...baseObj,
          enabled,
          label,
          start_time: startTime,
          end_time: endTime,
          full_day_24h: full24h,
          days_of_week: selectedDays,
          timezone,
        };
        const nextList = [...scheduleModalList];
        if (scheduleEditIndex >= 0) nextList[scheduleEditIndex] = updated;
        else nextList.push(updated);

        $('confirmModal').disabled = true;
        const res = await api(`/clients/${encodeURIComponent(mac)}/schedules`, {
          method: 'PUT',
          body: { schedules: nextList },
          idempotencyOp: 'save_sched',
        });
        detailScheduleData = res;
        modalClose();
        toast(res.warnings?.length ? `Schedule saved (${res.warnings[0]})` : 'Access schedule saved.');
        await refresh();
      } catch (e) {
        toast(e.message, true);
      } finally {
        $('confirmModal').disabled = false;
      }
      return;
    }

    if (op === 'confirmTestTunStart') {
      $('domainTestTunOptIn').checked = true;
      modalClose();
      await startDomainEnforcement(true);
      return;
    }
    if (op === 'importDomainRules') {
      try {
        const raw = $('importRulesJsonInput').value.trim();
        $('confirmModal').disabled = true;
        const res = await api('/domains/rules/import', { method: 'POST', body: JSON.parse(raw) });
        dnsStatusData = res;
        domainRulesList = Array.isArray(res?.rules) ? res.rules : [];
        modalClose();
        renderDomainsView();
        toast('Domain rules imported.');
      } catch (e) {
        toast(e.message || 'Invalid JSON.', true);
      } finally {
        $('confirmModal').disabled = false;
      }
      return;
    }
    if (op === 'editDomainRule' && editRuleTarget) {
      try {
        $('confirmModal').disabled = true;
        const res = await api(`/domains/rules/${encodeURIComponent(editRuleTarget.id)}`, {
          method: 'PUT',
          body: {
            domain: $('editRuleDomainInput').value.trim(),
            match_mode: $('editRuleMatchSelect').value,
            scope: $('editRuleScopeSelect').value,
          },
        });
        dnsStatusData = res;
        domainRulesList = Array.isArray(res?.rules) ? res.rules : [];
        modalClose();
        renderDomainsView();
        toast('Rule updated.');
      } catch (e) {
        toast(e.message, true);
      } finally {
        $('confirmModal').disabled = false;
      }
      return;
    }

    let path = `/clients/${encodeURIComponent(mac)}`;
    let method = 'POST';
    let body;

    try {
      if (op === 'pause' || op === 'resume') {
        path += `/${op}`;
        body = { reason: `web_${op}` };
      } else if (op === 'allowReconnect') {
        path += '/allow-reconnect';
        body = { reason: 'allow_reconnect' };
      } else if (op === 'rename') {
        path += '/rename';
        body = { custom_name: $('renameInput').value.trim() };
      } else if (op === 'resetUsage') {
        path += '/reset-usage';
        body = {};
      } else if (op === 'credits') {
        path += '/credits';
        const data = uint('dataMb');
        const mins = uint('minutes');
        if (data === 0 && mins === 0) throw new Error('Provide at least one positive credit value.');
        body = {};
        if (data > 0) body.data_mb = data;
        if (mins > 0) body.time_minutes = mins;
      } else if (op === 'policy') {
        path += '/policy';
        method = 'PUT';
        const q = $('unlimitedQuotaToggle').checked ? 0 : uint('quotaMb');
        const m = $('unlimitedTimeToggle').checked ? 0 : uint('policyMinutes');
        body = {
          quota_mb: q > 0 ? q : 0,
          time_minutes: m > 0 ? m : 0,
          enabled: $('policyEnabled').value === 'true',
        };
      }

      $('confirmModal').disabled = true;
      const result = await api(path, { method, body, idempotencyOp: op });
      modalClose();
      pollSeq++;
      if (result._httpStatus === 202) {
        toast(result.reason || 'Allowed by policy — native state unavailable.');
      } else {
        toast(result.reason || `Updated: ${result.enforcement_status || result.desired_access || 'ok'}`);
      }
      await refresh();
    } catch (e) {
      if (e.httpStatus === 401) {
        modalClose();
        await checkSession({ notify: false });
      } else if (e.httpStatus === 409 && e.apiCode === 'POLICY_LIMIT_STILL_ACTIVE') {
        modalClose();
        toast(
          'Manual pause cleared, but another restriction (quota, time, or active schedule) remains enforced.',
          true
        );
        await refresh();
        return;
      } else if (e.httpStatus === 409 || e.httpStatus === 502 || e.httpStatus === 503) {
        modalClose();
        toast(e.message, true);
        await refresh();
        return;
      }
      toast(e.message, true);
    } finally {
      $('confirmModal').disabled = false;
    }
  }

  function parseHashRoute(rawHash) {
    const clean = String(rawHash || '#home').replace(/^#/, '').split('?')[0].trim();
    if (!clean || clean === 'home') return { view: 'home', mac: null };
    if (clean === 'clients') return { view: 'clients', mac: null };
    if (clean.startsWith('clients/')) {
      const encodedMac = clean.slice('clients/'.length);
      try {
        const decoded = decodeURIComponent(encodedMac).toLowerCase();
        return { view: 'clientDetail', mac: decoded };
      } catch {
        return { view: 'clientDetail', mac: null };
      }
    }
    if (clean === 'reports') return { view: 'reports', mac: null };
    if (clean === 'server') return { view: 'server', mac: null };
    if (clean === 'server/about' || clean === 'about') return { view: 'about', mac: null };
    if (clean === 'settings') return { view: 'settings', mac: null };
    if (clean === 'dns') return { view: 'dns', mac: null };
    if (clean === 'domains') return { view: 'domains', mac: null };
    return { view: 'home', mac: null };
  }

  function canonicalHashFor(route) {
    if (route.view === 'clientDetail' && route.mac) {
      return `#clients/${encodeURIComponent(route.mac)}`;
    }
    if (route.view === 'about') {
      return '#server/about';
    }
    return `#${route.view === 'clientDetail' ? 'clients' : route.view}`;
  }

  function applyRoute(route, { updateHash = false } = {}) {
    currentRoute = route;
    const navView =
      route.view === 'clientDetail'
        ? 'clients'
        : route.view === 'about'
        ? 'server'
        : route.view === 'dns' || route.view === 'domains'
        ? 'settings'
        : route.view;

    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === route.view));
    document.querySelectorAll('.nav button').forEach((b) =>
      b.classList.toggle('active', b.dataset.view === navView)
    );

    $('pageTitle').textContent = {
      home: 'Overview',
      clients: 'Clients',
      clientDetail: 'Client Detail',
      reports: 'Usage Reports',
      server: 'Server & Host',
      settings: 'Settings',
      dns: 'DNS Configuration',
      domains: 'Domain Blocking',
      about: 'About',
    }[route.view] || 'Overview';

    if (updateHash) {
      const targetHash = canonicalHashFor(route);
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash;
      }
    }

    window.scrollTo({ top: 0, behavior: 'smooth' });

    if (route.view === 'reports') {
      loadReports();
    } else if (route.view === 'clientDetail' && route.mac) {
      detailReportData = null;
      detailScheduleData = null;
      renderClientDetailView();
      loadClientDetail(route.mac);
    } else if (route.view === 'about' || route.view === 'server') {
      loadAbout();
      if (route.view === 'server') loadHostDevice();
    } else if (route.view === 'dns') {
      loadDnsStatus({ syncInputs: true });
    } else if (route.view === 'domains') {
      loadDnsStatus({ syncInputs: false });
      loadDomainEvents();
    }
  }

  function navigateTo(hashString) {
    const parsed = parseHashRoute(hashString);
    applyRoute(parsed, { updateHash: true });
  }

  window.addEventListener('hashchange', () => {
    applyRoute(parseHashRoute(window.location.hash), { updateHash: false });
  });
  window.addEventListener('popstate', () => {
    applyRoute(parseHashRoute(window.location.hash), { updateHash: false });
  });

  function closeAllMoreMenus(exceptEl = null) {
    document.querySelectorAll('.more-dropdown.open').forEach((menu) => {
      if (menu !== exceptEl) {
        menu.classList.remove('open');
        menu.previousElementSibling?.setAttribute('aria-expanded', 'false');
      }
    });
  }

  document.addEventListener('click', async (e) => {
    const moreToggle = e.target.closest('[data-more-toggle]');
    if (moreToggle) {
      const dropdown = moreToggle.nextElementSibling;
      const isOpen = dropdown.classList.contains('open');
      closeAllMoreMenus(dropdown);
      dropdown.classList.toggle('open', !isOpen);
      moreToggle.setAttribute('aria-expanded', String(!isOpen));
      return;
    }
    if (!e.target.closest('.more-menu-wrap')) {
      closeAllMoreMenus();
    }

    if (e.target.closest('#copyClientDiagBtn')) {
      try {
        await navigator.clipboard.writeText($('clientDiagJsonBox')?.textContent || '');
        toast('Diagnostics copied.');
      } catch {
        toast('Copy failed in this browser.', true);
      }
      return;
    }

    const filterBtn = e.target.closest('[data-client-filter]');
    if (filterBtn) {
      clientFilterMode = filterBtn.dataset.clientFilter;
      document.querySelectorAll('[data-client-filter]').forEach((b) =>
        b.classList.toggle('active', b.dataset.clientFilter === clientFilterMode)
      );
      renderClientsView();
      return;
    }

    const navBtn = e.target.closest('[data-route]');
    if (navBtn) {
      navigateTo(navBtn.dataset.route);
      return;
    }
    const jump = e.target.closest('[data-jump]');
    if (jump) {
      closeAllMoreMenus();
      navigateTo(jump.dataset.jump);
      return;
    }

    const schedEditBtn = e.target.closest('[data-sched-edit]');
    if (schedEditBtn) {
      await openScheduleModal(schedEditBtn.dataset.mac, Number(schedEditBtn.dataset.schedEdit));
      return;
    }
    const schedDelBtn = e.target.closest('[data-sched-del]');
    if (schedDelBtn) {
      const mac = schedDelBtn.dataset.mac;
      const idx = Number(schedDelBtn.dataset.schedDel);
      const currentList = Array.isArray(detailScheduleData?.schedules) ? [...detailScheduleData.schedules] : [];
      currentList.splice(idx, 1);
      try {
        const res = currentList.length
          ? await api(`/clients/${encodeURIComponent(mac)}/schedules`, {
              method: 'PUT',
              body: { schedules: currentList },
              idempotencyOp: 'del_sched',
            })
          : await api(`/clients/${encodeURIComponent(mac)}/schedules`, {
              method: 'DELETE',
              body: {},
              idempotencyOp: 'clear_sched',
            });
        detailScheduleData = res;
        toast('Schedule removed.');
        await refresh();
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }

    const presetCard = e.target.closest('[data-dns-preset]');
    if (presetCard) {
      selectedDnsPreset = presetCard.dataset.dnsPreset;
      renderDnsView();
      return;
    }
    const delRuleBtn = e.target.closest('[data-rule-del]');
    if (delRuleBtn) {
      deleteRuleById(delRuleBtn.dataset.ruleDel);
      return;
    }
    const editRuleBtn = e.target.closest('[data-rule-edit]');
    if (editRuleBtn) {
      const target = domainRulesList.find((r) => r.id === editRuleBtn.dataset.ruleEdit);
      if (target) {
        editRuleTarget = target;
        modalAction = { op: 'editDomainRule', mac: '' };
        $('modalTitle').textContent = 'Edit domain rule';
        $('modalDesc').textContent = `Rule: ${target.domain}`;
        $('modalExtra').innerHTML = '';
        $('modalFields').innerHTML =
          `<div class="field field-full"><label for="editRuleDomainInput">Domain</label><input id="editRuleDomainInput" type="text" value="${esc(target.domain)}"></div>` +
          `<div class="field"><label for="editRuleMatchSelect">Match mode</label><select id="editRuleMatchSelect"><option value="INCLUDE_SUBDOMAINS" ${target.match_mode === 'INCLUDE_SUBDOMAINS' ? 'selected' : ''}>Root + Subdomains</option><option value="EXACT_HOSTNAME" ${target.match_mode === 'EXACT_HOSTNAME' ? 'selected' : ''}>Exact hostname</option></select></div>` +
          `<div class="field"><label for="editRuleScopeSelect">Scope</label><select id="editRuleScopeSelect"><option value="GLOBAL" ${target.scope === 'GLOBAL' ? 'selected' : ''}>GLOBAL</option><option value="CLIENT" ${target.scope === 'CLIENT' ? 'selected' : ''}>CLIENT</option></select></div>`;
        $('overlay').classList.add('show');
      }
      return;
    }
    const rangeBtn = e.target.closest('[data-range]');
    if (rangeBtn) {
      reportRangeMode = rangeBtn.dataset.range;
      document.querySelectorAll('[data-range]').forEach((b) =>
        b.classList.toggle('primary', b.dataset.range === reportRangeMode)
      );
      $('customRangeInputs').classList.toggle('hidden', reportRangeMode !== 'custom');
      if (reportRangeMode !== 'custom') {
        loadReports();
      }
      return;
    }
    const detailRangeBtn = e.target.closest('[data-detail-range]');
    if (detailRangeBtn) {
      detailRangeMode = detailRangeBtn.dataset.detailRange;
      if (currentRoute.mac) loadClientDetail(currentRoute.mac);
      return;
    }
    const exportBtn = e.target.closest('[data-export]');
    if (exportBtn) {
      downloadReportExport(exportBtn.dataset.mac, exportBtn.dataset.export);
      return;
    }
    const op = e.target.closest('[data-op]');
    if (op) {
      closeAllMoreMenus();
      modalOpen(op.dataset.op, op.dataset.mac);
    }
  });

  document.addEventListener('change', (e) => {
    const ruleToggle = e.target.closest('[data-rule-toggle]');
    if (ruleToggle) {
      toggleRuleEnabled(ruleToggle.dataset.ruleToggle, ruleToggle.checked);
    }
  });

  $('clientSearchInput').addEventListener('input', (e) => {
    clientSearchTerm = e.target.value || '';
    renderClientsView();
  });
  $('clientSortSelect').addEventListener('change', (e) => {
    clientSortMode = e.target.value || 'status';
    renderClientsView();
  });
  $('jumpAttentionBtn').addEventListener('click', () => {
    clientFilterMode = 'attention';
    document.querySelectorAll('[data-client-filter]').forEach((b) =>
      b.classList.toggle('active', b.dataset.clientFilter === 'attention')
    );
    navigateTo('#clients');
  });

  $('cancelModal').addEventListener('click', modalClose);
  $('closeModalIconBtn').addEventListener('click', modalClose);
  $('overlay').addEventListener('click', (e) => {
    if (e.target === $('overlay')) modalClose();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      modalClose();
      closeAllMoreMenus();
    }
  });
  $('confirmModal').addEventListener('click', perform);

  $('refreshBtn').addEventListener('click', () => refresh({ notify: true }));
  $('clientsRefresh').addEventListener('click', () => refresh({ notify: true }));
  $('reportsRefreshBtn').addEventListener('click', () => loadReports({ notify: true }));
  $('aboutRefreshBtn').addEventListener('click', () => loadAbout({ notify: true }));
  $('serverAboutRefreshBtn').addEventListener('click', () => loadAbout({ notify: true }));
  $('hostDeviceRefreshBtn').addEventListener('click', () => loadHostDevice({ notify: true, force: true }));
  $('hostHistoryDetails')?.addEventListener('toggle', (e) => {
    if (e.target.open) {
      loadHostHistory();
    }
  });
  $('dnsRefreshBtn').addEventListener('click', () => loadDnsStatus({ syncInputs: true, notify: true }));
  $('domainsRefreshBtn').addEventListener('click', () => {
    loadDnsStatus({ syncInputs: false, notify: true });
    loadDomainEvents();
  });
  $('dnsSaveBtn').addEventListener('click', saveDnsConfig);
  $('dnsRestoreBtn').addEventListener('click', restoreSystemDns);
  $('dnsRunTestBtn').addEventListener('click', runDnsTest);
  $('dnsProbeCapBtn').addEventListener('click', probeDomainCapabilities);
  $('domainGlobalSwitch').addEventListener('change', (e) => toggleGlobalDomainBlocking(e.target.checked));
  $('newRuleScopeSelect').addEventListener('change', () => {
    $('newRuleClientMacField').classList.toggle('hidden', $('newRuleScopeSelect').value !== 'CLIENT');
  });
  $('addDomainRuleBtn').addEventListener('click', addDomainRule);
  $('domainStartEnfBtn').addEventListener('click', () => startDomainEnforcement());
  $('domainStopEnfBtn').addEventListener('click', stopDomainEnforcement);
  $('exportDomainRulesBtn').addEventListener('click', async () => {
    try {
      const res = await api('/domains/rules/export');
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' });
      const u = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = u;
      a.download = 'hotspot-domain-rules.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(u), 2000);
      toast('Rules exported as JSON.');
    } catch (e) {
      toast(e.message, true);
    }
  });
  $('importDomainRulesBtn').addEventListener('click', () => {
    modalAction = { op: 'importDomainRules', mac: '' };
    $('modalTitle').textContent = 'Import domain rules (JSON)';
    $('modalDesc').textContent = 'Paste exported JSON object containing a "rules" array.';
    $('modalExtra').innerHTML = '';
    $('modalFields').innerHTML =
      '<div class="field field-full"><label for="importRulesJsonInput">JSON</label><textarea id="importRulesJsonInput" rows="6" style="font-family:monospace;"></textarea></div>';
    $('overlay').classList.add('show');
  });
  $('domainEventLogOptIn').addEventListener('change', async (e) => {
    try {
      const res = await api('/domains/toggle', {
        method: 'PUT',
        body: { event_logging_opt_in: Boolean(e.target.checked) },
      });
      dnsStatusData = res;
      await loadDomainEvents();
      toast(`Opt-in event logging ${e.target.checked ? 'enabled' : 'disabled'}.`);
    } catch (err) {
      toast(err.message, true);
    }
  });
  $('refreshDomainEventsBtn').addEventListener('click', () => loadDomainEvents({ notify: true }));
  $('clearDomainEventsBtn').addEventListener('click', async () => {
    try {
      await api('/domains/events', { method: 'DELETE' });
      domainEventsList = [];
      renderDomainsView();
      toast('Domain events cleared.');
    } catch (e) {
      toast(e.message, true);
    }
  });
  $('exportDomainEventsBtn').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify({ events: domainEventsList }, null, 2)], { type: 'application/json' });
    const u = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = u;
    a.download = 'hotspot-domain-events.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 2000);
    toast('Domain events exported.');
  });
  $('backToClientsBtn').addEventListener('click', () => navigateTo('#clients'));
  $('detailRefreshBtn').addEventListener('click', () => {
    if (currentRoute.mac) loadClientDetail(currentRoute.mac, { notify: true });
  });

  $('reportClientFilter').addEventListener('change', (e) => {
    reportClientMac = e.target.value || '';
    loadReports();
  });

  $('applyCustomRangeBtn').addEventListener('click', () => {
    const f = $('reportFromInput').value;
    const t = $('reportToInput').value;
    if (!f || !t) {
      toast('Select both start and end dates.', true);
      return;
    }
    reportCustomFrom = f;
    reportCustomTo = t;
    loadReports({ notify: true });
  });

  $('pairRequestBtn').addEventListener('click', requestBrowserPairing);
  $('masterPasswordLoginBtn').addEventListener('click', loginWithMasterPassword);
  $('masterPasswordInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      loginWithMasterPassword();
    }
  });
  $('pairCancelBtn').addEventListener('click', () => {
    clearPairingPoll();
    activePairing = null;
    showPairingStep(null);
    setStatusIndicator('warn', 'Approval required', 'Request canceled');
  });
  $('recheckSessionBtn').addEventListener('click', () => refresh({ notify: true }));
  $('logoutBtn').addEventListener('click', logoutSession);
  $('saveEnforcementModeBtn').addEventListener('click', async () => {
    if (!csrfToken) return toast('Authorize this browser first.', true);
    const mode = $('enforcementModeSelect').value;
    $('saveEnforcementModeBtn').disabled = true;
    try {
      const res = await api('/settings/enforcement-mode', {
        method: 'PUT',
        body: { mode },
        idempotencyOp: 'enforcement_mode',
      });
      if (status && res?.limit_enforcement) {
        status.limit_enforcement = res.limit_enforcement;
      }
      render();
      toast(`Limit mode updated: ${res?.limit_enforcement?.configured_mode || mode}`);
    } catch (e) {
      toast(e.message, true);
    } finally {
      $('saveEnforcementModeBtn').disabled = !csrfToken;
    }
  });

  const originBase = `${window.location.origin}${BASE}`;
  const curlCmd = `curl -sS -H "Authorization: Bearer $HOTSPOT_TOKEN" "${originBase}/clients"`;
  $('sideHost').textContent = window.location.host || 'Same origin';
  $('baseUrlText').textContent = originBase;
  $('curlText').textContent = curlCmd;
  $('browserLabelInput').value = suggestBrowserLabel();

  const todayStr = new Date().toISOString().slice(0, 10);
  const thirtyAgoStr = new Date(Date.now() - 29 * 86400000).toISOString().slice(0, 10);
  $('reportFromInput').value = thirtyAgoStr;
  $('reportToInput').value = todayStr;
  reportCustomFrom = thirtyAgoStr;
  reportCustomTo = todayStr;

  $('copyCurl').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(curlCmd);
      toast('cURL command copied.');
    } catch {
      toast('Could not copy automatically.', true);
    }
  });

  setInterval(() => {
    if ($('autoRefresh').checked && !document.hidden && csrfToken) {
      refresh();
    }
  }, 10000);

  // Local 1-second uptime display ticker (zero network requests, paused when hidden or off Server view)
  setInterval(() => {
    if (!document.hidden && currentRoute.view === 'server') {
      updateUptimeTicks();
    }
  }, 1000);

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && currentRoute.view === 'server') {
      updateUptimeTicks();
    }
  });

  if (typeof globalThis !== 'undefined' && globalThis.__GHM_ENABLE_TEST_EXPORTS__) {
    globalThis.__GHM_TEST__ = {
      normClient,
      presentClientState,
      moreMenuHtml,
      renderHomeClientRow,
      normalizeEnforcementActive,
      formatDurationMs,
      fmtBytesPair,
      fmtRate,
    };
  }

  if (!window.location.hash) {
    window.history.replaceState(null, '', '#home');
  }
  applyRoute(parseHashRoute(window.location.hash), { updateHash: false });
  render();
  refresh();
})();
