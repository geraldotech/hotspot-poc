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

  let currentRoute = { view: 'home', mac: null };
  let activePairing = null; // { pairId, pairSecret, verificationCode, expiresAtMs }
  let pairingPollTimer = null;

  let reportRangeMode = '30'; // '7' | '30' | 'custom'
  let reportClientMac = ''; // empty = fleet summary
  let reportCustomFrom = '';
  let reportCustomTo = '';
  let reportData = null;
  let detailReportData = null;
  let detailRangeMode = '30';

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
    return 'Ilimitado';
  };

  const niceUp = (s) =>
    ({ CELLULAR: '4G / 5G', WIFI_SHARING: 'Wi-Fi Sharing', WIFI: 'Wi-Fi', MOBILE: '4G / 5G' }[s] ||
    display(s));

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
      : 'Navegador';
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
      badge.textContent = 'Sessão aprovada';
      badge.className = 'chip';
    } else if (mode === 'warn') {
      badge.textContent = 'Aguardando aprovação';
      badge.className = 'chip warn';
    } else {
      badge.textContent = 'Não autenticado';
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
          json?.error?.message || json?.message || json?.error || raw.slice(0, 150) || r.statusText;
        const e = new Error(`HTTP ${r.status}: ${typeof errMsg === 'string' ? errMsg : JSON.stringify(errMsg)}`);
        e.httpStatus = r.status;
        e.apiCode = code;
        e.retryAfter = Number(r.headers.get('Retry-After') || 0);
        throw e;
      }
      return json ?? { raw };
    } catch (err) {
      if (err.name === 'AbortError') {
        throw new Error('Tempo limite excedido ao comunicar com o servidor de Galaxy Hotspot Manager.');
      }
      if (err instanceof TypeError) {
        throw new Error('Não foi possível acessar o servidor de Galaxy Hotspot Manager. Verifique se o hotspot e o servidor REST estão ativos.');
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function normClient(c) {
    const mac = c.mac ?? c.mac_address ?? '';
    const customName = c.custom_name ?? null;
    const detectedName = c.detected_name ?? null;
    const displayName = c.device_name ?? customName ?? detectedName ?? c.name ?? c.hostname ?? 'Dispositivo';
    return {
      mac,
      name: displayName,
      customName,
      detectedName,
      ip: c.ip_address ?? c.ip ?? '',
      connected: c.wifi_associated ?? c.connected ?? true,
      desiredState: c.desired_state ?? (c.paused ? 'PAUSED' : 'ACTIVE'),
      operationalStatus: String(c.operational_status ?? '').toUpperCase(),
      operationalLabel: c.operational_label ?? '',
      observedNativeState: c.observed_native_state ?? '',
      enforcement: c.enforcement_status ?? c.enforcement ?? 'NOT_REQUESTED',
      connectivityVerified: c.connectivity_verified ?? 'UNKNOWN',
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
      raw: c,
    };
  }

  function fmtStatus(c) {
    switch (c.operationalStatus) {
      case 'PAUSED':
        return ['Pausado', 'off'];
      case 'APPLYING_PAUSE':
        return ['Aplicando pausa', 'warn'];
      case 'APPLYING_RESUME':
        return ['Aplicando retomada', 'warn'];
      case 'FAILED':
        return ['Falha', 'off'];
      case 'ACTIVE':
        return ['Ativo', ''];
      case 'UNKNOWN':
        return ['Desconhecido', 'warn'];
      default:
        break;
    }
    const enf = String(c.enforcement || '').toUpperCase();
    if (enf === 'VERIFIED_PAUSED') return ['Pausado', 'off'];
    if (enf === 'APPLIED_UNVERIFIED') {
      return c.desiredState === 'PAUSED' ? ['Aplicando pausa', 'warn'] : ['Aplicando retomada', 'warn'];
    }
    if (enf === 'FAILED' || enf === 'UNSUPPORTED' || enf === 'NOT_ENFORCED') return ['Falha', 'off'];
    if (!c.connected) return ['Wi-Fi offline', 'off'];
    if (enf === 'VERIFIED_ACTIVE' || c.desiredState === 'ACTIVE') return ['Ativo', ''];
    return ['Desconhecido', 'warn'];
  }

  function clientHTML(c) {
    const [badgeText, badgeClass] = fmtStatus(c);
    const quotaText =
      c.quota == null
        ? 'Ilimitado'
        : c.bonusMb > 0
        ? `${esc(c.quota)} MB (+${esc(c.bonusMb)})`
        : `${esc(c.quota)} MB`;
    const detectedSubtitle =
      c.detectedName && c.detectedName.trim() !== '' && c.detectedName !== c.name
        ? `Detectado: ${c.detectedName}`
        : null;
    const subParts = [
      detectedSubtitle,
      `Desejado: ${c.desiredState || 'ACTIVE'}`,
      c.observedNativeState ? `Nativo: ${c.observedNativeState}` : null,
      c.isExpired ? 'Expirado' : null,
    ].filter(Boolean);
    const detailHash = `#clients/${encodeURIComponent(c.mac)}`;

    return `
      <article class="client">
        <div class="client-head">
          <div class="device-icon">${/desktop|dell|laptop|notebook|pc|windows/i.test(c.name) ? '▣' : '▯'}</div>
          <div class="client-info">
            <strong><button class="link-btn" data-jump="${esc(detailHash)}">${esc(c.name)}</button></strong>
            <small>${esc(display(c.ip))} · ${esc(display(c.mac))}</small>
          </div>
          <span class="chip ${badgeClass}">${esc(badgeText)}</span>
        </div>
        <div class="client-stats">
          <div>Consumo<b>${fmtBytes(c.usage)}</b></div>
          <div>Saldo<b>${c.remaining == null ? 'Ilimitado' : fmtBytes(c.remaining)}</b></div>
          <div>Quota<b>${quotaText}</b></div>
          <div>Tempo<b>${esc(fmtRemainingTime(c.timeSeconds, c.timeMinutesFallback))}</b></div>
        </div>
        <p class="client-sub">${esc(subParts.join(' · '))}</p>
        <div class="client-actions">
          <button class="button small danger" data-op="pause" data-mac="${esc(c.mac)}" ${!c.mac ? 'disabled' : ''}>Ⅱ Pausar</button>
          <button class="button small green" data-op="resume" data-mac="${esc(c.mac)}" ${!c.mac ? 'disabled' : ''}>▶ Retomar</button>
          <button class="button small" data-op="rename" data-mac="${esc(c.mac)}" ${!c.mac ? 'disabled' : ''}>✏ Renomear</button>
          <button class="button small" data-op="credits" data-mac="${esc(c.mac)}" ${!c.mac ? 'disabled' : ''}>＋ Créditos</button>
          <button class="button small" data-op="policy" data-mac="${esc(c.mac)}" ${!c.mac ? 'disabled' : ''}>⚙ Política</button>
          <button class="button small" data-jump="${esc(detailHash)}" ${!c.mac ? 'disabled' : ''}>◔ Detalhes</button>
        </div>
      </article>
    `;
  }

  function eventsHTML(e) {
    const list = Array.isArray(e?.events) ? e.events : Array.isArray(e) ? e : [];
    if (!list.length) {
      return '<div class="empty">Nenhum evento informado pela API.</div>';
    }
    return list
      .slice(0, 12)
      .map((v) => {
        const msg = v.message ?? v.description ?? 'Evento';
        const cat = v.category ? `[${v.category}] ` : '';
        const when = v.timestamp_ms
          ? new Date(Number(v.timestamp_ms)).toLocaleTimeString('pt-BR')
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
      lockoutNote.textContent = `Muitas tentativas incorretas. Tente novamente em ${retryAfter}s.`;
      lockoutNote.classList.remove('hidden');
    } else {
      lockoutNote.textContent = '';
      lockoutNote.classList.add('hidden');
    }

    $('serverMasterPasswordStatus').textContent = configured
      ? lockoutActive
        ? `Configurada (bloqueio temporário ativo: ${retryAfter}s)`
        : 'Configurada no app Android (PBKDF2-HMAC-SHA256)'
      : 'Não configurada (use a aba Server do aplicativo Android para definir)';
    $('serverMasterPasswordChip').textContent = configured ? 'Configurada' : 'Não configurada';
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
        `Sessão ${sessionInfo.session_id || ''} (${sessionInfo.browser_label || 'Navegador'}) · cookie HttpOnly + X-CSRF-Token ativo.`;
      $('sessionTtlChip').textContent = `Expira em ~${minsLeft} min`;
      $('sessionTtlChip').className = 'chip';
    } else {
      $('sessionDetailText').textContent = 'Nenhuma sessão aprovada ativa neste navegador.';
      $('sessionTtlChip').textContent = 'Não autenticado';
      $('sessionTtlChip').className = 'chip warn';
    }
  }

  function populateReportClientSelect() {
    const select = $('reportClientFilter');
    const previous = reportClientMac || '';
    const seen = new Set();
    const opts = ['<option value="">Todos os dispositivos</option>'];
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

  function render() {
    const activeClients = clients;
    const connectedCount =
      status?.clients_summary?.connected_count ??
      activeClients.filter((x) => x.connected !== false).length;

    if (status?.app_version) {
      updateVersionLabels(status.app_version);
    }

    $('metricClients').textContent = status ? String(connectedCount) : '—';
    $('metricUsage').textContent = status
      ? fmtBytes(status?.clients_summary?.total_consumed_bytes)
      : '—';
    $('metricUpstream').textContent = status ? niceUp(status?.upstream_mode) : '—';

    const sh = status?.shizuku?.user_service_bound ?? status?.shizuku?.binder_alive;
    $('metricShizuku').textContent = sh === true ? 'Ativo' : sh === false ? 'Inativo' : '—';

    const hotspotRunning = status?.hotspot_state === 'RUNNING';
    $('heroTitle').textContent = !csrfToken
      ? 'Autorização pendente neste navegador'
      : hotspotRunning
      ? 'Hotspot Samsung ativo'
      : status
      ? 'Hotspot Samsung desligado'
      : 'Conectando ao Galaxy Hotspot Manager';

    $('heroSub').textContent = status
      ? `Origem: ${window.location.host} (${status.rest_server?.bind_mode || status.hotspot_interface || 'swlan0'}) · ${connectedCount} cliente(s) conectado(s)`
      : 'Authorize this browser in Galaxy Hotspot Manager.';

    const srv = status?.rest_server;
    if (srv) {
      const boundPort = srv.bound_port ?? srv.port ?? '—';
      const ipv6Note = srv.ipv6_disabled ? 'IPv4-only · IPv6 desativado' : 'Dual-stack';
      $('bindModeValue').textContent = `${srv.bind_mode || '—'} · ${ipv6Note}${srv.restart_required ? ' (Reinício pendente)' : ''}`;
      $('effectiveBindValue').textContent = srv.bound_ip ? `${srv.bound_ip}:${boundPort}` : '—';
      $('activeListenersValue').textContent =
        Array.isArray(srv.active_listeners) && srv.active_listeners.length
          ? srv.active_listeners.join(' | ')
          : '—';
      const urls = [];
      if (srv.access_urls?.hotspot) urls.push(`Hotspot: ${srv.access_urls.hotspot}`);
      if (srv.access_urls?.tailscale) urls.push(`Tailscale: ${srv.access_urls.tailscale}`);
      if (srv.access_urls?.localhost) urls.push(`Localhost: ${srv.access_urls.localhost}`);
      $('accessUrlsValue').textContent = urls.length ? urls.join(' · ') : (srv.dashboard_url || '—');
      $('tailscaleStatusNoteValue').textContent =
        `Tailscale / VPN: ${srv.tailscale_status_note || 'Não detectado.'}`;
    } else {
      $('bindModeValue').textContent = 'Aguardando sessão aprovada...';
      $('effectiveBindValue').textContent = '—';
      $('activeListenersValue').textContent = '—';
      $('accessUrlsValue').textContent = '—';
      $('tailscaleStatusNoteValue').textContent = 'Tailscale / VPN: —';
    }

    $('homeClients').innerHTML = activeClients.length
      ? activeClients.slice(0, 4).map(clientHTML).join('')
      : '<div class="panel empty">Nenhum cliente conectado ou aguardando sessão aprovada.</div>';

    $('allClients').innerHTML = activeClients.length
      ? activeClients.map(clientHTML).join('')
      : '<div class="panel empty">Nenhum cliente conectado ou aguardando sessão aprovada.</div>';

    populateReportClientSelect();

    if (currentRoute.view === 'clientDetail') {
      renderClientDetailView();
    }
    if (currentRoute.view === 'about') {
      renderAboutView();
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
    const barW = Math.max(4, Math.min(26, step * 0.68));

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
        const tip = `${pt.date}: Total ${fmtBytes(total)} (Celular ${fmtBytes(cell)}, Wi-Fi Sharing ${fmtBytes(wifi)})`;

        let label = '';
        if (idx === 0 || idx === count - 1 || (count <= 10) || idx % Math.ceil(count / 6) === 0) {
          const shortDate = String(pt.date || '').slice(5);
          label = `<text x="${(idx * step + step / 2).toFixed(1)}" y="${height - 6}" text-anchor="middle" fill="#91a0b6" font-size="10">${esc(shortDate)}</text>`;
        }

        return `
          <g>
            <title>${esc(tip)}</title>
            <rect x="${x}" y="${height - padBottom - usableH}" width="${barW.toFixed(1)}" height="${usableH}" fill="#1a293f" rx="3" opacity="0.35"/>
            ${otherH > 0.5 ? `<rect x="${x}" y="${yOther.toFixed(1)}" width="${barW.toFixed(1)}" height="${otherH.toFixed(1)}" fill="#6d819d" rx="2"/>` : ''}
            ${cellH > 0.5 ? `<rect x="${x}" y="${yCell.toFixed(1)}" width="${barW.toFixed(1)}" height="${cellH.toFixed(1)}" fill="#57dbbd" rx="2"/>` : ''}
            ${wifiH > 0.5 ? `<rect x="${x}" y="${yWifi.toFixed(1)}" width="${barW.toFixed(1)}" height="${wifiH.toFixed(1)}" fill="#81b5fc" rx="2"/>` : ''}
            ${label}
          </g>
        `;
      })
      .join('');

    return `
      <div class="chart-legend">
        <span class="legend-item"><i class="legend-swatch swatch-cell"></i> Dados móveis</span>
        <span class="legend-item"><i class="legend-swatch swatch-wifi"></i> Wi-Fi Sharing</span>
      </div>
      <svg class="usage-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Gráfico diário de consumo">
        ${bars}
      </svg>
    `;
  }

  function renderReportsView() {
    const container = $('reportsBody');
    if (!csrfToken) {
      container.innerHTML = '<div class="panel empty">Autorize este navegador para consultar os relatórios de consumo.</div>';
      return;
    }
    if (!reportData) {
      container.innerHTML = '<div class="panel empty">Carregando relatórios...</div>';
      return;
    }

    const r = reportData;
    const isSingleClient = Boolean(reportClientMac);
    const hasData = Boolean(r.has_recorded_data);
    const headerNote = isSingleClient
      ? `Cliente: ${esc(r.device_name || r.mac)} (${esc(r.mac)}) · Janela: ${esc(r.from)} até ${esc(r.to)}`
      : `Todos os dispositivos · Janela: ${esc(r.from)} até ${esc(r.to)}`;

    const kpis = `
      <div class="metrics metrics-3">
        <div class="panel metric">
          <div class="label">Total no período</div>
          <div class="value">${fmtBytes(r.total_bytes || 0)}</div>
          <div class="hint">${headerNote}</div>
        </div>
        <div class="panel metric">
          <div class="label">Dados móveis</div>
          <div class="value">${fmtBytes(r.cellular_bytes || 0)}</div>
          <div class="hint">Tráfego sob upstream celular</div>
        </div>
        <div class="panel metric">
          <div class="label">Wi-Fi Sharing</div>
          <div class="value">${fmtBytes(r.wifi_sharing_bytes || 0)}</div>
          <div class="hint">Tráfego sob upstream Wi-Fi</div>
        </div>
      </div>
    `;

    if (!hasData) {
      container.innerHTML =
        kpis +
        '<div class="panel empty"><strong>No recorded data</strong><br>Nenhum consumo persistido neste intervalo ainda.</div>';
      return;
    }

    const chartPanel = `
      <div class="panel chart-panel">
        <div class="section-head">
          <div>
            <h2>Consumo diário (${esc(r.days)} dias)</h2>
            <p>${esc(r.from)} — ${esc(r.to)}</p>
          </div>
          ${
            isSingleClient
              ? `<div class="row">
                  <button class="button small" data-export="csv" data-mac="${esc(r.mac)}">⬇ Exportar CSV</button>
                  <button class="button small" data-export="json" data-mac="${esc(r.mac)}">⬇ Exportar JSON</button>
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
              <h2>Consumo por dispositivo</h2>
              <p>Clique em um dispositivo para abrir detalhes, gráficos e exportação</p>
            </div>
          </div>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Dispositivo</th>
                  <th>MAC</th>
                  <th>Total</th>
                  <th>Dados Móveis</th>
                  <th>Wi-Fi Sharing</th>
                  <th>Exportação</th>
                </tr>
              </thead>
              <tbody>
                ${
                  rows.length
                    ? rows
                        .map(
                          (item) => `
                          <tr>
                            <td><button class="link-btn" data-jump="#clients/${esc(encodeURIComponent(item.mac))}">${esc(item.device_name || item.mac)}</button></td>
                            <td><code>${esc(item.mac)}</code></td>
                            <td><strong>${fmtBytes(item.total_bytes)}</strong></td>
                            <td>${fmtBytes(item.cellular_bytes)}</td>
                            <td>${fmtBytes(item.wifi_sharing_bytes)}</td>
                            <td>
                              <div class="row">
                                <button class="button small" data-export="csv" data-mac="${esc(item.mac)}">CSV</button>
                                <button class="button small" data-export="json" data-mac="${esc(item.mac)}">JSON</button>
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
          <h3>Registros diários (${nonZeroDays.length})</h3>
          <div class="data-table-wrap">
            <table class="data-table">
              <thead>
                <tr><th>Data</th><th>Total</th><th>Dados Móveis</th><th>Wi-Fi Sharing</th></tr>
              </thead>
              <tbody>
                ${
                  nonZeroDays.length
                    ? nonZeroDays
                        .map(
                          (d) => `<tr><td>${esc(d.date)}</td><td><strong>${fmtBytes(d.total_bytes)}</strong></td><td>${fmtBytes(d.cellular_bytes)}</td><td>${fmtBytes(d.wifi_sharing_bytes)}</td></tr>`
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
      if (notify) toast('Relatórios atualizados.');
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

  function renderClientDetailView() {
    const container = $('clientDetailContent');
    const mac = currentRoute.mac;
    if (!mac || !MAC_REGEX.test(mac)) {
      container.innerHTML = '<div class="panel empty">Endereço MAC inválido na rota. Retorne para a lista de dispositivos.</div>';
      return;
    }
    if (!csrfToken) {
      container.innerHTML = '<div class="panel empty">Autorize este navegador para visualizar os detalhes do dispositivo.</div>';
      return;
    }
    const c = clients.find((x) => x.mac.toLowerCase() === mac.toLowerCase());
    if (!c && !detailReportData) {
      container.innerHTML = '<div class="panel empty">Carregando dados do dispositivo...</div>';
      return;
    }

    const titleName = c?.name || detailReportData?.device_name || mac;
    const detected = c?.detectedName || null;
    const [badgeText, badgeClass] = c ? fmtStatus(c) : ['Histórico', 'warn'];

    const headerCard = `
      <div class="panel">
        <div class="client-head">
          <div class="device-icon">${/desktop|dell|laptop|notebook|pc|windows/i.test(titleName) ? '▣' : '▯'}</div>
          <div class="client-info">
            <strong>${esc(titleName)}</strong>
            <small>${esc(display(c?.ip))} · ${esc(mac)}${detected && detected !== titleName ? ` · Detectado: ${esc(detected)}` : ''}</small>
          </div>
          <span class="chip ${badgeClass}">${esc(badgeText)}</span>
        </div>
        ${
          c
            ? `<div class="client-stats">
                <div>Consumo no ciclo<b>${fmtBytes(c.usage)}</b></div>
                <div>Baseline<b>${c.baselineBytes == null ? '—' : fmtBytes(c.baselineBytes)}</b></div>
                <div>Saldo<b>${c.remaining == null ? 'Ilimitado' : fmtBytes(c.remaining)}</b></div>
                <div>Quota<b>${c.quota == null ? 'Ilimitado' : `${esc(c.quota)} MB`}</b></div>
                <div>Tempo<b>${esc(fmtRemainingTime(c.timeSeconds, c.timeMinutesFallback))}</b></div>
              </div>
              <p class="client-sub">Desejado: ${esc(c.desiredState)} · Nativo observado: ${esc(display(c.observedNativeState))} · Conectividade: ${esc(display(c.connectivityVerified))}</p>`
            : '<p class="note">Dispositivo ausente da lista ativa atual, exibindo histórico armazenado.</p>'
        }
        <div class="client-actions">
          <button class="button small danger" data-op="pause" data-mac="${esc(mac)}">Ⅱ Pausar</button>
          <button class="button small green" data-op="resume" data-mac="${esc(mac)}">▶ Retomar</button>
          <button class="button small" data-op="rename" data-mac="${esc(mac)}">✏ Renomear</button>
          <button class="button small" data-op="credits" data-mac="${esc(mac)}">＋ Créditos</button>
          <button class="button small" data-op="policy" data-mac="${esc(mac)}">⚙ Política base</button>
          <button class="button small" data-op="resetUsage" data-mac="${esc(mac)}">↺ Zerar baseline</button>
        </div>
      </div>
    `;

    let historyCard = '';
    if (!detailReportData) {
      historyCard = '<div class="panel empty mt-20">Carregando histórico de 30 dias...</div>';
    } else if (!detailReportData.has_recorded_data) {
      historyCard = `
        <div class="panel mt-20">
          <div class="section-head">
            <div>
              <h2>Histórico de consumo (${esc(detailReportData.days)} dias)</h2>
              <p>${esc(detailReportData.from)} — ${esc(detailReportData.to)}</p>
            </div>
            <div class="row">
              <button class="button small ${detailRangeMode === '7' ? 'primary' : ''}" data-detail-range="7">7 dias</button>
              <button class="button small ${detailRangeMode === '30' ? 'primary' : ''}" data-detail-range="30">30 dias</button>
            </div>
          </div>
          <div class="empty"><strong>No recorded data</strong><br>Nenhum tráfego ou evento persistido para este MAC no período.</div>
        </div>
      `;
    } else {
      const dr = detailReportData;
      const events = Array.isArray(dr.events) ? dr.events : [];
      historyCard = `
        <div class="panel mt-20">
          <div class="section-head">
            <div>
              <h2>Histórico de consumo (${esc(dr.days)} dias)</h2>
              <p>${esc(dr.from)} — ${esc(dr.to)}</p>
            </div>
            <div class="row">
              <button class="button small ${detailRangeMode === '7' ? 'primary' : ''}" data-detail-range="7">7 dias</button>
              <button class="button small ${detailRangeMode === '30' ? 'primary' : ''}" data-detail-range="30">30 dias</button>
              <button class="button small" data-export="csv" data-mac="${esc(mac)}">⬇ CSV</button>
              <button class="button small" data-export="json" data-mac="${esc(mac)}">⬇ JSON</button>
            </div>
          </div>
          <div class="metrics metrics-3">
            <div class="panel metric">
              <div class="label">Total</div>
              <div class="value">${fmtBytes(dr.total_bytes)}</div>
            </div>
            <div class="panel metric">
              <div class="label">Dados móveis</div>
              <div class="value">${fmtBytes(dr.cellular_bytes)}</div>
            </div>
            <div class="panel metric">
              <div class="label">Wi-Fi Sharing</div>
              <div class="value">${fmtBytes(dr.wifi_sharing_bytes)}</div>
            </div>
          </div>
          ${buildDailyChartSvg(dr.daily)}
          <div class="divider"></div>
          <h3>Eventos do ciclo de vida (${events.length})</h3>
          <div class="events">
            ${
              events.length
                ? events
                    .slice(0, 20)
                    .map(
                      (ev) => `<div class="event"><i class="event-dot"></i><div><strong>${esc(ev.event_type)}${ev.delta_bytes != null ? ` (${fmtBytes(ev.delta_bytes)})` : ''}</strong><span>${esc(new Date(Number(ev.timestamp_ms)).toLocaleString('pt-BR'))} · ${esc(ev.upstream_mode)} ${ev.note ? `· ${esc(ev.note)}` : ''}</span></div></div>`
                    )
                    .join('')
                : '<div class="empty">Sem eventos registrados no período.</div>'
            }
          </div>
        </div>
      `;
    }

    container.innerHTML = headerCard + historyCard;
  }

  async function loadClientDetail(mac, { notify = false } = {}) {
    if (!csrfToken || !mac || !MAC_REGEX.test(mac)) {
      detailReportData = null;
      renderClientDetailView();
      return;
    }
    try {
      detailReportData = await api(
        `/reports/clients/${encodeURIComponent(mac)}?days=${detailRangeMode === '7' ? 7 : 30}`
      );
      renderClientDetailView();
      if (notify) toast('Detalhes do dispositivo atualizados.');
    } catch (e) {
      detailReportData = null;
      $('clientDetailContent').innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
      if (notify) toast(e.message, true);
    }
  }

  function renderAboutView() {
    const container = $('aboutContent');
    if (!csrfToken) {
      container.innerHTML = '<div class="panel empty">Autorize este navegador para carregar os detalhes de versão via /api/v1/about.</div>';
      return;
    }
    if (!aboutInfo) {
      container.innerHTML = '<div class="panel empty">Carregando informações do aplicativo...</div>';
      return;
    }
    const a = aboutInfo;
    const notices = Array.isArray(a.open_source_notices) ? a.open_source_notices : [];
    container.innerHTML = `
      <div class="panel setting-card">
        <div class="setting-row">
          <div>
            <strong>${esc(a.app_name || 'Galaxy Hotspot Manager')}</strong>
            <small>Versão v${esc(a.version_name)} (build ${esc(a.version_code)} · ${esc(a.build_type)})</small>
          </div>
          <span class="chip">v${esc(a.version_name)}</span>
        </div>
        <div class="setting-row">
          <div>
            <strong>Pacote &amp; API REST</strong>
            <small>${esc(a.application_id)} · API ${esc(a.api_version)}</small>
          </div>
        </div>
        <div class="setting-row">
          <div>
            <strong>Sistema Android</strong>
            <small>Android ${esc(a.android_release)} (SDK ${esc(a.android_sdk)} · minSdk ${esc(a.min_sdk)} / targetSdk ${esc(a.target_sdk)})</small>
          </div>
        </div>
        <div class="setting-row">
          <div>
            <strong>Bridge Shizuku</strong>
            <small>${esc(a.shizuku_version_note || a.shizuku_status)}</small>
          </div>
          <span class="chip">${esc(a.shizuku_status || '—')}</span>
        </div>
        <div class="divider"></div>
        <h3>Licenças &amp; Bibliotecas Open-Source</h3>
        ${notices
          .map(
            (n) => `
            <div class="setting-row">
              <div>
                <strong>${esc(n.name)}</strong>
                <small>${esc(n.purpose)}</small>
              </div>
              <span class="chip">${esc(n.license)}</span>
            </div>`
          )
          .join('')}
      </div>
    `;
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
      if (notify) toast('Informações de versão atualizadas.');
    } catch (e) {
      $('aboutContent').innerHTML = `<div class="panel empty">${esc(e.message)}</div>`;
      if (notify) toast(e.message, true);
    }
  }

  async function downloadReportExport(mac, format) {
    if (!csrfToken) return toast('Sessão não autenticada.', true);
    const q = buildRangeQuery(reportRangeMode, reportCustomFrom, reportCustomTo);
    const url = `${BASE}/reports/clients/${encodeURIComponent(mac)}/export?format=${encodeURIComponent(format)}&${q}`;
    try {
      const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
      if (!r.ok) {
        throw new Error(`Falha ao exportar relatório (HTTP ${r.status}).`);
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
      toast(`Exportação ${format.toUpperCase()} iniciada.`);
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
      $('pairingStatusChip').textContent = 'Código gerado';
      $('pairingStatusChip').className = 'chip warn';
    } else {
      $('pairRequestForm').classList.remove('hidden');
      $('pairPendingBox').classList.add('hidden');
      $('pairingStatusChip').textContent = 'Não autenticado';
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
    setStatusIndicator('warn', 'Aprovação necessária', 'Aguardando autorização');
    $('connectionDetail').textContent =
      reasonMsg || 'Authorize this browser in Galaxy Hotspot Manager.';
    $('homeEvents').innerHTML = '<div class="empty">Aguardando aprovação da sessão.</div>';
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
      if (notify) toast('Nenhuma sessão aprovada ativa. Autorize este navegador.', true);
      return false;
    } catch (e) {
      setStatusIndicator('off', 'Servidor indisponível', 'Sem resposta');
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
    $('refreshBtn').disabled = true;
    try {
      const [st, cl, ev] = await Promise.allSettled([
        api('/status'),
        api('/clients'),
        api('/events'),
      ]);

      const unauthErr = [st, cl, ev].find(
        (res) => res.status === 'rejected' && res.reason?.httpStatus === 401
      );
      if (unauthErr) {
        resetToUnauthenticated('Sessão expirada ou revogada em Galaxy Hotspot Manager. Autorize novamente.');
        if (notify) toast('Sessão revogada ou expirada.', true);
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
        warnings.length ? 'Conexão parcial' : 'Conectado',
        `Sessão ${sessionInfo?.browser_label || 'aprovada'}`
      );
      $('connectionDetail').textContent = warnings.length
        ? warnings.join(' | ')
        : 'Sessão automática autenticada. Dados atualizados.';
      $('homeEvents').innerHTML =
        ev.status === 'fulfilled'
          ? eventsHTML(ev.value)
          : '<div class="empty">Eventos indisponíveis na API.</div>';

      updateSessionUi();
      render();
      if (currentRoute.view === 'reports') {
        await loadReports();
      } else if (currentRoute.view === 'clientDetail' && currentRoute.mac) {
        await loadClientDetail(currentRoute.mac);
      } else if (currentRoute.view === 'about') {
        await loadAbout();
      }
      if (notify) {
        toast(warnings.length ? warnings.join(' | ') : 'Dados atualizados.', warnings.length > 0);
      }
    } catch (e) {
      setStatusIndicator('off', 'Erro de conexão', 'Falha na consulta');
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
      setStatusIndicator('warn', 'Aguardando aprovação', `Código ${res.verification_code}`);
      $('pairTimerText').textContent =
        `Confirme o código ${res.verification_code} no aplicativo (expira em ~3 min)...`;
      toast('Pedido enviado! Confirme o código no aplicativo Galaxy Hotspot Manager.');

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
      toast('Digite a senha mestre configurada no aplicativo.', true);
      return;
    }
    $('masterPasswordLoginBtn').disabled = true;
    try {
      const label = $('browserLabelInput').value.trim() || suggestBrowserLabel();
      const res = await api('/auth/password', {
        method: 'POST',
        body: {
          password: passwordValue,
          browser_label: label,
        },
      });
      inputEl.value = '';
      if (res.authenticated && res.csrf_token) {
        clearPairingPoll();
        activePairing = null;
        csrfToken = res.csrf_token;
        sessionInfo = res;
        showPairingStep(null);
        updateSessionUi();
        toast('Autenticação por senha mestre concluída.');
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
        body: {
          pair_id: activePairing.pairId,
          pair_secret: activePairing.pairSecret,
        },
      });
      if (res.status === 'APPROVED' && res.authenticated && res.csrf_token) {
        clearPairingPoll();
        activePairing = null;
        csrfToken = res.csrf_token;
        sessionInfo = res;
        showPairingStep(null);
        updateSessionUi();
        toast('Navegador aprovado! Sessão iniciada automaticamente.');
        await refresh();
      } else if (res.status === 'PENDING') {
        const rem = Number(res.remaining_seconds) || 0;
        $('pairTimerText').textContent =
          `Aguardando aprovação no aplicativo (${rem}s restantes)...`;
      }
    } catch (e) {
      if (e.httpStatus === 403 || e.httpStatus === 404 || e.httpStatus === 410) {
        clearPairingPoll();
        activePairing = null;
        showPairingStep(null);
        setStatusIndicator('off', 'Pareamento recusado/expirado', 'Solicite novamente');
        toast(e.message, true);
      }
    }
  }

  async function logoutSession() {
    $('logoutBtn').disabled = true;
    try {
      await api('/auth/logout', { method: 'POST', body: {} });
      await checkSession({ notify: false });
      toast('Sessão encerrada com sucesso.');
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
    modalAction = null;
  }

  function modalOpen(op, mac) {
    const c = clients.find((x) => x.mac.toLowerCase() === mac.toLowerCase());
    if (!c) return toast('Cliente não encontrado no estado atual.', true);
    modalAction = { op, mac };
    $('modalExtra').innerHTML = '';
    $('confirmModal').classList.remove('hidden');

    if (op === 'resetUsage') {
      modalAction = { op: 'resetUsage', mac };
      $('modalTitle').textContent = 'Zerar baseline de consumo';
      $('modalDesc').textContent =
        `${c.name} · ${mac}. O contador do ciclo atual será reiniciado em 0 MB (sem apagar os relatórios de 30 dias).`;
      $('modalFields').innerHTML = '';
      $('overlay').classList.add('show');
      return;
    }

    $('modalTitle').textContent = {
      pause: 'Pausar compartilhamento',
      resume: 'Retomar compartilhamento',
      rename: 'Renomear dispositivo (apelido local)',
      credits: 'Adicionar créditos',
      policy: 'Definir política base',
    }[op];

    $('modalDesc').textContent = `${c.name} · ${mac}. A alteração será aplicada via Galaxy Hotspot Manager.`;

    let fields = '';
    if (op === 'rename') {
      const detectedNote = c.detectedName
        ? `Nome original detectado: ${c.detectedName}. Deixe vazio para reverter ao nome detectado.`
        : 'Deixe vazio para remover o apelido personalizado.';
      fields =
        `<div class="field field-full"><label for="renameInput">Apelido de exibição</label>` +
        `<input id="renameInput" type="text" maxlength="64" value="${esc(c.customName || '')}" placeholder="Ex.: Notebook de Trabalho">` +
        `<div class="help">${esc(detectedNote)} O apelido local não altera o nome nativo nas Configurações da Samsung.</div></div>`;
    } else if (op === 'credits') {
      fields =
        '<div class="field"><label for="dataMb">Adicionar dados (MB)</label><input id="dataMb" type="number" min="0" max="1048576" step="1" value="250"></div>' +
        '<div class="field"><label for="minutes">Adicionar tempo (min)</label><input id="minutes" type="number" min="0" max="525600" step="1" value="0"></div>' +
        '<div class="field field-full"><div class="help">Créditos são somados à política base atual sem substituir os limites configurados.</div></div>';
    } else if (op === 'policy') {
      const qUnlimited = c.desiredQuotaMb == null;
      const tUnlimited = c.desiredTimeMin == null;
      const qVal = qUnlimited ? 0 : c.desiredQuotaMb;
      const tVal = tUnlimited ? 0 : c.desiredTimeMin;
      fields =
        `<div class="field"><label for="quotaMb">Quota base (MB, 0 = sem limite)</label>` +
        `<input id="quotaMb" type="number" min="0" max="1048576" step="1" value="${esc(qVal)}">` +
        `<label class="checkbox-row"><input id="unlimitedQuotaToggle" type="checkbox" ${qUnlimited ? 'checked' : ''}> Sem limite de dados</label></div>` +
        `<div class="field"><label for="policyMinutes">Tempo base (min, 0 = sem limite)</label>` +
        `<input id="policyMinutes" type="number" min="0" max="525600" step="1" value="${esc(tVal)}">` +
        `<label class="checkbox-row"><input id="unlimitedTimeToggle" type="checkbox" ${tUnlimited ? 'checked' : ''}> Sem limite de tempo</label></div>` +
        `<div class="field field-full"><label for="policyEnabled">Compartilhamento habilitado</label>` +
        `<select id="policyEnabled"><option value="true" ${c.desiredState === 'ACTIVE' ? 'selected' : ''}>Sim (Ativo)</option><option value="false" ${c.desiredState === 'PAUSED' ? 'selected' : ''}>Não (Pausado)</option></select>` +
        `<div class="help">Consumo no ciclo: ${esc(fmtBytes(c.usage))} · Baseline: ${esc(c.baselineBytes == null ? '—' : fmtBytes(c.baselineBytes))} · Saldo: ${esc(c.remaining == null ? 'Ilimitado' : fmtBytes(c.remaining))}. Reduzir a quota abaixo do consumo atual pausa imediatamente.</div></div>`;
      $('modalExtra').innerHTML =
        `<button class="button small" type="button" id="modalResetUsageBtn">↺ Zerar baseline</button>` +
        `<button class="button small danger" type="button" id="modalResetPolicyBtn">Limpar política</button>`;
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
      qInput.addEventListener('input', () => {
        qToggle.checked = Number(qInput.value) === 0;
      });
      tToggle.addEventListener('change', () => {
        if (tToggle.checked) tInput.value = '0';
        else if (Number(tInput.value) === 0) tInput.value = '60';
      });
      tInput.addEventListener('input', () => {
        tToggle.checked = Number(tInput.value) === 0;
      });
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
      toast(`Concluído: ${result.enforcement_status || result.desired_state || 'ok'}`);
      await refresh();
    } catch (e) {
      toast(e.message, true);
    }
  }

  function uint(id) {
    const raw = $(id).value.trim();
    const n = Number(raw);
    if (!raw || !Number.isSafeInteger(n) || n < 0) {
      throw new Error('Informe um número inteiro válido.');
    }
    return n;
  }

  async function perform() {
    if (!modalAction) return;
    const { op, mac } = modalAction;
    let path = `/clients/${encodeURIComponent(mac)}`;
    let method = 'POST';
    let body;

    try {
      if (op === 'pause' || op === 'resume') {
        path += `/${op}`;
        body = { reason: `web_${op}` };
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
        if (data === 0 && mins === 0) throw new Error('Informe ao menos um crédito positivo.');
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
      const verdict = result.enforcement_status || result.desired_state || 'recebido';
      toast(`Atualizado: ${verdict}`);
      await refresh();
    } catch (e) {
      if (e.httpStatus === 401) {
        modalClose();
        await checkSession({ notify: false });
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
    if (clean === 'settings') return { view: 'settings', mac: null };
    if (clean === 'about') return { view: 'about', mac: null };
    return { view: 'home', mac: null };
  }

  function canonicalHashFor(route) {
    if (route.view === 'clientDetail' && route.mac) {
      return `#clients/${encodeURIComponent(route.mac)}`;
    }
    return `#${route.view === 'clientDetail' ? 'clients' : route.view}`;
  }

  function applyRoute(route, { updateHash = false } = {}) {
    currentRoute = route;
    const navView = route.view === 'clientDetail' ? 'clients' : route.view;

    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === route.view));
    document.querySelectorAll('.nav button').forEach((b) =>
      b.classList.toggle('active', b.dataset.view === navView)
    );

    $('pageTitle').textContent = {
      home: 'Visão geral',
      clients: 'Dispositivos',
      clientDetail: 'Detalhes do dispositivo',
      reports: 'Relatórios',
      server: 'Servidor & Sessão',
      settings: 'Ajustes',
      about: 'Sobre',
    }[route.view] || 'Visão geral';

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
      renderClientDetailView();
      loadClientDetail(route.mac);
    } else if (route.view === 'about') {
      loadAbout();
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

  document.addEventListener('click', (e) => {
    const navBtn = e.target.closest('[data-route]');
    if (navBtn) {
      navigateTo(navBtn.dataset.route);
      return;
    }
    const jump = e.target.closest('[data-jump]');
    if (jump) {
      navigateTo(jump.dataset.jump);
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
      modalOpen(op.dataset.op, op.dataset.mac);
    }
  });

  $('cancelModal').addEventListener('click', modalClose);
  $('overlay').addEventListener('click', (e) => {
    if (e.target === $('overlay')) modalClose();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') modalClose();
  });
  $('confirmModal').addEventListener('click', perform);

  $('refreshBtn').addEventListener('click', () => refresh({ notify: true }));
  $('clientsRefresh').addEventListener('click', () => refresh({ notify: true }));
  $('reportsRefreshBtn').addEventListener('click', () => loadReports({ notify: true }));
  $('aboutRefreshBtn').addEventListener('click', () => loadAbout({ notify: true }));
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
      toast('Selecione as datas inicial e final.', true);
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
    setStatusIndicator('warn', 'Aprovação necessária', 'Pedido cancelado');
  });
  $('recheckSessionBtn').addEventListener('click', () => refresh({ notify: true }));
  $('logoutBtn').addEventListener('click', logoutSession);

  const originBase = `${window.location.origin}${BASE}`;
  const curlCmd = `curl -sS -H "Authorization: Bearer $HOTSPOT_TOKEN" "${originBase}/clients"`;
  $('sideHost').textContent = window.location.host || 'Mesma origem';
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
      toast('Comando cURL copiado.');
    } catch {
      toast('Não foi possível copiar automaticamente neste navegador.', true);
    }
  });

  setInterval(() => {
    if ($('autoRefresh').checked && !document.hidden && csrfToken) {
      refresh();
    }
  }, 10000);

  if (!window.location.hash) {
    window.history.replaceState(null, '', '#home');
  }
  applyRoute(parseHashRoute(window.location.hash), { updateHash: false });
  render();
  refresh();
})();
