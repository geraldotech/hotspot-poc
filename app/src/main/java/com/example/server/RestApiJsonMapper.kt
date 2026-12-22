package com.example.server

import com.example.BuildConfig
import com.example.model.AssociationState
import com.example.model.ClientPolicyRecord
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementResolution
import com.example.model.NativeEnforcementState
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.PolicyStageStatus
import com.example.model.SharingAuthState
import com.example.model.TestClient
import com.example.policy.PolicyMutationResult
import com.example.policy.ScheduleMutationResult
import com.example.schedule.ClientScheduleSummary
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.ScheduleTransition
import com.example.schedule.ScheduleWindow
import org.json.JSONArray
import org.json.JSONObject

/**
 * Shared JSON serializers for REST API v1 responses (`/api/v1/status`, `/api/v1/clients`,
 * `/api/v1/clients/{mac}/usage|policy`, `/api/v1/settings/enforcement-mode`, and policy mutations).
 */
internal object RestApiJsonMapper {

  fun limitEnforcementToJson(res: LimitEnforcementResolution): JSONObject =
    JSONObject()
      .put("configured_mode", res.configuredMode.wireName)
      .put("effective_data_mode", res.effectiveDataMode.wireName)
      .put("effective_time_mode", res.effectiveTimeMode.wireName)
      .put("reason", res.modeSelectionReason)
      .put("native_data_limit_supported", res.nativeDataLimitSupported)
      .put("native_time_limit_supported", res.nativeTimeLimitSupported)
      .put("native_data_limit_verified", res.nativeDataLimitVerified)
      .put("native_time_limit_verified", res.nativeTimeLimitVerified)

  fun scheduleWindowToJson(w: ScheduleWindow): JSONObject =
    JSONObject()
      .put("id", w.id)
      .put("mac", w.mac)
      .put("enabled", w.enabled)
      .put("label", w.label)
      .put("start_time", w.startTime)
      .put("end_time", w.endTime)
      .put("full_day_24h", w.fullDay24h)
      .put("cross_midnight", ScheduleEvaluator.isCrossMidnight(w.startTime, w.endTime, w.fullDay24h))
      .put("days_of_week", JSONArray(w.daysOfWeek.sorted()))
      .put("timezone", w.timezoneId)
      .put("override_until_ms", w.overrideUntilMs ?: JSONObject.NULL)
      .put("override_reason", w.overrideReason ?: JSONObject.NULL)
      .put("created_at_ms", w.createdAtMs)
      .put("updated_at_ms", w.updatedAtMs)

  fun scheduleTransitionToJson(
    t: ScheduleTransition?,
    nowMs: Long = System.currentTimeMillis(),
  ): Any =
    if (t == null) {
      JSONObject.NULL
    } else {
      JSONObject()
        .put("at_ms", t.atMs)
        .put("action", t.action)
        .put("window_id", t.windowId)
        .put("window_label", t.windowLabel)
        .put("timezone", t.timezoneId)
        .put("display_label", ScheduleEvaluator.formatTransitionLabel(t, nowMs))
    }

  fun clientScheduleSummaryToJson(
    summary: ClientScheduleSummary,
    nowMs: Long = System.currentTimeMillis(),
  ): JSONObject =
    JSONObject()
      .put("mac", summary.mac)
      .put("total_count", summary.totalCount)
      .put("enabled_count", summary.enabledCount)
      .put("currently_paused_by_schedule", summary.currentlyPausedBySchedule)
      .put("active_window_ids", JSONArray(summary.activeWindowIds))
      .put("active_labels", JSONArray(summary.activeLabels))
      .put("override_until_ms", summary.overrideUntilMs ?: JSONObject.NULL)
      .put("next_transition", scheduleTransitionToJson(summary.nextTransition, nowMs))
      .put("last_execution_at_ms", summary.lastExecutionAtMs ?: JSONObject.NULL)
      .put("last_execution_outcome", summary.lastExecutionOutcome ?: JSONObject.NULL)
      .put("timezone", summary.timezoneId)
      .put("precision_mode", summary.precisionMode.wireName)

  fun buildClientSchedulesJson(
    mac: String,
    summary: ClientScheduleSummary,
    windows: List<ScheduleWindow>,
    requestId: String,
    nowMs: Long,
  ): String =
    JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("mac", mac)
      .put("summary", clientScheduleSummaryToJson(summary, nowMs))
      .put("warnings", JSONArray(ScheduleEvaluator.detectOverlappingWindows(windows)))
      .put("schedules", JSONArray(windows.map(::scheduleWindowToJson)))
      .toString()

  fun scheduleMutationToJson(
    res: ScheduleMutationResult,
    windows: List<ScheduleWindow>,
    requestId: String,
    nowMs: Long,
  ): String =
    JSONObject()
      .put("ok", res.ok)
      .put("schedule_saved", res.scheduleSaved)
      .put("policy_action_failed", res.policyResult != null && !res.policyResult.ok)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("operation_id", res.operationId)
      .put("client_mac", res.clientMac)
      .put("summary", clientScheduleSummaryToJson(res.summary, nowMs))
      .put("warnings", JSONArray(ScheduleEvaluator.detectOverlappingWindows(windows)))
      .put("schedules", JSONArray(windows.map(::scheduleWindowToJson)))
      .apply {
        res.policyResult?.let { polRes ->
          put("policy_version", polRes.policyVersion)
          put("desired_state", polRes.desiredState.name)
          put("desired_access", if (polRes.desiredState == SharingAuthState.PAUSED) "PAUSE" else "ALLOW")
          put("pause_reasons", JSONArray(polRes.pauseReasons.map { it.wireName }))
          put("native_verification", polRes.nativeVerification)
          put("enforcement_status", polRes.enforcementVerdict.wireName)
          polRes.reasonNote?.let { put("reason", it) }
          polRes.client?.let { put("client", clientToJson(it, nowMs)) }
        }
        val errCode = res.errorCode ?: res.policyResult?.takeIf { !it.ok }?.errorCode
        val errMsg = res.errorMessage ?: res.policyResult?.takeIf { !it.ok }?.errorMessage
        if (errCode != null) {
          put(
            "error",
            JSONObject()
              .put("code", errCode)
              .put("message", errMsg ?: "Schedule update failed"),
          )
        }
      }
      .toString()

  fun mutationToJson(
    res: PolicyMutationResult,
    requestId: String,
    nowMs: Long,
  ): String {
    val desiredAccess = if (res.desiredState == SharingAuthState.PAUSED) "PAUSE" else "ALLOW"
    val nativeEnforcement =
      res.client?.nativeEnforcementState?.wireName
        ?: when (res.observedNativeState) {
          PauseObservedState.PAUSED_VERIFIED -> NativeEnforcementState.CONFIRMED_PAUSED.wireName
          PauseObservedState.SHARING_ACTIVE -> NativeEnforcementState.CONFIRMED_ACTIVE.wireName
          PauseObservedState.NATIVE_NOT_PAUSED,
          PauseObservedState.FAILED -> NativeEnforcementState.CALL_FAILED.wireName
          PauseObservedState.PERMISSION_DENIED -> NativeEnforcementState.UNSUPPORTED.wireName
          else -> NativeEnforcementState.UNVERIFIED.wireName
        }
    val payload =
      JSONObject()
        .put("ok", res.ok)
        .put("request_id", requestId)
        .put("timestamp_ms", nowMs)
        .put("operation_id", res.operationId)
        .put("idempotency_replayed", res.idempotencyReplayed)
        .put("client_mac", res.clientMac)
        .put("policy_version", res.policyVersion)
        .put("desired_state", res.desiredState.name)
        .put("desired_access", desiredAccess)
        .put("pause_reasons", JSONArray(res.pauseReasons.map { it.wireName }))
        .put("policy_saved", res.policySaved.name)
        .put("policy_saved_bool", res.policySaved == PolicyStageStatus.VERIFIED)
        .put(
          "invocation_result",
          JSONObject()
            .put("status", res.nativeApiCallStatus.wireName)
            .put("method", res.nativeMethodInvoked ?: JSONObject.NULL)
            .put("return_value", res.nativeReturnValue ?: JSONObject.NULL)
            .put("error", res.nativeError ?: JSONObject.NULL),
        )
        .put("observed_native_state", res.observedNativeState.wireName)
        .put("native_verification", res.nativeVerification)
        .put("native_enforcement", nativeEnforcement)
        .put("association", res.client?.associationState?.wireName ?: AssociationState.UNKNOWN.wireName)
        .put("operation_status", res.client?.pauseOperationStatus?.wireName ?: "UNKNOWN")
        .put("verification_timestamp", res.verificationTimestampMs ?: JSONObject.NULL)
        .put("next_retry", res.nextRetryAtMs ?: JSONObject.NULL)
        .put("next_retry_ms", res.nextRetryAtMs ?: JSONObject.NULL)
        .put("reason", res.reasonNote ?: res.errorMessage ?: JSONObject.NULL)
        .put("client_connectivity_verified", res.connectivityVerified.wireName)
        .put("enforcement_status", res.enforcementVerdict.wireName)
        .put(
          "next_schedule_transition",
          scheduleTransitionToJson(res.client?.nextScheduleTransition, nowMs),
        )
        .put(
          "latency_ms",
          JSONObject()
            .put("api_call", res.latencyMetrics.apiCallLatencyMs ?: JSONObject.NULL)
            .put("native_pause_observed", res.latencyMetrics.nativePauseDelayMs ?: JSONObject.NULL)
            .put("traffic_stall_observed", res.latencyMetrics.apiToTrafficStallMs ?: JSONObject.NULL),
        )
        .apply {
          if (res.errorCode != null) {
            put(
              "error",
              JSONObject()
                .put("code", res.errorCode)
                .put("message", res.errorMessage ?: "Operation failed"),
            )
          }
          res.client?.let { put("client", clientToJson(it, nowMs)) }
        }
    return payload.toString()
  }

  fun buildStatusJson(
    state: HotspotUiState,
    requestId: String,
    nowMs: Long,
    dashboardBundled: Boolean,
    masterPasswordConfigured: Boolean,
  ): String {
    val totalConsumed =
      state.clients.sumOf { c ->
        c.policyRecord?.trackedUsageBytes ?: c.totalBytes ?: 0L
      }
    val listenerOutcomesArr = JSONArray()
    state.restServer.listenerOutcomes.forEach { o ->
      listenerOutcomesArr.put(
        JSONObject()
          .put("interface", o.interfaceName)
          .put("ipv4_address", o.ipv4Address)
          .put("port", o.port)
          .put("bound", o.bound)
          .put("error", o.error ?: JSONObject.NULL)
      )
    }

    return JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("app_version", BuildConfig.VERSION_NAME)
      .put("master_password_configured", masterPasswordConfigured)
      .put("hotspot_state", state.hotspotState.name)
      .put("upstream_mode", state.upstreamMode.name)
      .put("hotspot_interface", state.restServer.hotspotInterfaceName ?: JSONObject.NULL)
      .put("hotspot_interface_ip", state.restServer.hotspotInterfaceIp ?: JSONObject.NULL)
      .put("auth_modes", JSONArray().put("browser_session_cookie").put("master_password").put("bearer_token"))
      .put("limit_enforcement", limitEnforcementToJson(state.limitEnforcement))
      .put(
        "shizuku",
        JSONObject()
          .put("status", state.shizukuStatus.name)
          .put("binder_alive", state.shizukuDiagnostics.binderAlive)
          .put("permission_granted", state.shizukuDiagnostics.permissionGranted)
          .put("user_service_bound", state.shizukuDiagnostics.userServiceState == com.example.model.UserServiceState.BOUND)
          .put("execution_uid", state.shizukuDiagnostics.userServiceUid ?: state.environment.executionUid)
          .put("attribution_package", state.shizukuDiagnostics.attributionPackage),
      )
      .put(
        "native_pause_capability",
        JSONObject()
          .put("verdict", state.pauseInvestigation.verdict.name)
          .put("callable", state.canInvokePauseSharing)
          .put("preferred_method", state.pauseInvestigation.preferredMethodLabel),
      )
      .put(
        "clients_summary",
        JSONObject()
          .put("connected_count", state.clients.count { it.isCurrentlyAssociated })
          .put("total_known_count", state.clients.size)
          .put("total_consumed_bytes", totalConsumed),
      )
      .put(
        "rest_server",
        JSONObject()
          .put("status", state.restServer.status.name)
          .put("port", state.restServer.port)
          .put("bound_port", state.restServer.boundPort ?: JSONObject.NULL)
          .put("bind_mode", state.restServer.bindMode.name)
          .put("selected_interface_addresses", JSONArray(state.restServer.selectedInterfaceAddresses))
          .put("bound_selected_interface_addresses", JSONArray(state.restServer.boundSelectedInterfaceAddresses))
          .put("listener_outcomes", listenerOutcomesArr)
          .put("session_persistence_mode", state.restServer.sessionPersistenceMode)
          .put("custom_bind_ip", state.restServer.customBindIp ?: JSONObject.NULL)
          .put("bound_interface", state.restServer.boundInterface ?: JSONObject.NULL)
          .put("bound_ip", state.restServer.boundIp ?: JSONObject.NULL)
          .put("ipv6_disabled", state.restServer.ipv6Disabled)
          .put("restart_required", state.restServer.restartRequired)
          .put("active_listeners", JSONArray(state.restServer.activeListeners))
          .put("reachable_url", state.restServer.reachableUrl ?: JSONObject.NULL)
          .put("dashboard_url", state.restServer.dashboardUrl ?: JSONObject.NULL)
          .put(
            "access_urls",
            JSONObject()
              .put("localhost", state.restServer.localhostAccessUrl ?: JSONObject.NULL)
              .put("hotspot", state.restServer.hotspotAccessUrl ?: JSONObject.NULL)
              .put("tailscale", state.restServer.tailscaleAccessUrl ?: JSONObject.NULL),
          )
          .put("tailscale_interface", state.restServer.tailscaleInterfaceName ?: JSONObject.NULL)
          .put("tailscale_ip", state.restServer.tailscaleIp ?: JSONObject.NULL)
          .put("tailscale_active_without_kernel_ip", state.restServer.tailscaleActiveWithoutKernelIp)
          .put("tailscale_status_note", state.restServer.tailscaleStatusNote)
          .put("dashboard_bundled", dashboardBundled)
          .put("cors_enabled", state.restServer.allowedCorsOrigins.isNotEmpty())
          .put("browser_sessions_count", state.restServer.activeBrowserSessions.size)
          .put("pending_pairings_count", state.restServer.pendingPairings.size)
          .put(
            "uptime_ms",
            state.restServer.startedAtElapsedMs?.let {
              val el = runCatching { android.os.SystemClock.elapsedRealtime() }.getOrNull()
              if (el != null) (el - it).coerceAtLeast(0L) else null
            } ?: state.restServer.startedAtMs?.let { (nowMs - it).coerceAtLeast(0L) } ?: 0L,
          )
          .put(
            "api_today",
            JSONObject()
              .put("day_key", state.restServer.apiDayStats.dayKey)
              .put("timezone", state.restServer.apiDayStats.timezoneId)
              .put("requests", state.restServer.apiDayStats.requestsToday)
              .put("errors_4xx", state.restServer.apiDayStats.errors4xxToday)
              .put("errors_5xx", state.restServer.apiDayStats.errors5xxToday)
              .put("partial_coverage", state.restServer.apiDayStats.partialCoverage),
          )
          .put("total_requests", state.restServer.totalRequests)
          .put("auth_failures", state.restServer.authFailures)
          .put("rate_limited_count", state.restServer.rateLimitedCount),
      )
      .put("hotspot_uptime_ms", state.hotspotUptimeMs ?: JSONObject.NULL)
      .put("hotspot_uptime_provenance", state.hotspotUptimeProvenance)
      .put("hotspot_uptime_stale", state.hotspotUptimeStale)
      .put("last_snapshot_at_ms", state.lastSnapshotAtMs ?: JSONObject.NULL)
      .put("last_snapshot_age_ms", state.lastSnapshotAtMs?.let { (nowMs - it).coerceAtLeast(0L) } ?: JSONObject.NULL)
      .put(
        "connectivity",
        JSONObject()
          .put("upstream_mode", state.upstreamMode.name)
          .put("upstream_label", state.upstreamMode.label)
          .put("last_upstream_change_from", state.lastUpstreamChangeFrom ?: JSONObject.NULL)
          .put("last_upstream_change_to", state.lastUpstreamChangeTo ?: JSONObject.NULL)
          .put("last_upstream_change_at_ms", state.lastUpstreamChangeAtMs ?: JSONObject.NULL)
          .put("downstream_interface", state.restServer.hotspotInterfaceName ?: JSONObject.NULL)
          .put("connected_clients", state.clients.count { it.isCurrentlyAssociated })
          .put("max_clients", state.softApConfig.maxClients ?: JSONObject.NULL)
          .put("band_summary", state.softApConfig.bandSummary)
          .put("tailscale_status", state.restServer.tailscaleStatusNote)
          .put("tailscale_ip", state.restServer.tailscaleIp ?: JSONObject.NULL)
          .put(
            "live_traffic",
            JSONObject()
              .put("rx_bytes_per_sec", state.liveTrafficRate.rxBytesPerSec ?: JSONObject.NULL)
              .put("tx_bytes_per_sec", state.liveTrafficRate.txBytesPerSec ?: JSONObject.NULL)
              .put("total_bytes_per_sec", state.liveTrafficRate.totalBytesPerSec ?: JSONObject.NULL)
              .put("direction_label", state.liveTrafficRate.directionLabel)
              .put("status", state.liveTrafficRate.status)
              .put("source", state.liveTrafficRate.source ?: JSONObject.NULL)
              .put("sample_window_ms", state.liveTrafficRate.sampleWindowMs ?: JSONObject.NULL)
              .put("note", state.liveTrafficRate.note),
          ),
      )
      .put("host_alerts", JSONArray(state.hostAlerts.map { it.toJson() }))
      .put("host_device", state.hostDevice.toJson())
      .put("dns_summary", DnsDomainRestHandler.dnsSettingsToJson(state.dnsDomain.dnsSettings))
      .put(
        "domain_summary",
        JSONObject()
          .put("global_blocking_enabled", state.dnsDomain.globalBlockingEnabled)
          .put("rule_count", state.dnsDomain.rules.size)
          .put("enabled_rule_count", state.dnsDomain.rules.count { it.enabled })
          .put("rule_generation_id", state.dnsDomain.ruleGenerationId)
          .put("enforcement_status", DnsDomainRestHandler.enforcementStatusToJson(state.dnsDomain.enforcementStatus)),
      )
      .put("schedule_precision", state.schedulePrecisionMode.wireName)
      .put("exact_alarm_granted", state.exactAlarmPermissionGranted)
      .put(
        "next_schedule_transition",
        scheduleTransitionToJson(
          state.clients.mapNotNull { it.nextScheduleTransition }.minByOrNull { it.atMs },
          nowMs,
        ),
      )
      .toString()
  }

  fun buildClientsListJson(
    state: HotspotUiState,
    requestId: String,
    nowMs: Long,
  ): String {
    val arr = JSONArray()
    state.clients.forEach { arr.put(clientToJson(it, nowMs)) }
    return JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("count", arr.length())
      .put("connected_count", state.clients.count { it.isCurrentlyAssociated })
      .put("clients", arr)
      .toString()
  }

  fun buildClientUsageJson(
    client: TestClient,
    pol: ClientPolicyRecord?,
    requestId: String,
    nowMs: Long,
  ): String {
    val consumed = pol?.trackedUsageBytes ?: client.totalBytes
    val remainingBytes = pol?.remainingQuotaBytes
    val remainingSec =
      pol?.expiresAtMs?.let { exp -> ((exp - nowMs) / 1000L).coerceAtLeast(0L) }
    val counterAvailable =
      (client.totalBytes != null && !client.telemetrySource.equals("Unavailable", ignoreCase = true)) ||
        pol?.trackedUsageBytes != null
    val counterSource =
      pol?.lastCounterSource
        ?: client.telemetrySource.takeIf { !it.equals("Unavailable", ignoreCase = true) }

    return JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("mac", client.associationMac)
      .put("device_name", client.label)
      .put("custom_name", client.customName ?: JSONObject.NULL)
      .put("detected_name", client.detectedName ?: JSONObject.NULL)
      .put("operational_status", client.operationalStatus.wireName)
      .put("operational_label", client.operationalStatus.label)
      .put("pause_reasons", JSONArray(resolvePauseReasonWireList(client, pol)))
      .put("counter_available", counterAvailable)
      .put("telemetry_unavailable", !counterAvailable)
      .put("telemetry_source", client.telemetrySource)
      .put("counter_source", counterSource ?: JSONObject.NULL)
      .put("discontinuity_count", pol?.discontinuityCount ?: 0)
      .put("consumed_bytes", consumed ?: JSONObject.NULL)
      .put("raw_tx_bytes", client.txBytes ?: JSONObject.NULL)
      .put("raw_rx_bytes", client.rxBytes ?: JSONObject.NULL)
      .put("raw_total_bytes", client.totalBytes ?: JSONObject.NULL)
      .put("baseline_bytes", pol?.quotaStartBytes ?: JSONObject.NULL)
      .put("quota_baseline_bytes", pol?.quotaStartBytes ?: JSONObject.NULL)
      .put("accumulated_before_reset_bytes", pol?.accumulatedBytesBeforeReset ?: 0L)
      .put("counter_reset_count", pol?.counterResetCount ?: 0)
      .put("desired_quota_mb", pol?.policyQuotaMb ?: JSONObject.NULL)
      .put("policy_quota_mb", pol?.policyQuotaMb ?: JSONObject.NULL)
      .put("bonus_credit_mb", pol?.bonusCreditMb ?: 0L)
      .put("effective_quota_mb", pol?.dataQuotaMb ?: JSONObject.NULL)
      .put("remaining_quota_bytes", remainingBytes ?: JSONObject.NULL)
      .put(
        "remaining_quota_mb",
        remainingBytes?.let { (it / (1024L * 1024L)) } ?: JSONObject.NULL,
      )
      .put("remaining_time_seconds", remainingSec ?: JSONObject.NULL)
      .toString()
  }

  fun buildClientPolicyJson(
    mac: String,
    client: TestClient?,
    pol: ClientPolicyRecord?,
    requestId: String,
    nowMs: Long,
    schedules: List<ScheduleWindow> = emptyList(),
  ): String {
    val effective = pol ?: ClientPolicyRecord(mac = mac, label = client?.label ?: "")
    val remainingSec =
      effective.expiresAtMs?.let { exp -> ((exp - nowMs) / 1000L).coerceAtLeast(0L) }
    val reasons = effective.effectivePauseReasons
    val telemetryUnavailable =
      (client?.totalBytes == null || client.telemetrySource.equals("Unavailable", ignoreCase = true)) &&
        effective.trackedUsageBytes == null
    return JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("mac", mac)
      .put("device_name", client?.label ?: effective.label)
      .put("custom_name", client?.customName ?: JSONObject.NULL)
      .put("detected_name", client?.detectedName ?: effective.detectedName ?: JSONObject.NULL)
      .put("policy_version", effective.policyVersion)
      .put("desired_state", effective.desiredSharing.name)
      .put("desired_access", if (effective.desiredSharing == SharingAuthState.PAUSED) "PAUSE" else "ALLOW")
      .put("pause_reasons", JSONArray(reasons.map { it.wireName }))
      .put("association", client?.associationState?.wireName ?: AssociationState.UNKNOWN.wireName)
      .put("native_enforcement", client?.nativeEnforcementState?.wireName ?: NativeEnforcementState.UNVERIFIED.wireName)
      .put("verification_timestamp", client?.nativeVerificationTimestampMs ?: JSONObject.NULL)
      .put("verification_provenance", client?.nativeVerificationProvenance ?: JSONObject.NULL)
      .put("offline_resume_pending", effective.offlineResumePending)
      .put("operational_status", client?.operationalStatus?.wireName ?: "UNKNOWN")
      .put("operational_label", client?.operationalStatus?.label ?: "Unknown")
      .put("enabled", effective.desiredSharing == SharingAuthState.ACTIVE && reasons.isEmpty())
      .put("desired_reason", effective.desiredReason)
      .put("desired_quota_mb", effective.policyQuotaMb ?: JSONObject.NULL)
      .put("policy_quota_mb", effective.policyQuotaMb ?: JSONObject.NULL)
      .put("policy_time_minutes", effective.policyTimeMinutes ?: JSONObject.NULL)
      .put("bonus_credit_mb", effective.bonusCreditMb)
      .put("bonus_credit_minutes", effective.bonusCreditMinutes)
      .put("effective_quota_mb", effective.dataQuotaMb ?: JSONObject.NULL)
      .put("effective_time_minutes", effective.timeLimitMinutes ?: JSONObject.NULL)
      .put("quota_baseline_bytes", effective.quotaStartBytes ?: JSONObject.NULL)
      .put("consumed_bytes", effective.trackedUsageBytes ?: JSONObject.NULL)
      .put("remaining_quota_bytes", effective.remainingQuotaBytes ?: JSONObject.NULL)
      .put("expires_at_ms", effective.expiresAtMs ?: JSONObject.NULL)
      .put("remaining_time_seconds", remainingSec ?: JSONObject.NULL)
      .put("is_expired", effective.isExpired)
      .put("expired_reason", effective.expiredReason ?: JSONObject.NULL)
      .put("credit_renewal_count", effective.creditRenewalCount)
      .put("discontinuity_count", effective.discontinuityCount)
      .put("counter_source", effective.lastCounterSource ?: JSONObject.NULL)
      .put("telemetry_unavailable", telemetryUnavailable)
      .put(
        "schedule_summary",
        client?.scheduleSummary?.let { clientScheduleSummaryToJson(it, nowMs) } ?: JSONObject.NULL,
      )
      .put(
        "next_schedule_transition",
        scheduleTransitionToJson(client?.nextScheduleTransition, nowMs),
      )
      .put("schedules", JSONArray(schedules.map(::scheduleWindowToJson)))
      .put("updated_at_ms", effective.updatedAtMs)
      .toString()
  }

  fun clientToJson(
    client: TestClient,
    nowMs: Long = System.currentTimeMillis(),
  ): JSONObject {
    val pol = client.policyRecord
    val remainingSec = pol?.expiresAtMs?.let { ((it - nowMs) / 1000L).coerceAtLeast(0L) }
    val reasons = resolvePauseReasonWireList(client, pol)
    val telemetryUnavailable =
      (client.totalBytes == null || client.telemetrySource.equals("Unavailable", ignoreCase = true)) &&
        pol?.trackedUsageBytes == null
    val counterSource =
      pol?.lastCounterSource
        ?: client.telemetrySource.takeIf { !it.equals("Unavailable", ignoreCase = true) }

    val presentation = com.example.policy.ClientAccessReducer.fromClient(client)
    return JSONObject()
      .put("mac", client.associationMac)
      .put("device_name", client.label)
      .put("custom_name", client.customName ?: JSONObject.NULL)
      .put("detected_name", client.detectedName ?: pol?.detectedName ?: JSONObject.NULL)
      .put("ip_address", client.ipAddress ?: JSONObject.NULL)
      .put("wifi_associated", client.isCurrentlyAssociated)
      .put("association", client.associationState.wireName)
      .put("discovery_source", client.discoverySource)
      .put("desired_state", client.desiredSharing.name)
      .put("desired_access", if (client.desiredSharing == SharingAuthState.PAUSED) "PAUSE" else "ALLOW")
      .put("pause_reasons", JSONArray(reasons))
      .put("operational_status", client.operationalStatus.wireName)
      .put("operational_label", presentation.statusLabel)
      .put("operation_status", client.pauseOperationStatus.wireName)
      .put("policy_version", pol?.policyVersion ?: 1L)
      .put("native_api_call_status", client.nativeApiCallStatus.wireName)
      .put("observed_native_state", client.pauseState.wireName)
      .put("native_enforcement", client.nativeEnforcementState.wireName)
      .put("verification_timestamp", client.nativeVerificationTimestampMs ?: JSONObject.NULL)
      .put("verification_provenance", client.nativeVerificationProvenance ?: JSONObject.NULL)
      .put("offline_resume_pending", client.offlineResumePending)
      .put("pending_native_action", client.pendingNativeAction ?: JSONObject.NULL)
      .put("pending_action_halted", client.pendingActionHalted)
      .put("pending_action_attempts", client.pendingActionAttempts)
      .put("pending_action_reason", client.pendingActionReason ?: JSONObject.NULL)
      .put("pending_action_delivery_state", client.pendingActionDeliveryState ?: pol?.pendingActionDeliveryState ?: JSONObject.NULL)
      .put("last_release_outcome", client.lastReleaseOutcome ?: pol?.lastReleaseOutcome ?: JSONObject.NULL)
      .put("last_release_outcome_at_ms", client.lastReleaseOutcomeAtMs ?: pol?.lastReleaseOutcomeAtMs ?: JSONObject.NULL)
      .put("release_state", presentation.releaseState)
      .put("retry_release_allowed", presentation.retryReleaseAllowed)
      .put("operation_in_flight", presentation.operationInFlight)
      .put("attention_required", presentation.attentionRequired)
      .put("action_label", presentation.actionLabel)
      .put("action_op", presentation.actionOp)
      .put("native_state_note", presentation.nativeStateNote)
      .put("connectivity_verified", client.connectivityStatus.wireName)
      .put("enforcement_status", client.enforcementVerdict.wireName)
      .put(
        "schedule_summary",
        client.scheduleSummary?.let { clientScheduleSummaryToJson(it, nowMs) } ?: JSONObject.NULL,
      )
      .put(
        "next_schedule_transition",
        scheduleTransitionToJson(client.nextScheduleTransition, nowMs),
      )
      .put("consumed_bytes", pol?.trackedUsageBytes ?: client.totalBytes ?: JSONObject.NULL)
      .put("raw_total_bytes", client.totalBytes ?: JSONObject.NULL)
      .put("baseline_bytes", pol?.quotaStartBytes ?: JSONObject.NULL)
      .put("quota_baseline_bytes", pol?.quotaStartBytes ?: JSONObject.NULL)
      .put("desired_quota_mb", pol?.policyQuotaMb ?: JSONObject.NULL)
      .put("policy_quota_mb", pol?.policyQuotaMb ?: JSONObject.NULL)
      .put("policy_time_minutes", pol?.policyTimeMinutes ?: JSONObject.NULL)
      .put("bonus_credit_mb", pol?.bonusCreditMb ?: 0L)
      .put("bonus_credit_minutes", pol?.bonusCreditMinutes ?: 0)
      .put("effective_quota_mb", pol?.dataQuotaMb ?: JSONObject.NULL)
      .put("effective_time_minutes", pol?.timeLimitMinutes ?: JSONObject.NULL)
      .put("remaining_quota_bytes", pol?.remainingQuotaBytes ?: JSONObject.NULL)
      .put("remaining_time_seconds", remainingSec ?: JSONObject.NULL)
      .put("is_expired", pol?.isExpired ?: false)
      .put("expired_reason", pol?.expiredReason ?: JSONObject.NULL)
      .put(
        "latency_ms",
        JSONObject()
          .put("api_call", client.latencyMetrics.apiCallLatencyMs ?: JSONObject.NULL)
          .put("native_pause_observed", client.latencyMetrics.nativePauseDelayMs ?: JSONObject.NULL)
          .put("quota_to_api", client.latencyMetrics.quotaToApiDelayMs ?: JSONObject.NULL)
          .put("api_to_traffic_stall", client.latencyMetrics.apiToTrafficStallMs ?: JSONObject.NULL),
      )
      .put("telemetry_source", client.telemetrySource)
      .put("counter_source", counterSource ?: JSONObject.NULL)
      .put("discontinuity_count", pol?.discontinuityCount ?: 0)
      .put("telemetry_unavailable", telemetryUnavailable)
      .put("last_seen_at_ms", client.lastSeenAtMs)
  }

  private fun resolvePauseReasonWireList(
    client: TestClient,
    pol: ClientPolicyRecord?,
  ): List<String> {
    val set = pol?.effectivePauseReasons ?: emptySet()
    if (set.isNotEmpty()) return set.map { it.wireName }
    if (client.desiredSharing == SharingAuthState.PAUSED) {
      return listOf(PauseReason.MANUAL_PAUSE.wireName)
    }
    return emptyList()
  }
}
