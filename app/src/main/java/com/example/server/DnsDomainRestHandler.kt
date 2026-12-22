package com.example.server

import com.example.dns.DnsDomainMutationResult
import com.example.dns.DnsDomainUiState
import com.example.dns.DnsPreset
import com.example.dns.DnsSettings
import com.example.dns.DnsTestResult
import com.example.dns.DnsTestTarget
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainEnforcementStatus
import com.example.dns.DomainMatchMode
import com.example.dns.DomainNormalizer
import com.example.dns.DomainRule
import com.example.dns.DomainRuleScope
import com.example.policy.HotspotPolicyBackend
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

internal object DnsDomainRestHandler {
  private const val MAX_JSON_BODY_BYTES = 64 * 1024
  private const val MAX_PROBE_WINDOW_MS = 10_000L
  private const val MAX_PROBES_PER_WINDOW = 12
  private val probeRateBuckets = ConcurrentHashMap<String, ArrayDeque<Long>>()

  private fun allowExpensiveProbe(remoteIp: String, nowMs: Long): Boolean {
    val q = probeRateBuckets.getOrPut(remoteIp) { ArrayDeque() }
    synchronized(q) {
      while (q.isNotEmpty() && nowMs - q.first() > MAX_PROBE_WINDOW_MS) {
        q.removeFirst()
      }
      if (q.size >= MAX_PROBES_PER_WINDOW) return false
      q.addLast(nowMs)
      return true
    }
  }

  fun dnsSettingsToJson(s: DnsSettings): JSONObject =
    JSONObject()
      .put("preset", s.preset.wireName)
      .put("preset_label", s.preset.label)
      .put("description", s.preset.description)
      .put("custom_primary_ipv4", s.customPrimaryIpv4)
      .put("custom_secondary_ipv4", s.customSecondaryIpv4)
      .put("custom_primary_ipv6", s.customPrimaryIpv6)
      .put("custom_secondary_ipv6", s.customSecondaryIpv6)
      .put("effective_ipv4_servers", JSONArray(s.effectiveIpv4Servers()))
      .put("effective_ipv6_servers", JSONArray(s.effectiveIpv6Servers()))
      .put("display_summary", s.displaySummary())
      .put("updated_at_ms", s.updatedAtMs)

  fun dnsPresetsCatalogJson(): JSONArray =
    JSONArray().apply {
      DnsPreset.entries.forEach { p ->
        put(
          JSONObject()
            .put("id", p.wireName)
            .put("label", p.label)
            .put("description", p.description)
            .put("primary_ipv4", p.primaryIpv4 ?: JSONObject.NULL)
            .put("secondary_ipv4", p.secondaryIpv4 ?: JSONObject.NULL)
            .put("primary_ipv6", p.primaryIpv6 ?: JSONObject.NULL)
            .put("secondary_ipv6", p.secondaryIpv6 ?: JSONObject.NULL),
        )
      }
    }

  fun ruleToJson(r: DomainRule): JSONObject =
    JSONObject()
      .put("id", r.id)
      .put("domain", r.normalizedDomain)
      .put("display_domain", r.displayDomain)
      .put("match_mode", r.matchMode.wireName)
      .put("match_mode_label", r.matchMode.label)
      .put("scope", r.scope.wireName)
      .put("client_mac", r.clientMac ?: JSONObject.NULL)
      .put("enabled", r.enabled)
      .put("created_at_ms", r.createdAtMs)
      .put("updated_at_ms", r.updatedAtMs)
      .put("last_matched_at_ms", r.lastMatchedAtMs ?: JSONObject.NULL)
      .put("last_match_outcome", r.lastMatchOutcome ?: JSONObject.NULL)

  fun capabilityProbeToJson(c: DomainCapabilityProbeResult): JSONObject =
    JSONObject()
      .put("probed_at_ms", c.probedAtMs)
      .put("execution_uid", c.executionUid)
      .put("sem_wifi_dns_methods", JSONArray(c.semWifiDnsMethods))
      .put("tether_resolver_methods", JSONArray(c.tetherResolverMethods))
      .put("samsung_native_dns_supported", c.samsungNativeDnsSupported)
      .put("test_network_supported", c.testNetworkSupported)
      .put("set_prefer_test_networks_supported", c.setPreferTestNetworksSupported)
      .put("start_stop_tethering_supported", c.startStopTetheringSupported)
      .put("pause_readback_available_in_test_mode", c.pauseReadbackAvailableInTestMode)
      .put("can_receive_tethered_queries", c.canReceiveTetheredQueries)
      .put("can_reply_to_clients", c.canReplyToClients)
      .put("can_forward_allowed_queries", c.canForwardAllowedQueries)
      .put("can_attribute_clients", c.canAttributeClients)
      .put("can_safely_tear_down", c.canSafelyTearDown)
      .put("missing_prerequisite", c.missingPrerequisite ?: JSONObject.NULL)
      .put("checked_location", c.checkedLocation ?: JSONObject.NULL)
      .put("upstream_mode", c.upstreamMode)
      .put("upstream_interfaces", JSONArray(c.upstreamInterfaces))
      .put("downstream_interface", c.downstreamInterface ?: JSONObject.NULL)
      .put("tailscale_active", c.tailscaleActive)
      .put("tailscale_interfaces", JSONArray(c.tailscaleInterfaces))
      .put("recommended_backend", c.recommendedBackend.wireName)
      .put("summary", c.summary)
      .put("notes", JSONArray(c.notes))

  fun enforcementStatusToJson(e: DomainEnforcementStatus): JSONObject =
    JSONObject()
      .put("configured_mode", e.configuredMode.wireName)
      .put("effective_backend", e.effectiveBackend.wireName)
      .put("effective_backend_label", e.effectiveBackendLabel)
      .put("state", e.state.wireName)
      .put("state_label", e.state.label)
      .put("applied", e.active)
      .put("active", e.active)
      .put("verified", e.state.name == "VERIFIED_FROM_CLIENT")
      .put("partial_coverage", e.partialCoverage)
      .put("tailscale_conflict_detected", e.tailscaleConflictDetected)
      .put("rollback_pending", e.rollbackPending)
      .put("applied_generation_id", e.appliedGenerationId ?: JSONObject.NULL)
      .put("backend_session_id", e.backendSessionId ?: JSONObject.NULL)
      .put("reason_code", e.reasonCode)
      .put("summary", e.summary)
      .put("limitations", JSONArray(e.limitations))
      .put("tested_client_label", e.testedClientLabel ?: JSONObject.NULL)
      .put("last_checked_at_ms", e.lastCheckedAtMs ?: JSONObject.NULL)
      .put("inspected_packets", e.inspectedPackets)
      .put("blocked_packets", e.blockedPackets)
      .put("skipped_packets", e.skippedPackets)
      .put("last_reason_code", e.lastReasonCode)

  fun dnsTestToJson(t: DnsTestResult): JSONObject =
    JSONObject()
      .put("ok", t.ok)
      .put("target", t.target.wireName)
      .put("target_label", t.targetLabel)
      .put("tested_servers", JSONArray(t.testedServers))
      .put("hostname", t.hostname)
      .put("resolved_addresses", JSONArray(t.resolvedAddresses))
      .put("latency_ms", t.latencyMs)
      .put("scope_note", t.scopeNote)
      .put("error_message", t.errorMessage ?: JSONObject.NULL)
      .put("checked_at_ms", t.checkedAtMs)

  fun dnsStatusPayloadJson(
    state: DnsDomainUiState,
    upstreamMode: String,
    requestId: String,
    nowMs: Long,
  ): JSONObject =
    JSONObject()
      .put("ok", true)
      .put("request_id", requestId)
      .put("timestamp_ms", nowMs)
      .put("upstream_mode", upstreamMode)
      .put("dns", dnsSettingsToJson(state.dnsSettings))
      .put("presets", dnsPresetsCatalogJson())
      .put("global_blocking_enabled", state.globalBlockingEnabled)
      .put("rule_count", state.rules.size)
      .put("enabled_rule_count", state.rules.count { it.enabled })
      .put("rule_generation_id", state.ruleGenerationId)
      .put("enforcement_mode", state.enforcementMode.wireName)
      .put("test_tun_opt_in_confirmed", state.testTunOptInConfirmed)
      .put("event_logging_opt_in", state.eventLoggingOptIn)
      .put("capability_probe", capabilityProbeToJson(state.capabilityProbe))
      .put("enforcement_status", enforcementStatusToJson(state.enforcementStatus))
      .put("last_dns_test", state.lastDnsTest?.let(::dnsTestToJson) ?: JSONObject.NULL)

  suspend fun handleRoute(
    segments: List<String>,
    method: String,
    queryString: String,
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData? {
    val root = segments.getOrNull(2) ?: return null

    // GET /api/v1/server/host-device/history
    if (root == "server" && segments.size == 5 && segments[3] == "host-device" && segments[4] == "history") {
      if (method != "GET") return methodNotAllowed(listOf("GET"), requestId, nowMs)
      return okJson(
        JSONObject()
          .put("ok", true)
          .put("request_id", requestId)
          .put("timestamp_ms", nowMs)
          .put("history", backend.getHostDeviceHistoryJson()),
      )
    }

    // GET /api/v1/server/host-device
    if (root == "server" && segments.size == 4 && segments[3] == "host-device") {
      if (method != "GET") return methodNotAllowed(listOf("GET"), requestId, nowMs)
      val force =
        queryString.split('&').any { param ->
          val kv = param.split('=', limit = 2)
          (kv[0] == "refresh" || kv[0] == "force") &&
            (kv.getOrNull(1) == "1" || kv.getOrNull(1).equals("true", ignoreCase = true))
        }
      val diag = backend.getHostDeviceDiagnostics(forceRefresh = force)
      return okJson(
        JSONObject()
          .put("ok", true)
          .put("request_id", requestId)
          .put("timestamp_ms", nowMs)
          .put("host_device", diag.toJson())
          .put("host_alerts", JSONArray(backend.currentSnapshot().hostAlerts.map { it.toJson() })),
      )
    }

    if (root == "dns") {
      return when {
        // GET / PUT /api/v1/dns/config
        segments.size == 4 && segments[3] == "config" -> {
          when (method) {
            "GET" -> {
              val st = backend.getDnsDomainState()
              okJson(
                JSONObject()
                  .put("ok", true)
                  .put("request_id", requestId)
                  .put("timestamp_ms", nowMs)
                  .put("dns", dnsSettingsToJson(st.dnsSettings))
                  .put("presets", dnsPresetsCatalogJson())
                  .put("enforcement_status", enforcementStatusToJson(st.enforcementStatus)),
              )
            }
            "PUT" -> handlePutDnsConfig(req, backend, requestId, nowMs)
            else -> methodNotAllowed(listOf("GET", "PUT"), requestId, nowMs)
          }
        }

        // POST /api/v1/dns/restore
        segments.size == 4 && segments[3] == "restore" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else {
            val res = backend.restoreSystemDns("REST:${req.remoteIp}")
            mutationResponse(res, backend, requestId, nowMs)
          }
        }

        // POST /api/v1/dns/test
        segments.size == 4 && segments[3] == "test" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else handlePostDnsTest(req, backend, requestId, nowMs)
        }

        // GET /api/v1/dns/status
        segments.size == 4 && segments[3] == "status" -> {
          if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
          else {
            val snap = backend.currentSnapshot()
            okJson(
              dnsStatusPayloadJson(
                state = backend.getDnsDomainState(),
                upstreamMode = snap.upstreamMode.name,
                requestId = requestId,
                nowMs = nowMs,
              ),
            )
          }
        }

        else -> null
      }
    }

    if (root == "domains") {
      return when {
        // GET / POST /api/v1/domains/rules
        segments.size == 4 && segments[3] == "rules" -> {
          when (method) {
            "GET" -> {
              val st = backend.getDnsDomainState()
              okJson(
                JSONObject()
                  .put("ok", true)
                  .put("request_id", requestId)
                  .put("timestamp_ms", nowMs)
                  .put("global_blocking_enabled", st.globalBlockingEnabled)
                  .put("generation_id", st.ruleGenerationId)
                  .put("count", st.rules.size)
                  .put("enabled_count", st.rules.count { it.enabled })
                  .put("rules", JSONArray().apply { st.rules.forEach { put(ruleToJson(it)) } })
                  .put("enforcement_status", enforcementStatusToJson(st.enforcementStatus)),
              )
            }
            "POST" -> handlePostDomainRule(req, backend, requestId, nowMs)
            else -> methodNotAllowed(listOf("GET", "POST"), requestId, nowMs)
          }
        }

        // GET /api/v1/domains/rules/export
        segments.size == 5 && segments[3] == "rules" && segments[4] == "export" -> {
          if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
          else okJson(JSONObject(backend.exportDomainRulesJson()).put("ok", true).put("request_id", requestId))
        }

        // POST /api/v1/domains/rules/import
        segments.size == 5 && segments[3] == "rules" && segments[4] == "import" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else {
            if (req.body.length > MAX_JSON_BODY_BYTES) {
              return errorJson(413, "PAYLOAD_TOO_LARGE", "Payload exceeds $MAX_JSON_BODY_BYTES bytes.", requestId, nowMs)
            }
            val res = backend.importDomainRulesJson(req.body, "REST:${req.remoteIp}")
            mutationResponse(res, backend, requestId, nowMs)
          }
        }

        // PUT / DELETE /api/v1/domains/rules/{ruleId}
        segments.size == 5 && segments[3] == "rules" -> {
          val ruleId = RestApiRouter.decodePathSegmentOnceOrNull(segments[4])
            ?: return errorJson(400, "INVALID_RULE_ID", "Malformed rule ID.", requestId, nowMs)
          when (method) {
            "PUT" -> handlePutDomainRule(ruleId, req, backend, requestId, nowMs)
            "DELETE" -> {
              val res = backend.deleteDomainRule(ruleId, "REST:${req.remoteIp}")
              mutationResponse(res, backend, requestId, nowMs)
            }
            else -> methodNotAllowed(listOf("PUT", "DELETE"), requestId, nowMs)
          }
        }

        // PUT /api/v1/domains/toggle
        segments.size == 4 && segments[3] == "toggle" -> {
          if (method != "PUT") methodNotAllowed(listOf("PUT"), requestId, nowMs)
          else handleToggleDomainSettings(req, backend, requestId, nowMs)
        }

        // POST /api/v1/domains/probe
        segments.size == 4 && segments[3] == "probe" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else if (!allowExpensiveProbe(req.remoteIp, nowMs)) {
            errorJson(429, "RATE_LIMITED", "Too many capability probes from ${req.remoteIp}. Retry shortly.", requestId, nowMs)
          } else {
            val cap = backend.probeDnsDomainCapabilities()
            okJson(
              JSONObject()
                .put("ok", true)
                .put("request_id", requestId)
                .put("timestamp_ms", nowMs)
                .put("capability_probe", capabilityProbeToJson(cap)),
            )
          }
        }

        // POST /api/v1/domains/enforcement/start
        segments.size == 5 && segments[3] == "enforcement" && segments[4] == "start" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else handleStartEnforcement(req, backend, requestId, nowMs)
        }

        // POST /api/v1/domains/enforcement/stop
        segments.size == 5 && segments[3] == "enforcement" && segments[4] == "stop" -> {
          if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
          else {
            val res = backend.stopDomainEnforcement("REST:${req.remoteIp}")
            mutationResponse(res, backend, requestId, nowMs)
          }
        }

        // GET / DELETE /api/v1/domains/events
        segments.size == 4 && segments[3] == "events" -> {
          when (method) {
            "GET" -> {
              val params = parseQueryParams(queryString)
              val limit = params["limit"]?.toIntOrNull()?.coerceIn(1, 200) ?: 50
              val st = backend.getDnsDomainState()
              val evArr = JSONArray(backend.exportDomainEventsJson(limit))
              okJson(
                JSONObject()
                  .put("ok", true)
                  .put("request_id", requestId)
                  .put("timestamp_ms", nowMs)
                  .put("event_logging_opt_in", st.eventLoggingOptIn)
                  .put("count", evArr.length())
                  .put("events", evArr),
              )
            }
            "DELETE" -> {
              val res = backend.clearDomainEvents()
              mutationResponse(res, backend, requestId, nowMs)
            }
            else -> methodNotAllowed(listOf("GET", "DELETE"), requestId, nowMs)
          }
        }

        else -> null
      }
    }

    return null
  }

  private suspend fun handlePutDnsConfig(
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj = parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs)
    val presetRaw = obj.optString("preset", "").trim()
    val preset =
      DnsPreset.fromWire(presetRaw)
        ?: return errorJson(
          422,
          "INVALID_PRESET",
          "Unknown DNS preset '$presetRaw'. Expected SYSTEM, GOOGLE, CLOUDFLARE, QUAD9, ADGUARD, or CUSTOM.",
          requestId,
          nowMs,
        )
    val res =
      backend.updateDnsConfig(
        preset = preset,
        customPrimaryIpv4 = obj.optString("custom_primary_ipv4", ""),
        customSecondaryIpv4 = obj.optString("custom_secondary_ipv4", ""),
        customPrimaryIpv6 = obj.optString("custom_primary_ipv6", ""),
        customSecondaryIpv6 = obj.optString("custom_secondary_ipv6", ""),
        caller = "REST:${req.remoteIp}",
      )
    return mutationResponse(res, backend, requestId, nowMs)
  }

  private suspend fun handlePostDnsTest(
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (!allowExpensiveProbe(req.remoteIp, nowMs)) {
      return errorJson(429, "RATE_LIMITED", "Too many DNS checks from ${req.remoteIp}. Retry shortly.", requestId, nowMs)
    }
    val obj = if (req.body.isBlank()) JSONObject() else (parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs))
    val targetRaw = obj.optString("target", "HOST_RESOLVER").trim().uppercase(Locale.US)
    val target =
      when (targetRaw) {
        "HOST_RESOLVER", "HOST" -> DnsTestTarget.HOST_RESOLVER
        "HOTSPOT_CLIENT_DNS", "CLIENT" -> DnsTestTarget.HOTSPOT_CLIENT_DNS
        else ->
          return errorJson(
            422,
            "INVALID_TARGET",
            "Unknown DNS test target '$targetRaw'. Use HOST_RESOLVER or HOTSPOT_CLIENT_DNS.",
            requestId,
            nowMs,
          )
      }
    val hostname = obj.optString("hostname", "example.com").take(253)
    val testRes = backend.runDnsTest(target = target, hostname = hostname)
    val statusCode =
      when {
        testRes.ok -> 200
        testRes.errorMessage?.contains("Validation", ignoreCase = true) == true ||
          testRes.errorMessage?.contains("Invalid", ignoreCase = true) == true -> 422
        target == DnsTestTarget.HOTSPOT_CLIENT_DNS -> 409
        else -> 502
      }
    val statusText =
      when (statusCode) {
        200 -> "OK"
        422 -> "Unprocessable Entity"
        409 -> "Conflict"
        else -> "Bad Gateway"
      }
    val payload =
      JSONObject()
        .put("ok", testRes.ok)
        .put("request_id", requestId)
        .put("timestamp_ms", nowMs)
        .put("result", dnsTestToJson(testRes))
        .put("enforcement_status", enforcementStatusToJson(backend.getDnsDomainState().enforcementStatus))
    if (!testRes.ok) {
      payload.put(
        "error",
        JSONObject()
          .put("code", if (target == DnsTestTarget.HOTSPOT_CLIENT_DNS) "CLIENT_DNS_UNVERIFIED" else "DNS_TEST_FAILED")
          .put("message", testRes.errorMessage ?: testRes.scopeNote),
      )
    }
    return HttpResponseData(
      statusCode = statusCode,
      statusText = statusText,
      jsonBody = payload.toString(),
      authenticated = true,
    )
  }

  private suspend fun handlePostDomainRule(
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj = parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs)
    val domain = obj.optString("domain", "")
    if (domain.length > 260) {
      return errorJson(422, "DOMAIN_TOO_LONG", "Domain input exceeds maximum length.", requestId, nowMs)
    }
    val modeRaw = obj.optString("match_mode", "INCLUDE_SUBDOMAINS")
    val matchMode =
      DomainMatchMode.fromWire(modeRaw)
        ?: return errorJson(422, "INVALID_MATCH_MODE", "Invalid match_mode '$modeRaw'.", requestId, nowMs)
    val scopeRaw = obj.optString("scope", "GLOBAL")
    val scope =
      DomainRuleScope.fromWire(scopeRaw)
        ?: return errorJson(422, "INVALID_SCOPE", "Invalid scope '$scopeRaw'.", requestId, nowMs)
    val clientMac = obj.optString("client_mac", "").takeIf { it.isNotBlank() && it != "null" }
    val enabled = obj.optBoolean("enabled", true)
    val res =
      backend.addDomainRule(
        rawDomain = domain,
        matchMode = matchMode,
        scope = scope,
        clientMac = clientMac,
        enabled = enabled,
        caller = "REST:${req.remoteIp}",
      )
    return mutationResponse(res, backend, requestId, nowMs)
  }

  private suspend fun handlePutDomainRule(
    ruleId: String,
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj = parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs)
    val domain = if (obj.has("domain") && !obj.isNull("domain")) obj.optString("domain", "") else null
    if (domain != null && domain.length > 260) {
      return errorJson(422, "DOMAIN_TOO_LONG", "Domain input exceeds maximum length.", requestId, nowMs)
    }
    val matchMode =
      if (obj.has("match_mode") && !obj.isNull("match_mode")) {
        val m = obj.optString("match_mode")
        DomainMatchMode.fromWire(m)
          ?: return errorJson(422, "INVALID_MATCH_MODE", "Invalid match_mode '$m'.", requestId, nowMs)
      } else null
    val scope =
      if (obj.has("scope") && !obj.isNull("scope")) {
        val s = obj.optString("scope")
        DomainRuleScope.fromWire(s)
          ?: return errorJson(422, "INVALID_SCOPE", "Invalid scope '$s'.", requestId, nowMs)
      } else null
    val enabled = if (obj.has("enabled") && !obj.isNull("enabled")) obj.optBoolean("enabled") else null
    val mac =
      if (obj.has("client_mac") && !obj.isNull("client_mac")) {
        val m = obj.optString("client_mac")
        DomainNormalizer.normalizeMac(m)
          ?: return errorJson(422, "INVALID_MAC", "Invalid client_mac '$m'.", requestId, nowMs)
      } else null

    val res =
      backend.updateDomainRule(
        ruleId = ruleId,
        rawDomain = domain,
        matchMode = matchMode,
        enabled = enabled,
        scope = scope,
        clientMac = mac,
        caller = "REST:${req.remoteIp}",
      )
    return mutationResponse(res, backend, requestId, nowMs)
  }

  private suspend fun handleToggleDomainSettings(
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj = parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs)
    var lastRes: DnsDomainMutationResult? = null
    if (obj.has("global_blocking_enabled") && !obj.isNull("global_blocking_enabled")) {
      lastRes = backend.setGlobalDomainBlocking(obj.optBoolean("global_blocking_enabled"), "REST:${req.remoteIp}")
    }
    if (obj.has("event_logging_opt_in") && !obj.isNull("event_logging_opt_in")) {
      lastRes = backend.setDomainEventLoggingOptIn(obj.optBoolean("event_logging_opt_in"))
    }
    val finalRes =
      lastRes
        ?: return errorJson(400, "MISSING_FIELDS", "Specify global_blocking_enabled and/or event_logging_opt_in.", requestId, nowMs)
    return mutationResponse(finalRes, backend, requestId, nowMs)
  }

  private suspend fun handleStartEnforcement(
    req: HttpRequestData,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj = parseBodyObject(req, requestId, nowMs) ?: return invalidJsonError(requestId, nowMs)
    val modeRaw = obj.optString("mode", "AUTO")
    val mode =
      DomainEnforcementMode.fromWire(modeRaw)
        ?: return errorJson(422, "INVALID_MODE", "Unknown enforcement mode '$modeRaw'.", requestId, nowMs)
    val optIn = obj.optBoolean("opt_in_confirmed", false)
    val res = backend.startDomainEnforcement(mode = mode, optInConfirmed = optIn, caller = "REST:${req.remoteIp}")
    return mutationResponse(res, backend, requestId, nowMs)
  }

  private fun mutationResponse(
    res: DnsDomainMutationResult,
    backend: HotspotPolicyBackend,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val snap = backend.currentSnapshot()
    val payload = dnsStatusPayloadJson(res.uiState, snap.upstreamMode.name, requestId, nowMs)
    payload.put("ok", res.ok)
    payload.put("rules", JSONArray().apply { res.uiState.rules.forEach { put(ruleToJson(it)) } })
    if (!res.ok) {
      payload.put(
        "error",
        JSONObject()
          .put("code", res.errorCode ?: "MUTATION_FAILED")
          .put("message", res.errorMessage ?: "Operation failed"),
      )
    }
    return HttpResponseData(
      statusCode = res.httpStatus,
      statusText = if (res.ok) "OK" else "Error",
      jsonBody = payload.toString(),
      authenticated = true,
    )
  }

  private fun parseBodyObject(
    req: HttpRequestData,
    requestId: String,
    nowMs: Long,
  ): JSONObject? {
    if (req.body.length > MAX_JSON_BODY_BYTES) return null
    return runCatching { JSONObject(req.body) }.getOrNull()
  }

  private fun parseQueryParams(queryString: String): Map<String, String> {
    if (queryString.isBlank()) return emptyMap()
    return queryString.split('&').mapNotNull { pair ->
      val idx = pair.indexOf('=')
      if (idx <= 0) null
      else pair.substring(0, idx) to pair.substring(idx + 1)
    }.toMap()
  }

  private fun okJson(obj: JSONObject): HttpResponseData =
    HttpResponseData(statusCode = 200, statusText = "OK", jsonBody = obj.toString(), authenticated = true)

  private fun invalidJsonError(requestId: String, nowMs: Long): HttpResponseData =
    errorJson(400, "INVALID_JSON", "Request body must be a valid JSON object within 64 KB.", requestId, nowMs)

  private fun methodNotAllowed(allowed: List<String>, requestId: String, nowMs: Long): HttpResponseData =
    HttpResponseData(
      statusCode = 405,
      statusText = "Method Not Allowed",
      jsonBody =
        JSONObject()
          .put("ok", false)
          .put("request_id", requestId)
          .put("timestamp_ms", nowMs)
          .put("error", JSONObject().put("code", "METHOD_NOT_ALLOWED").put("message", "Allowed: ${allowed.joinToString(", ")}"))
          .toString(),
      extraHeaders = mapOf("Allow" to allowed.joinToString(", ")),
      authenticated = true,
    )

  private fun errorJson(
    statusCode: Int,
    code: String,
    message: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData =
    HttpResponseData(
      statusCode = statusCode,
      statusText = "Error",
      jsonBody =
        JSONObject()
          .put("ok", false)
          .put("request_id", requestId)
          .put("timestamp_ms", nowMs)
          .put("error", JSONObject().put("code", code).put("message", message))
          .toString(),
      authenticated = true,
    )
}
