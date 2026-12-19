package com.example.server

import android.content.Context
import com.example.BuildConfig
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.AppAboutInfoProvider
import com.example.model.LimitEnforcementMode
import com.example.policy.HotspotPolicyBackend
import com.example.policy.PolicyMutationResult
import com.example.policy.ScheduleMutationResult
import com.example.reporting.UsageReportRepository
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.ScheduleWindow
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordAuthResult
import com.example.security.MasterPasswordManager
import com.example.security.PairingClaimOutcome
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.security.VerifiedBrowserSession
import java.net.URI
import java.net.URLDecoder
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONArray
import org.json.JSONObject

data class StaticWebAsset(
  val bytes: ByteArray,
  val contentType: String,
)

data class HttpRequestData(
  val method: String,
  val rawPath: String,
  val headers: Map<String, String>,
  val body: String,
  val remoteIp: String,
)

data class HttpResponseData(
  val statusCode: Int,
  val statusText: String,
  val jsonBody: String,
  val extraHeaders: Map<String, String> = emptyMap(),
  val authenticated: Boolean = false,
  val note: String = "",
  val contentType: String = "application/json; charset=utf-8",
  val setCookies: List<String> = emptyList(),
  val bodyBytes: ByteArray? = null,
)

/**
 * HTTP REST v1 router + same-origin Web Dashboard (`assets/web/`) delivery.
 * Enforces explicit approved-browser session cookie + X-CSRF-Token auth OR Keystore Bearer token auth
 * on all `/api/v1/...` control routes, sliding-window rate limiting, MAC & numeric validation,
 * idempotency, and non-permissive CORS (disabled by default, optional exact-origin allowlist).
 */
class RestApiRouter(
  private val backend: HotspotPolicyBackend,
  private val tokenManager: ServerTokenManager,
  private val rateLimiter: RateLimiter,
  private val logger: StructuredDiagnosticLogger,
  private val browserSessionManager: BrowserSessionManager? = null,
  private val webAssetProvider: ((String) -> StaticWebAsset?)? = null,
  private val dashboardHtmlProvider: () -> String? = { null },
  private val allowedCorsOriginsProvider: () -> Set<String> = { emptySet() },
  private val masterPasswordManager: MasterPasswordManager? = null,
  private val usageReportRepository: UsageReportRepository? = null,
) {

  suspend fun handleRequest(req: HttpRequestData): HttpResponseData {
    val requestId = UUID.randomUUID().toString().take(12)
    val nowMs = System.currentTimeMillis()
    val method = req.method.uppercase(Locale.US)
    val pathOnly = req.rawPath.substringBefore('?')
    val queryString = req.rawPath.substringAfter('?', "")

    val allowedOrigins =
      allowedCorsOriginsProvider().mapNotNull(CorsOriginValidator::normalizeOrigin).toSet()
    val requestOriginHeader = headerIgnoreCase(req.headers, "Origin")?.trim()
    val normalizedRequestOrigin = CorsOriginValidator.normalizeOrigin(requestOriginHeader)
    val matchedAllowedOrigin =
      if (normalizedRequestOrigin != null && allowedOrigins.contains(normalizedRequestOrigin)) {
        normalizedRequestOrigin
      } else {
        null
      }

    fun attachCorsIfAllowed(resp: HttpResponseData): HttpResponseData {
      if (matchedAllowedOrigin == null) return resp
      val merged = LinkedHashMap<String, String>(resp.extraHeaders)
      merged["Access-Control-Allow-Origin"] = matchedAllowedOrigin
      merged["Vary"] = "Origin"
      return resp.copy(extraHeaders = merged)
    }

    // Rate limit per remote IP across all routes
    val rl = rateLimiter.checkAndRecord(req.remoteIp)
    if (!rl.allowed) {
      return attachCorsIfAllowed(
        errorResponse(
          statusCode = 429,
          statusText = "Too Many Requests",
          code = "RATE_LIMITED",
          message = "Too many requests from ${req.remoteIp}. Retry in ${rl.retryAfterSeconds}s.",
          requestId = requestId,
          nowMs = nowMs,
          extraHeaders = mapOf("Retry-After" to rl.retryAfterSeconds.toString()),
          note = "rate_limited",
        )
      )
    }

    // Handle browser CORS preflights strictly: disabled by default, or exact allowlisted origin only (never '*')
    if (method == "OPTIONS") {
      return if (matchedAllowedOrigin != null) {
        HttpResponseData(
          statusCode = 204,
          statusText = "No Content",
          jsonBody = "",
          extraHeaders =
            mapOf(
              "Access-Control-Allow-Origin" to matchedAllowedOrigin,
              "Vary" to "Origin",
              "Access-Control-Allow-Methods" to "GET, POST, PUT, PATCH, DELETE, OPTIONS",
              "Access-Control-Allow-Headers" to "Authorization, Content-Type, Idempotency-Key, X-CSRF-Token",
              "Access-Control-Max-Age" to "600",
            ),
          authenticated = false,
          note = "cors_preflight_allowed",
        )
      } else {
        errorResponse(
          statusCode = 403,
          statusText = "Forbidden",
          code = "CORS_DISABLED",
          message =
            if (allowedOrigins.isEmpty()) {
              "Cross-origin browser requests are disabled on this local management interface."
            } else {
              "Origin is not in the configured allowed CORS origins list."
            },
          requestId = requestId,
          nowMs = nowMs,
        )
      }
    }

    // Serve static web dashboard assets from assets/web/ on same origin without disclosing secrets
    if (method == "GET" && !pathOnly.startsWith("/api/")) {
      return handleStaticWebGet(pathOnly, requestId, nowMs)
    }

    val segments = pathOnly.trim('/').split('/').filter { it.isNotEmpty() }
    if (segments.size < 3 || segments[0] != "api" || segments[1] != "v1") {
      return attachCorsIfAllowed(
        errorResponse(
          statusCode = 404,
          statusText = "Not Found",
          code = "NOT_FOUND",
          message = "Unknown endpoint: $pathOnly",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = false,
        )
      )
    }

    // Authentication & pairing endpoints under /api/v1/auth/* (strictly same-origin; no external CORS)
    if (segments[2] == "auth") {
      return handleAuthRoute(segments, method, req, requestId, nowMs)
    }

    // Require either valid Bearer token (external automation/cURL) OR approved browser session cookie
    // (with same-origin + X-CSRF-Token verification on state-changing requests).
    val authHeader = headerIgnoreCase(req.headers, "Authorization")
    val bearerAuthorized = tokenManager.verifyBearerHeader(authHeader)
    var sessionCallerLabel: String? = null

    if (!bearerAuthorized) {
      val cookieVal = BrowserSessionManager.parseCookieValue(headerIgnoreCase(req.headers, "Cookie"))
      val verifiedSession = browserSessionManager?.verifySessionCookie(cookieVal)
      if (verifiedSession == null) {
        logger.logInfo("REST_AUTH_FAIL", "method=$method path=$pathOnly remoteIp=${req.remoteIp} requestId=$requestId")
        return attachCorsIfAllowed(
          errorResponse(
            statusCode = 401,
            statusText = "Unauthorized",
            code = "UNAUTHORIZED",
            message = "Missing, expired, or unapproved credentials. Pair browser in app or provide Bearer token.",
            requestId = requestId,
            nowMs = nowMs,
            extraHeaders = mapOf("WWW-Authenticate" to "Bearer realm=\"GalaxyHotspotManager\""),
            authenticated = false,
            note = "auth_failed",
          )
        )
      }

      if (method !in SAFE_HTTP_METHODS) {
        if (!isSameOriginIfPresent(req)) {
          logger.logInfo("REST_AUTH_FAIL", "csrf_origin_mismatch method=$method path=$pathOnly ip=${req.remoteIp}")
          return errorResponse(
            statusCode = 403,
            statusText = "Forbidden",
            code = "CSRF_ORIGIN_MISMATCH",
            message = "Cross-origin state-changing request rejected for cookie session.",
            requestId = requestId,
            nowMs = nowMs,
            authenticated = true,
            note = "csrf_origin_mismatch",
          )
        }
        val presentedCsrf = headerIgnoreCase(req.headers, BrowserSessionManager.CSRF_HEADER_NAME)
        if (!browserSessionManager.verifyCsrfToken(verifiedSession, presentedCsrf)) {
          logger.logInfo("REST_AUTH_FAIL", "csrf_invalid method=$method path=$pathOnly ip=${req.remoteIp}")
          return errorResponse(
            statusCode = 403,
            statusText = "Forbidden",
            code = "CSRF_INVALID",
            message = "Missing or invalid ${BrowserSessionManager.CSRF_HEADER_NAME} header.",
            requestId = requestId,
            nowMs = nowMs,
            authenticated = true,
            note = "csrf_invalid",
          )
        }
      }
      sessionCallerLabel = verifiedSession.browserLabel
    }
    val _callerNote = sessionCallerLabel // retained for potential diagnostics; caller uses remoteIp

    val idempotencyHeader = headerIgnoreCase(req.headers, "Idempotency-Key")?.takeIf { it.isNotBlank() }

    val apiResponse = when {
      // GET /api/v1/status
      segments.size == 3 && segments[2] == "status" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else okResponse(
          RestApiJsonMapper.buildStatusJson(
            state = backend.currentSnapshot(),
            requestId = requestId,
            nowMs = nowMs,
            dashboardBundled =
              (webAssetProvider?.invoke("index.html") != null) || !dashboardHtmlProvider().isNullOrBlank(),
            masterPasswordConfigured = masterPasswordManager?.isConfigured() == true,
          ),
          authenticated = true,
        )
      }

      // GET /api/v1/clients
      segments.size == 3 && segments[2] == "clients" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else okResponse(
          RestApiJsonMapper.buildClientsListJson(backend.currentSnapshot(), requestId, nowMs),
          authenticated = true,
        )
      }

      // GET /api/v1/settings/enforcement-mode & PUT /api/v1/settings/enforcement-mode
      segments.size == 4 && segments[2] == "settings" && segments[3] == "enforcement-mode" -> {
        when (method) {
          "GET" -> {
            val res = backend.currentSnapshot().limitEnforcement
            okResponse(
              JSONObject()
                .put("ok", true)
                .put("request_id", requestId)
                .put("timestamp_ms", nowMs)
                .put("limit_enforcement", RestApiJsonMapper.limitEnforcementToJson(res))
                .toString(),
              authenticated = true,
            )
          }
          "PUT" -> handlePutEnforcementMode(req, requestId, nowMs)
          else -> methodNotAllowed(listOf("GET", "PUT"), requestId, nowMs)
        }
      }

      // GET /api/v1/about
      segments.size == 3 && segments[2] == "about" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else {
          val about = AppAboutInfoProvider.toJson(backend.getAboutInfo())
          okResponse(
            JSONObject()
              .put("ok", true)
              .put("request_id", requestId)
              .put("timestamp_ms", nowMs)
              .put("about", about)
              .toString(),
            authenticated = true,
          )
        }
      }

      // GET /api/v1/events
      segments.size == 3 && segments[2] == "events" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else handleGetEvents(queryString, requestId, nowMs)
      }

      // GET /api/v1/reports/summary
      segments.size == 4 && segments[2] == "reports" && segments[3] == "summary" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else handleGetUsageSummaryReport(queryString, requestId, nowMs)
      }

      // GET /api/v1/reports/clients/{mac}
      segments.size == 5 && segments[2] == "reports" && segments[3] == "clients" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else {
          val mac = validateMacOrNull(segments[4]) ?: return invalidMacError(segments[4], requestId, nowMs)
          handleGetClientUsageReport(mac, queryString, requestId, nowMs)
        }
      }

      // GET /api/v1/reports/clients/{mac}/export
      segments.size == 6 && segments[2] == "reports" && segments[3] == "clients" && segments[5] == "export" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else {
          val mac = validateMacOrNull(segments[4]) ?: return invalidMacError(segments[4], requestId, nowMs)
          handleExportClientUsageReport(mac, queryString, requestId, nowMs)
        }
      }

      // /api/v1/clients/{mac}
      segments.size == 4 && segments[2] == "clients" -> {
        if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
        else {
          val mac = validateMacOrNull(segments[3]) ?: return invalidMacError(segments[3], requestId, nowMs)
          val client = backend.findKnownClient(mac) ?: return clientNotFoundError(mac, requestId, nowMs)
          okResponse(
            JSONObject()
              .put("ok", true)
              .put("request_id", requestId)
              .put("timestamp_ms", nowMs)
              .put("client", RestApiJsonMapper.clientToJson(client, nowMs))
              .toString(),
            authenticated = true,
          )
        }
      }

      // /api/v1/clients/{mac}/{subresource}
      segments.size == 5 && segments[2] == "clients" -> {
        val mac = validateMacOrNull(segments[3]) ?: return invalidMacError(segments[3], requestId, nowMs)
        when (val sub = segments[4]) {
          "usage" -> {
            if (method != "GET") methodNotAllowed(listOf("GET"), requestId, nowMs)
            else {
              val client = backend.findKnownClient(mac) ?: return clientNotFoundError(mac, requestId, nowMs)
              val pol = backend.getPolicyRecord(mac)
              okResponse(RestApiJsonMapper.buildClientUsageJson(client, pol, requestId, nowMs), authenticated = true)
            }
          }
          "policy" -> {
            when (method) {
              "GET" -> {
                val client = backend.findKnownClient(mac)
                val pol = backend.getPolicyRecord(mac)
                if (client == null && pol == null) return clientNotFoundError(mac, requestId, nowMs)
                val schedules = backend.getClientSchedules(mac)
                okResponse(
                  RestApiJsonMapper.buildClientPolicyJson(mac, client, pol, requestId, nowMs, schedules),
                  authenticated = true,
                )
              }
              "PUT" -> handlePutPolicy(mac, req, idempotencyHeader, requestId, nowMs)
              "DELETE" -> {
                val res = backend.resetClientPolicyByMac(mac, "REST:${req.remoteIp}", idempotencyHeader)
                mutationToHttpResponse(res, requestId, nowMs)
              }
              else -> methodNotAllowed(listOf("GET", "PUT", "DELETE"), requestId, nowMs)
            }
          }
          "schedules" -> {
            when (method) {
              "GET" -> {
                val summary = backend.getClientScheduleSummary(mac)
                val windows = backend.getClientSchedules(mac)
                okResponse(
                  RestApiJsonMapper.buildClientSchedulesJson(mac, summary, windows, requestId, nowMs),
                  authenticated = true,
                )
              }
              "PUT" -> handlePutClientSchedules(mac, req, idempotencyHeader, requestId, nowMs)
              "DELETE" -> handleDeleteClientSchedules(mac, req, idempotencyHeader, requestId, nowMs)
              else -> methodNotAllowed(listOf("GET", "PUT", "DELETE"), requestId, nowMs)
            }
          }
          "pause" -> {
            if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
            else handlePauseOrResume(mac, pause = true, req = req, idempotencyHeader = idempotencyHeader, requestId = requestId, nowMs = nowMs)
          }
          "resume" -> {
            if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
            else handlePauseOrResume(mac, pause = false, req = req, idempotencyHeader = idempotencyHeader, requestId = requestId, nowMs = nowMs)
          }
          "allow-reconnect" -> {
            if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
            else handleAllowReconnect(mac, req, idempotencyHeader, requestId, nowMs)
          }
          "credits" -> {
            if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
            else handlePostCredits(mac, req, idempotencyHeader, requestId, nowMs)
          }
          "rename" -> {
            if (method !in setOf("POST", "PUT", "PATCH")) {
              methodNotAllowed(listOf("POST", "PUT", "PATCH"), requestId, nowMs)
            } else {
              handleRenameClient(mac, req, requestId, nowMs)
            }
          }
          "reset-usage" -> {
            if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
            else handleResetClientUsage(mac, req, idempotencyHeader, requestId, nowMs)
          }
          else ->
            errorResponse(
              statusCode = 404,
              statusText = "Not Found",
              code = "NOT_FOUND",
              message = "Unknown client endpoint: /api/v1/clients/{mac}/$sub",
              requestId = requestId,
              nowMs = nowMs,
              authenticated = true,
            )
        }
      }

      // POST /api/v1/clients/{mac}/schedules/override
      segments.size == 6 && segments[2] == "clients" && segments[4] == "schedules" && segments[5] == "override" -> {
        val mac = validateMacOrNull(segments[3]) ?: return invalidMacError(segments[3], requestId, nowMs)
        if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
        else handleOverrideClientSchedule(mac, req, idempotencyHeader, requestId, nowMs)
      }

      // POST /api/v1/clients/{mac}/policy/reset
      segments.size == 6 && segments[2] == "clients" && segments[4] == "policy" && segments[5] == "reset" -> {
        val mac = validateMacOrNull(segments[3]) ?: return invalidMacError(segments[3], requestId, nowMs)
        if (method != "POST") methodNotAllowed(listOf("POST"), requestId, nowMs)
        else handleResetClientPolicy(mac, req, idempotencyHeader, requestId, nowMs)
      }

      // v0.12 DNS, Domain Filtering, and Host Device endpoints
      segments[2] == "dns" || segments[2] == "domains" || segments[2] == "server" -> {
        DnsDomainRestHandler.handleRoute(
          segments = segments,
          method = method,
          queryString = queryString,
          req = req,
          backend = backend,
          requestId = requestId,
          nowMs = nowMs,
        ) ?: errorResponse(
          statusCode = 404,
          statusText = "Not Found",
          code = "NOT_FOUND",
          message = "Unknown endpoint: $pathOnly",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
      }

      else ->
        errorResponse(
          statusCode = 404,
          statusText = "Not Found",
          code = "NOT_FOUND",
          message = "Unknown endpoint: $pathOnly",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    }
    return attachCorsIfAllowed(apiResponse)
  }

  private fun handleGetEvents(
    queryString: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val params = parseQueryParams(queryString)
    val limitRaw = params["limit"]
    val limit =
      if (limitRaw != null) {
        val parsed = limitRaw.toIntOrNull()
        if (parsed == null || parsed !in 1..200) {
          return errorResponse(
            statusCode = 400,
            statusText = "Bad Request",
            code = "INVALID_QUERY",
            message = "Query parameter 'limit' must be an integer between 1 and 200.",
            requestId = requestId,
            nowMs = nowMs,
            authenticated = true,
          )
        }
        parsed
      } else {
        50
      }
    val categoryFilter = params["category"]?.trim()?.uppercase(Locale.US)?.takeIf { it.isNotEmpty() }

    val entries =
      logger.entries.value
        .filter { categoryFilter == null || it.category.equals(categoryFilter, ignoreCase = true) }
        .takeLast(limit)
        .reversed()

    val arr = JSONArray()
    entries.forEach { e ->
      arr.put(
        JSONObject()
          .put("timestamp_ms", e.timestampMs)
          .put("category", e.category)
          .put("message", StructuredDiagnosticLogger.redactCredentials(e.line))
      )
    }
    return okResponse(
      JSONObject()
        .put("ok", true)
        .put("request_id", requestId)
        .put("timestamp_ms", nowMs)
        .put("count", arr.length())
        .put("events", arr)
        .toString(),
      authenticated = true,
    )
  }

  private suspend fun handlePauseOrResume(
    mac: String,
    pause: Boolean,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) {
        JSONObject()
      } else {
        parseJsonObjectOrNull(req.body)
          ?: return invalidJsonError(requestId, nowMs)
      }
    val opId = extractOperationId(idempotencyHeader, obj)
    val reason =
      obj.optString("reason", "").trim().take(80).ifBlank {
        if (pause) "rest_pause" else "rest_resume"
      }
    val caller = "REST:${req.remoteIp}"

    val res =
      if (pause) backend.pauseClientByMac(mac, caller, reason, opId)
      else backend.resumeClientByMac(mac, caller, reason, opId)

    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handlePostCredits(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (req.body.isBlank()) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_BODY",
        message = "JSON body is required with 'data_mb' and/or 'time_minutes'.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val obj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)

    val dataMb: Long? =
      if (obj.has("data_mb") && !obj.isNull("data_mb")) {
        val rawVal = obj.opt("data_mb")
        val v = (rawVal as? Number)?.toLong() ?: rawVal?.toString()?.toLongOrNull()
        if (v == null || rawVal is Boolean || v !in 1L..1_048_576L) {
          return unprocessableRangeError("data_mb", "must be integer between 1 and 1048576 MB", requestId, nowMs)
        }
        v
      } else null

    val timeMinutes: Int? =
      if (obj.has("time_minutes") && !obj.isNull("time_minutes")) {
        val rawVal = obj.opt("time_minutes")
        val v = (rawVal as? Number)?.toInt() ?: rawVal?.toString()?.toIntOrNull()
        if (v == null || rawVal is Boolean || v !in 1..525_600) {
          return unprocessableRangeError("time_minutes", "must be integer between 1 and 525600 minutes", requestId, nowMs)
        }
        v
      } else null

    if (dataMb == null && timeMinutes == null) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_FIELDS",
        message = "Provide at least one positive field: 'data_mb' or 'time_minutes'.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }

    val opId = extractOperationId(idempotencyHeader, obj)
    val res =
      backend.grantClientCreditsByMac(
        mac = mac,
        addDataMb = dataMb,
        addTimeMinutes = timeMinutes,
        caller = "REST:${req.remoteIp}",
        operationId = opId,
      )
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handlePutPolicy(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (req.body.isBlank()) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_BODY",
        message = "JSON body is required.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val obj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)

    val quotaMb: Long? =
      if (obj.has("quota_mb") && !obj.isNull("quota_mb")) {
        val rawVal = obj.opt("quota_mb")
        val v = (rawVal as? Number)?.toLong() ?: rawVal?.toString()?.toLongOrNull()
        if (v == null || rawVal is Boolean || v !in 0L..1_048_576L) {
          return unprocessableRangeError("quota_mb", "must be null or integer between 0 (unlimited) and 1048576 MB", requestId, nowMs)
        }
        v.takeIf { it > 0L }
      } else null

    val timeMinutes: Int? =
      if (obj.has("time_minutes") && !obj.isNull("time_minutes")) {
        val rawVal = obj.opt("time_minutes")
        val v = (rawVal as? Number)?.toInt() ?: rawVal?.toString()?.toIntOrNull()
        if (v == null || rawVal is Boolean || v !in 0..525_600) {
          return unprocessableRangeError("time_minutes", "must be null or integer between 0 (unlimited) and 525600 minutes", requestId, nowMs)
        }
        v.takeIf { it > 0 }
      } else null

    val enabledExplicit = obj.has("enabled") && !obj.isNull("enabled")
    val enabled: Boolean =
      if (enabledExplicit) {
        val rawEnabled = obj.opt("enabled")
        if (rawEnabled !is Boolean) {
          return unprocessableRangeError("enabled", "must be boolean true or false", requestId, nowMs)
        }
        rawEnabled
      } else true

    val opId = extractOperationId(idempotencyHeader, obj)
    val res =
      backend.putClientPolicyByMac(
        mac = mac,
        quotaMb = quotaMb,
        timeMinutes = timeMinutes,
        enabled = enabled,
        caller = "REST:${req.remoteIp}",
        operationId = opId,
        enabledExplicitlySet = enabledExplicit,
      )
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handleRenameClient(
    mac: String,
    req: HttpRequestData,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (req.body.isBlank()) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_BODY",
        message = "JSON body is required with 'custom_name'.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val obj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val fieldName =
      when {
        obj.has("custom_name") -> "custom_name"
        obj.has("name") -> "name"
        obj.has("device_name") -> "device_name"
        else -> null
      }
        ?: return errorResponse(
          statusCode = 400,
          statusText = "Bad Request",
          code = "MISSING_FIELDS",
          message = "Provide 'custom_name' (empty or null clears custom alias).",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )

    val rawCustom =
      if (obj.isNull(fieldName)) ""
      else {
        val rawVal = obj.opt(fieldName)
        if (rawVal is Boolean || rawVal is Number || rawVal is JSONObject || rawVal is JSONArray) {
          return unprocessableRangeError(fieldName, "must be a string or null", requestId, nowMs)
        }
        obj.optString(fieldName, "")
      }

    val res = backend.renameClientByMac(mac, rawCustom, "REST:${req.remoteIp}")
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handleResetClientUsage(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) JSONObject()
      else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)
    val res = backend.resetClientUsageBaselineByMac(mac, "REST:${req.remoteIp}", opId)
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handleResetClientPolicy(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) JSONObject()
      else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)
    val res = backend.resetClientPolicyByMac(mac, "REST:${req.remoteIp}", opId)
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handleAllowReconnect(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) JSONObject()
      else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)
    val res = backend.allowOfflineReconnect(mac, "REST:${req.remoteIp}", opId)
    return mutationToHttpResponse(res, requestId, nowMs)
  }

  private suspend fun handlePutClientSchedules(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (req.body.isBlank()) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_BODY",
        message = "JSON body is required with 'schedules' array or single schedule object.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val obj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)

    val rawArray =
      when {
        obj.has("schedules") -> {
          val arr = obj.optJSONArray("schedules")
            ?: return unprocessableRangeError("schedules", "must be a JSON array", requestId, nowMs)
          arr
        }
        obj.has("windows") -> {
          val arr = obj.optJSONArray("windows")
            ?: return unprocessableRangeError("windows", "must be a JSON array", requestId, nowMs)
          arr
        }
        else -> JSONArray().put(obj)
      }

    if (rawArray.length() > 16) {
      return unprocessableRangeError("schedules", "cannot exceed 16 schedule windows per client", requestId, nowMs)
    }

    val parsedWindows = ArrayList<ScheduleWindow>(rawArray.length())
    for (i in 0 until rawArray.length()) {
      val item = rawArray.optJSONObject(i)
        ?: return unprocessableRangeError("schedules[$i]", "must be a JSON object", requestId, nowMs)
      val id = item.optString("id", "").trim().ifBlank { "sched-${i + 1}-${mac.takeLast(5).replace(":", "")}" }
      val enabled = if (item.has("enabled") && !item.isNull("enabled")) {
        val raw = item.opt("enabled")
        if (raw !is Boolean) {
          return unprocessableRangeError("schedules[$i].enabled", "must be boolean", requestId, nowMs)
        }
        raw
      } else {
        true
      }
      val fullDay24h = if (item.has("full_day_24h") && !item.isNull("full_day_24h")) {
        item.optBoolean("full_day_24h", false)
      } else {
        false
      }
      val label = item.optString("label", "").trim().take(48)
      val startTime = item.optString("start_time", "").trim()
      val endTime = item.optString("end_time", "").trim()
      val tzRaw = item.optString("timezone", "").trim().ifBlank { TimeZone.getDefault().id }
      val tzValid = ScheduleEvaluator.normalizeTimezoneId(tzRaw)
        ?: return unprocessableRangeError("schedules[$i].timezone", "must be a valid IANA timezone id", requestId, nowMs)

      val daysArr = item.optJSONArray("days_of_week")
      val days = LinkedHashSet<Int>()
      if (daysArr == null) {
        return unprocessableRangeError("schedules[$i].days_of_week", "must be a non-empty array of integers 1..7", requestId, nowMs)
      }
      for (dIdx in 0 until daysArr.length()) {
        val rawDay = daysArr.opt(dIdx)
        val dayNum = (rawDay as? Number)?.toInt() ?: rawDay?.toString()?.toIntOrNull()
        if (dayNum == null || rawDay is Boolean || dayNum !in 1..7) {
          return unprocessableRangeError("schedules[$i].days_of_week", "entries must be integers 1..7 (Mon..Sun)", requestId, nowMs)
        }
        days.add(dayNum)
      }

      val overrideUntilMs =
        if (item.has("override_until_ms") && !item.isNull("override_until_ms")) {
          item.optLong("override_until_ms", 0L).takeIf { it > 0L }
        } else {
          null
        }
      val overrideReason = item.optString("override_reason", "").trim().takeIf { it.isNotEmpty() }

      parsedWindows.add(
        ScheduleWindow(
          id = id,
          mac = mac,
          enabled = enabled,
          label = label,
          startTime = startTime,
          endTime = endTime,
          fullDay24h = fullDay24h,
          daysOfWeek = days,
          timezoneId = tzValid,
          overrideUntilMs = overrideUntilMs,
          overrideReason = overrideReason,
          createdAtMs = item.optLong("created_at_ms", 0L),
          updatedAtMs = nowMs,
        ),
      )
    }

    val validationErr = ScheduleEvaluator.validateWindows(parsedWindows)
    if (validationErr != null) {
      return errorResponse(
        statusCode = 422,
        statusText = "Unprocessable Entity",
        code = validationErr.code,
        message = validationErr.message,
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }

    val res = backend.putClientSchedules(mac, parsedWindows, "REST:${req.remoteIp}", opId)
    val windows = backend.getClientSchedules(mac)
    return scheduleMutationToHttpResponse(res, windows, requestId, nowMs)
  }

  private suspend fun handleDeleteClientSchedules(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) JSONObject()
      else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)
    val res = backend.deleteClientSchedules(mac, "REST:${req.remoteIp}", opId)
    val windows = backend.getClientSchedules(mac)
    return scheduleMutationToHttpResponse(res, windows, requestId, nowMs)
  }

  private suspend fun handleOverrideClientSchedule(
    mac: String,
    req: HttpRequestData,
    idempotencyHeader: String?,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val obj =
      if (req.body.isBlank()) JSONObject()
      else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    val opId = extractOperationId(idempotencyHeader, obj)
    val clear = obj.optBoolean("clear", false)
    val minutes =
      if (clear) {
        null
      } else if (obj.has("override_minutes") && !obj.isNull("override_minutes")) {
        val raw = obj.opt("override_minutes")
        val v = (raw as? Number)?.toInt() ?: raw?.toString()?.toIntOrNull()
        if (v == null || raw is Boolean || v !in 1..1440) {
          return unprocessableRangeError("override_minutes", "must be integer between 1 and 1440 minutes", requestId, nowMs)
        }
        v
      } else {
        60
      }
    val reason = obj.optString("reason", "").trim().take(80).takeIf { it.isNotEmpty() }
    val res = backend.overrideClientSchedule(mac, minutes, reason, "REST:${req.remoteIp}", opId)
    val windows = backend.getClientSchedules(mac)
    return scheduleMutationToHttpResponse(res, windows, requestId, nowMs)
  }

  private fun scheduleMutationToHttpResponse(
    res: ScheduleMutationResult,
    windows: List<ScheduleWindow>,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData =
    HttpResponseData(
      statusCode = res.httpStatus,
      statusText = httpStatusText(res.httpStatus),
      jsonBody = RestApiJsonMapper.scheduleMutationToJson(res, windows, requestId, nowMs),
      authenticated = true,
      note = "schedule:${res.clientMac}:${res.httpStatus}",
    )

  private data class ParsedReportRangeQuery(
    val days: Int?,
    val fromDate: String?,
    val toDate: String?,
    val format: String,
  )

  private fun parseReportRangeQuery(
    queryString: String,
    requestId: String,
    nowMs: Long,
    requireFormat: Boolean = false,
  ): Pair<ParsedReportRangeQuery?, HttpResponseData?> {
    val params = parseQueryParams(queryString)
    val fromRaw = params["from"]?.let { decodePathSegmentOnceOrNull(it) }?.trim()?.takeIf { it.isNotEmpty() }
    val toRaw = params["to"]?.let { decodePathSegmentOnceOrNull(it) }?.trim()?.takeIf { it.isNotEmpty() }
    if (params.containsKey("from") && (fromRaw == null || !UsageReportRepository.isValidDateString(fromRaw))) {
      return null to
        errorResponse(
          statusCode = 400,
          statusText = "Bad Request",
          code = "INVALID_QUERY",
          message = "Query parameter 'from' must be a valid YYYY-MM-DD date.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    }
    if (params.containsKey("to") && (toRaw == null || !UsageReportRepository.isValidDateString(toRaw))) {
      return null to
        errorResponse(
          statusCode = 400,
          statusText = "Bad Request",
          code = "INVALID_QUERY",
          message = "Query parameter 'to' must be a valid YYYY-MM-DD date.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    }
    val daysRaw = params["days"]?.trim()
    val days =
      if (daysRaw != null) {
        val d = daysRaw.toIntOrNull()
        if (d == null || d !in 1..365) {
          return null to
            errorResponse(
              statusCode = 400,
              statusText = "Bad Request",
              code = "INVALID_QUERY",
              message = "Query parameter 'days' must be an integer between 1 and 365.",
              requestId = requestId,
              nowMs = nowMs,
              authenticated = true,
            )
        }
        d
      } else if (fromRaw == null && toRaw == null) {
        30
      } else {
        null
      }

    val format = (params["format"]?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() } ?: "csv")
    if (requireFormat && format !in setOf("csv", "json")) {
      return null to
        errorResponse(
          statusCode = 400,
          statusText = "Bad Request",
          code = "INVALID_QUERY",
          message = "Query parameter 'format' must be 'csv' or 'json'.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    }
    return ParsedReportRangeQuery(days = days, fromDate = fromRaw, toDate = toRaw, format = format) to null
  }

  private suspend fun handleGetUsageSummaryReport(
    queryString: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val (parsed, errResp) = parseReportRangeQuery(queryString, requestId, nowMs)
    if (errResp != null || parsed == null) return errResp!!
    val summary =
      runCatching {
        backend.getUsageSummaryReport(days = parsed.days, fromDate = parsed.fromDate, toDate = parsed.toDate)
      }.getOrElse {
        return errorResponse(
          statusCode = 503,
          statusText = "Service Unavailable",
          code = "REPORTS_UNAVAILABLE",
          message = "Usage report repository is not initialized.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
      }
    val json =
      UsageReportRepository.summaryReportToJson(summary).apply {
        put("ok", true)
        put("request_id", requestId)
        put("timestamp_ms", nowMs)
      }
    return okResponse(json.toString(), authenticated = true)
  }

  private suspend fun handleGetClientUsageReport(
    mac: String,
    queryString: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val (parsed, errResp) = parseReportRangeQuery(queryString, requestId, nowMs)
    if (errResp != null || parsed == null) return errResp!!
    val report =
      backend.getClientUsageReport(mac = mac, days = parsed.days, fromDate = parsed.fromDate, toDate = parsed.toDate)
        ?: return errorResponse(
          statusCode = 503,
          statusText = "Service Unavailable",
          code = "REPORTS_UNAVAILABLE",
          message = "Usage report repository is not initialized.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    val json =
      UsageReportRepository.clientReportToJson(report).apply {
        put("ok", true)
        put("request_id", requestId)
        put("timestamp_ms", nowMs)
      }
    return okResponse(json.toString(), authenticated = true)
  }

  private suspend fun handleExportClientUsageReport(
    mac: String,
    queryString: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val (parsed, errResp) = parseReportRangeQuery(queryString, requestId, nowMs, requireFormat = true)
    if (errResp != null || parsed == null) return errResp!!
    val report =
      backend.getClientUsageReport(mac = mac, days = parsed.days, fromDate = parsed.fromDate, toDate = parsed.toDate)
        ?: return errorResponse(
          statusCode = 503,
          statusText = "Service Unavailable",
          code = "REPORTS_UNAVAILABLE",
          message = "Usage report repository is not initialized.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = true,
        )
    val safeMacName = mac.replace(':', '-')
    val baseFilename = "usage-$safeMacName-${report.window.fromDate}-to-${report.window.toDate}"
    return if (parsed.format == "json") {
      HttpResponseData(
        statusCode = 200,
        statusText = "OK",
        jsonBody = UsageReportRepository.exportClientReportJson(report),
        contentType = "application/json; charset=utf-8",
        extraHeaders =
          mapOf("Content-Disposition" to "attachment; filename=\"$baseFilename.json\""),
        authenticated = true,
        note = "report_export_json:$mac",
      )
    } else {
      HttpResponseData(
        statusCode = 200,
        statusText = "OK",
        jsonBody = UsageReportRepository.exportClientReportCsv(report),
        contentType = "text/csv; charset=utf-8",
        extraHeaders =
          mapOf("Content-Disposition" to "attachment; filename=\"$baseFilename.csv\""),
        authenticated = true,
        note = "report_export_csv:$mac",
      )
    }
  }

  private suspend fun handlePutEnforcementMode(
    req: HttpRequestData,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (req.body.isBlank()) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_BODY",
        message = "JSON body is required with 'mode' ('AUTO', 'SAMSUNG_NATIVE', or 'APP_MANAGED').",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val obj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
    if (!obj.has("mode") || obj.isNull("mode")) {
      return errorResponse(
        statusCode = 400,
        statusText = "Bad Request",
        code = "MISSING_FIELDS",
        message = "Provide 'mode': 'AUTO', 'SAMSUNG_NATIVE', or 'APP_MANAGED'.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = true,
      )
    }
    val rawVal = obj.opt("mode")
    if (rawVal !is String) {
      return unprocessableRangeError("mode", "must be one of AUTO, SAMSUNG_NATIVE, APP_MANAGED", requestId, nowMs)
    }
    val modeName = rawVal.trim().uppercase(Locale.US)
    val parsedMode =
      LimitEnforcementMode.entries.firstOrNull { it.wireName == modeName || it.name == modeName }
        ?: return unprocessableRangeError("mode", "must be one of AUTO, SAMSUNG_NATIVE, APP_MANAGED", requestId, nowMs)

    val resolved = backend.setLimitEnforcementMode(parsedMode, caller = "REST:${req.remoteIp}")
    return okResponse(
      JSONObject()
        .put("ok", true)
        .put("request_id", requestId)
        .put("timestamp_ms", nowMs)
        .put("limit_enforcement", RestApiJsonMapper.limitEnforcementToJson(resolved))
        .toString(),
      authenticated = true,
    )
  }

  private fun mutationToHttpResponse(
    res: PolicyMutationResult,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    if (!res.ok && res.errorCode == "CLIENT_NOT_FOUND") {
      return clientNotFoundError(res.clientMac, requestId, nowMs)
    }
    val code = res.httpStatus
    return HttpResponseData(
      statusCode = code,
      statusText = httpStatusText(code),
      jsonBody = RestApiJsonMapper.mutationToJson(res, requestId, nowMs),
      authenticated = true,
      note = "${res.errorCode ?: res.enforcementVerdict.wireName} op=${res.operationId.take(8)}",
    )
  }

  private fun validateMacOrNull(raw: String): String? {
    val decoded = decodePathSegmentOnceOrNull(raw) ?: return null
    val clean = decoded.lowercase(Locale.US)
    return if (MAC_REGEX.matches(clean)) clean else null
  }

  private fun parseJsonObjectOrNull(raw: String): JSONObject? =
    runCatching { JSONObject(raw) }.getOrNull()

  private fun extractOperationId(headerVal: String?, bodyObj: JSONObject): String? {
    val fromBody = bodyObj.optString("operation_id", "").trim().takeIf { it.isNotEmpty() }
    return (headerVal ?: fromBody)?.take(96)
  }

  private fun headerIgnoreCase(headers: Map<String, String>, target: String): String? =
    headers.entries.firstOrNull { it.key.equals(target, ignoreCase = true) }?.value

  private fun parseQueryParams(query: String): Map<String, String> {
    if (query.isBlank()) return emptyMap()
    val out = LinkedHashMap<String, String>()
    query.split('&').forEach { part ->
      val idx = part.indexOf('=')
      if (idx > 0) {
        val k = part.substring(0, idx)
        val v = part.substring(idx + 1)
        out[k] = v
      }
    }
    return out
  }

  private fun okResponse(
    json: String,
    authenticated: Boolean,
  ): HttpResponseData =
    HttpResponseData(
      statusCode = 200,
      statusText = "OK",
      jsonBody = json,
      authenticated = authenticated,
    )

  private fun invalidMacError(mac: String, requestId: String, nowMs: Long): HttpResponseData =
    errorResponse(
      statusCode = 400,
      statusText = "Bad Request",
      code = "INVALID_MAC",
      message = "Malformed MAC address '$mac'. Expected aa:bb:cc:dd:ee:ff.",
      requestId = requestId,
      nowMs = nowMs,
      authenticated = true,
    )

  private fun invalidJsonError(requestId: String, nowMs: Long): HttpResponseData =
    errorResponse(
      statusCode = 400,
      statusText = "Bad Request",
      code = "INVALID_JSON",
      message = "Request body must be a valid JSON object.",
      requestId = requestId,
      nowMs = nowMs,
      authenticated = true,
    )

  private fun clientNotFoundError(mac: String, requestId: String, nowMs: Long): HttpResponseData =
    errorResponse(
      statusCode = 404,
      statusText = "Not Found",
      code = "CLIENT_NOT_FOUND",
      message = "Client '$mac' is not in the connected or known hotspot client registry.",
      requestId = requestId,
      nowMs = nowMs,
      authenticated = true,
    )

  private fun unprocessableRangeError(
    field: String,
    detail: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData =
    errorResponse(
      statusCode = 422,
      statusText = "Unprocessable Entity",
      code = "INVALID_RANGE",
      message = "Field '$field' $detail.",
      requestId = requestId,
      nowMs = nowMs,
      authenticated = true,
    )

  private fun methodNotAllowed(
    allowed: List<String>,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData =
    errorResponse(
      statusCode = 405,
      statusText = "Method Not Allowed",
      code = "METHOD_NOT_ALLOWED",
      message = "Allowed method(s): ${allowed.joinToString(", ")}",
      requestId = requestId,
      nowMs = nowMs,
      extraHeaders = mapOf("Allow" to allowed.joinToString(", ")),
      authenticated = true,
    )

  private fun errorResponse(
    statusCode: Int,
    statusText: String,
    code: String,
    message: String,
    requestId: String,
    nowMs: Long,
    extraHeaders: Map<String, String> = emptyMap(),
    authenticated: Boolean = false,
    note: String = code,
  ): HttpResponseData {
    val json =
      JSONObject()
        .put("ok", false)
        .put("request_id", requestId)
        .put("timestamp_ms", nowMs)
        .put(
          "error",
          JSONObject()
            .put("code", code)
            .put("message", message),
        )
        .toString()
    return HttpResponseData(
      statusCode = statusCode,
      statusText = statusText,
      jsonBody = json,
      extraHeaders = extraHeaders,
      authenticated = authenticated,
      note = note,
    )
  }

  private fun handleStaticWebGet(
    pathOnly: String,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val relativePath =
      when (pathOnly) {
        "/", "/index.html", "/hotspot-panel.html" -> "index.html"
        else -> sanitizeWebAssetPath(pathOnly)
      }
        ?: return errorResponse(
          statusCode = 400,
          statusText = "Bad Request",
          code = "INVALID_PATH",
          message = "Invalid static asset path.",
          requestId = requestId,
          nowMs = nowMs,
          authenticated = false,
        )

    val asset = webAssetProvider?.invoke(relativePath)
    if (asset != null) {
      val headers =
        LinkedHashMap<String, String>().apply {
          put("Referrer-Policy", "no-referrer")
          put("X-Frame-Options", "DENY")
          put("Cache-Control", "no-cache, must-revalidate")
          if (asset.contentType.startsWith("text/html")) {
            put(
              "Content-Security-Policy",
              "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            )
          }
        }
      return HttpResponseData(
        statusCode = 200,
        statusText = "OK",
        jsonBody = "",
        bodyBytes = asset.bytes,
        contentType = asset.contentType,
        extraHeaders = headers,
        authenticated = false,
        note = "web_asset:$relativePath",
      )
    }

    if (relativePath == "index.html") {
      val fallbackHtml = dashboardHtmlProvider()
      if (!fallbackHtml.isNullOrBlank()) {
        return HttpResponseData(
          statusCode = 200,
          statusText = "OK",
          jsonBody = fallbackHtml,
          contentType = "text/html; charset=utf-8",
          extraHeaders =
            mapOf(
              "Content-Security-Policy" to
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
              "Referrer-Policy" to "no-referrer",
              "X-Frame-Options" to "DENY",
            ),
          authenticated = false,
          note = "dashboard_html_fallback",
        )
      }
      return errorResponse(
        statusCode = 503,
        statusText = "Service Unavailable",
        code = "DASHBOARD_UNAVAILABLE",
        message = "Web dashboard asset web/index.html is not available.",
        requestId = requestId,
        nowMs = nowMs,
        authenticated = false,
      )
    }

    if (relativePath == "favicon.ico") {
      return HttpResponseData(
        statusCode = 204,
        statusText = "No Content",
        jsonBody = "",
        authenticated = false,
        note = "favicon_empty",
      )
    }

    return errorResponse(
      statusCode = 404,
      statusText = "Not Found",
      code = "NOT_FOUND",
      message = "Static asset not found: $pathOnly",
      requestId = requestId,
      nowMs = nowMs,
      authenticated = false,
    )
  }

  private suspend fun handleAuthRoute(
    segments: List<String>,
    method: String,
    req: HttpRequestData,
    requestId: String,
    nowMs: Long,
  ): HttpResponseData {
    val sub = segments.drop(3).joinToString("/")
    return when (sub) {
      "session" -> {
        if (method != "GET") return methodNotAllowed(listOf("GET"), requestId, nowMs)
        val mgr = browserSessionManager
        val cookieVal = BrowserSessionManager.parseCookieValue(headerIgnoreCase(req.headers, "Cookie"))
        val session = mgr?.verifySessionCookie(cookieVal)
        val pwdStatus = masterPasswordManager?.getStatus(req.remoteIp, nowMs)
        val https = isHttpsRequest(req)
        val transportMode = if (https) "https" else "http_plaintext_lan"
        val transportWarning =
          if (https) "HTTPS active; Secure session cookies enabled."
          else "Local HTTP without TLS: cookies use HttpOnly + SameSite=Strict + X-CSRF-Token, not transport encryption."

        if (session != null) {
          val remSec = ((session.expiresAtMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
          okResponse(
            JSONObject()
              .put("ok", true)
              .put("request_id", requestId)
              .put("timestamp_ms", nowMs)
              .put("app_version", BuildConfig.VERSION_NAME)
              .put("authenticated", true)
              .put("session_id", session.sessionId)
              .put("browser_label", session.browserLabel)
              .put("csrf_token", session.csrfToken)
              .put("expires_at_ms", session.expiresAtMs)
              .put("remaining_seconds", remSec)
              .put("master_password_configured", pwdStatus?.configured ?: false)
              .put("master_password_lockout_active", pwdStatus?.lockoutActive ?: false)
              .put("master_password_retry_after_seconds", pwdStatus?.retryAfterSeconds ?: 0)
              .put("transport_mode", transportMode)
              .put("transport_warning", transportWarning)
              .toString(),
            authenticated = true,
          )
        } else {
          okResponse(
            JSONObject()
              .put("ok", true)
              .put("request_id", requestId)
              .put("timestamp_ms", nowMs)
              .put("app_version", BuildConfig.VERSION_NAME)
              .put("authenticated", false)
              .put("pairing_required", mgr != null)
              .put("master_password_configured", pwdStatus?.configured ?: false)
              .put("master_password_lockout_active", pwdStatus?.lockoutActive ?: false)
              .put("master_password_retry_after_seconds", pwdStatus?.retryAfterSeconds ?: 0)
              .put("transport_mode", transportMode)
              .put("transport_warning", transportWarning)
              .toString(),
            authenticated = false,
          )
        }
      }

      "password" -> {
        if (method != "POST") return methodNotAllowed(listOf("POST"), requestId, nowMs)
        if (!isSameOriginIfPresent(req)) {
          return errorResponse(
            statusCode = 403,
            statusText = "Forbidden",
            code = "CSRF_ORIGIN_MISMATCH",
            message = "Cross-origin password login rejected.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }
        val mgr =
          browserSessionManager
            ?: return errorResponse(
              statusCode = 503,
              statusText = "Service Unavailable",
              code = "PAIRING_UNAVAILABLE",
              message = "Browser session manager is not enabled.",
              requestId = requestId,
              nowMs = nowMs,
            )
        val pwdMgr =
          masterPasswordManager
            ?: return errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "PASSWORD_NOT_CONFIGURED",
              message = "Master password login is not configured in Galaxy Hotspot Manager.",
              requestId = requestId,
              nowMs = nowMs,
            )

        val bodyObj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
        val rawPasswordVal = bodyObj.opt("password")
        if (!bodyObj.has("password") || bodyObj.isNull("password") || rawPasswordVal !is String || rawPasswordVal.isEmpty()) {
          return errorResponse(
            statusCode = 400,
            statusText = "Bad Request",
            code = "MISSING_FIELDS",
            message = "Provide administrator password.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }
        val label = bodyObj.optString("browser_label", "").trim().takeIf { it.isNotEmpty() }
        val chars = rawPasswordVal.toCharArray()
        val authOutcome =
          try {
            pwdMgr.verifyAndAuthenticate(req.remoteIp, chars, nowMs)
          } finally {
            chars.fill('\u0000')
          }

        when (authOutcome) {
          MasterPasswordAuthResult.NotConfigured ->
            errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "PASSWORD_NOT_CONFIGURED",
              message = "Master password login is not configured in Galaxy Hotspot Manager.",
              requestId = requestId,
              nowMs = nowMs,
            )

          is MasterPasswordAuthResult.RateLimited -> {
            logger.logInfo("REST_AUTH_FAIL", "master_password_rate_limited ip=${req.remoteIp} retryAfter=${authOutcome.retryAfterSeconds}s")
            errorResponse(
              statusCode = 429,
              statusText = "Too Many Requests",
              code = "RATE_LIMITED",
              message = "Too many failed password attempts. Retry in ${authOutcome.retryAfterSeconds}s.",
              requestId = requestId,
              nowMs = nowMs,
              extraHeaders = mapOf("Retry-After" to authOutcome.retryAfterSeconds.toString()),
              note = "password_rate_limited",
            )
          }

          MasterPasswordAuthResult.InvalidPassword -> {
            logger.logInfo("REST_AUTH_FAIL", "master_password_invalid ip=${req.remoteIp}")
            errorResponse(
              statusCode = 401,
              statusText = "Unauthorized",
              code = "INVALID_PASSWORD",
              message = "Incorrect administrator password.",
              requestId = requestId,
              nowMs = nowMs,
              note = "password_invalid",
            )
          }

          MasterPasswordAuthResult.Verified -> {
            val ua = headerIgnoreCase(req.headers, "User-Agent")
            val issued = mgr.issueDirectSession(req.remoteIp, ua, label)
            val secureAttr = if (isHttpsRequest(req)) "; Secure" else ""
            val setCookie =
              "${BrowserSessionManager.SESSION_COOKIE_NAME}=${issued.rawCookieToken}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${issued.ttlSeconds}$secureAttr"
            logger.logInfo("REST_PAIR", "Authenticated via master password session=${issued.sessionId} (${issued.browserLabel}) ip=${req.remoteIp}")
            HttpResponseData(
              statusCode = 200,
              statusText = "OK",
              jsonBody =
                JSONObject()
                  .put("ok", true)
                  .put("request_id", requestId)
                  .put("timestamp_ms", nowMs)
                  .put("status", "APPROVED")
                  .put("auth_method", "master_password")
                  .put("authenticated", true)
                  .put("session_id", issued.sessionId)
                  .put("browser_label", issued.browserLabel)
                  .put("csrf_token", issued.csrfToken)
                  .put("expires_at_ms", issued.expiresAtMs)
                  .put("remaining_seconds", issued.ttlSeconds)
                  .toString(),
              setCookies = listOf(setCookie),
              authenticated = true,
              note = "master_password_session_issued",
            )
          }
        }
      }

      "pair/request" -> {
        if (method != "POST") return methodNotAllowed(listOf("POST"), requestId, nowMs)
        if (!isSameOriginIfPresent(req)) {
          return errorResponse(
            statusCode = 403,
            statusText = "Forbidden",
            code = "CSRF_ORIGIN_MISMATCH",
            message = "Cross-origin browser pairing request rejected.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }
        val mgr =
          browserSessionManager
            ?: return errorResponse(
              statusCode = 503,
              statusText = "Service Unavailable",
              code = "PAIRING_UNAVAILABLE",
              message = "Browser pairing manager is not enabled.",
              requestId = requestId,
              nowMs = nowMs,
            )

        val bodyObj =
          if (req.body.isBlank()) JSONObject()
          else parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
        val label = bodyObj.optString("browser_label", "").trim().takeIf { it.isNotEmpty() }
        val ua = headerIgnoreCase(req.headers, "User-Agent")
        val created = mgr.requestPairing(req.remoteIp, ua, label)
        logger.logInfo(
          "REST_PAIR",
          "Pairing requested pairId=${created.pairId} ip=${req.remoteIp} label=${created.browserLabel}",
        )
        val remSec = ((created.expiresAtMs - System.currentTimeMillis()) / 1000L).coerceAtLeast(1L)
        okResponse(
          JSONObject()
            .put("ok", true)
            .put("request_id", requestId)
            .put("timestamp_ms", nowMs)
            .put("status", "PENDING")
            .put("pair_id", created.pairId)
            .put("pair_secret", created.pairSecret)
            .put("verification_code", created.verificationCode)
            .put("browser_label", created.browserLabel)
            .put("expires_at_ms", created.expiresAtMs)
            .put("remaining_seconds", remSec)
            .toString(),
          authenticated = false,
        )
      }

      "pair/claim" -> {
        if (method != "POST") return methodNotAllowed(listOf("POST"), requestId, nowMs)
        if (!isSameOriginIfPresent(req)) {
          return errorResponse(
            statusCode = 403,
            statusText = "Forbidden",
            code = "CSRF_ORIGIN_MISMATCH",
            message = "Cross-origin pairing claim rejected.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }
        val mgr =
          browserSessionManager
            ?: return errorResponse(
              statusCode = 503,
              statusText = "Service Unavailable",
              code = "PAIRING_UNAVAILABLE",
              message = "Browser pairing manager is not enabled.",
              requestId = requestId,
              nowMs = nowMs,
            )
        val bodyObj = parseJsonObjectOrNull(req.body) ?: return invalidJsonError(requestId, nowMs)
        val pairId = bodyObj.optString("pair_id", "").trim()
        val pairSecret = bodyObj.optString("pair_secret", "").trim()
        if (pairId.isEmpty() || pairSecret.isEmpty()) {
          return errorResponse(
            statusCode = 400,
            statusText = "Bad Request",
            code = "MISSING_FIELDS",
            message = "Provide 'pair_id' and 'pair_secret'.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }

        when (val outcome = mgr.claimPairing(pairId, pairSecret, req.remoteIp)) {
          is PairingClaimOutcome.Pending ->
            okResponse(
              JSONObject()
                .put("ok", true)
                .put("request_id", requestId)
                .put("timestamp_ms", nowMs)
                .put("status", "PENDING")
                .put("authenticated", false)
                .put("expires_at_ms", outcome.expiresAtMs)
                .put("remaining_seconds", outcome.remainingSeconds)
                .toString(),
              authenticated = false,
            )

          PairingClaimOutcome.Denied ->
            errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "PAIRING_DENIED",
              message = "Browser pairing request was denied in Galaxy Hotspot Manager.",
              requestId = requestId,
              nowMs = nowMs,
            )

          PairingClaimOutcome.ExpiredOrUnknown ->
            errorResponse(
              statusCode = 404,
              statusText = "Not Found",
              code = "PAIRING_EXPIRED",
              message = "Pairing request expired or was not found. Request a new code.",
              requestId = requestId,
              nowMs = nowMs,
            )

          PairingClaimOutcome.UnauthorizedClaim ->
            errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "PAIRING_CLAIM_INVALID",
              message = "Pairing claim secret or client IP does not match.",
              requestId = requestId,
              nowMs = nowMs,
            )

          is PairingClaimOutcome.ApprovedIssued -> {
            val secureAttr = if (isHttpsRequest(req)) "; Secure" else ""
            val setCookie =
              "${BrowserSessionManager.SESSION_COOKIE_NAME}=${outcome.rawCookieToken}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${outcome.ttlSeconds}$secureAttr"
            logger.logInfo(
              "REST_PAIR",
              "Approved browser session ${outcome.sessionId} (${outcome.browserLabel}) ip=${req.remoteIp}",
            )
            HttpResponseData(
              statusCode = 200,
              statusText = "OK",
              jsonBody =
                JSONObject()
                  .put("ok", true)
                  .put("request_id", requestId)
                  .put("timestamp_ms", nowMs)
                  .put("status", "APPROVED")
                  .put("authenticated", true)
                  .put("session_id", outcome.sessionId)
                  .put("browser_label", outcome.browserLabel)
                  .put("csrf_token", outcome.csrfToken)
                  .put("expires_at_ms", outcome.expiresAtMs)
                  .put("remaining_seconds", outcome.ttlSeconds)
                  .toString(),
              setCookies = listOf(setCookie),
              authenticated = true,
              note = "pairing_session_issued",
            )
          }
        }
      }

      "logout" -> {
        if (method != "POST") return methodNotAllowed(listOf("POST"), requestId, nowMs)
        val mgr = browserSessionManager
        val cookieVal = BrowserSessionManager.parseCookieValue(headerIgnoreCase(req.headers, "Cookie"))
        val session = mgr?.verifySessionCookie(cookieVal)
        val bearerOk = tokenManager.verifyBearerHeader(headerIgnoreCase(req.headers, "Authorization"))
        if (session == null && !bearerOk) {
          return errorResponse(
            statusCode = 401,
            statusText = "Unauthorized",
            code = "UNAUTHORIZED",
            message = "No active session to log out.",
            requestId = requestId,
            nowMs = nowMs,
          )
        }
        if (session != null && !bearerOk) {
          if (!isSameOriginIfPresent(req)) {
            return errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "CSRF_ORIGIN_MISMATCH",
              message = "Cross-origin logout rejected.",
              requestId = requestId,
              nowMs = nowMs,
              authenticated = true,
            )
          }
          val csrf = headerIgnoreCase(req.headers, BrowserSessionManager.CSRF_HEADER_NAME)
          if (!mgr.verifyCsrfToken(session, csrf)) {
            return errorResponse(
              statusCode = 403,
              statusText = "Forbidden",
              code = "CSRF_INVALID",
              message = "Missing or invalid ${BrowserSessionManager.CSRF_HEADER_NAME} header.",
              requestId = requestId,
              nowMs = nowMs,
              authenticated = true,
            )
          }
          mgr.revokeSession(session.sessionId)
          logger.logInfo("REST_PAIR", "Browser logged out session=${session.sessionId} ip=${req.remoteIp}")
        }
        val secureAttr = if (isHttpsRequest(req)) "; Secure" else ""
        val clearCookie =
          "${BrowserSessionManager.SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0$secureAttr"
        HttpResponseData(
          statusCode = 200,
          statusText = "OK",
          jsonBody =
            JSONObject()
              .put("ok", true)
              .put("request_id", requestId)
              .put("timestamp_ms", nowMs)
              .put("logged_out", true)
              .toString(),
          setCookies = listOf(clearCookie),
          authenticated = true,
          note = "session_logged_out",
        )
      }

      else ->
        errorResponse(
          statusCode = 404,
          statusText = "Not Found",
          code = "NOT_FOUND",
          message = "Unknown auth endpoint: /api/v1/auth/$sub",
          requestId = requestId,
          nowMs = nowMs,
        )
    }
  }

  private fun isSameOriginIfPresent(req: HttpRequestData): Boolean {
    val hostHeader = headerIgnoreCase(req.headers, "Host")?.trim()?.lowercase(Locale.US)
    val expectedScheme = if (isHttpsRequest(req)) "https" else "http"
    val originRaw = headerIgnoreCase(req.headers, "Origin")?.trim()
    if (originRaw != null) {
      if (originRaw.equals("null", ignoreCase = true)) return false
      if (hostHeader.isNullOrBlank()) return false
      val uri = runCatching { URI(originRaw) }.getOrNull() ?: return false
      if (!uri.scheme.equals(expectedScheme, ignoreCase = true)) return false
      val originHost = uri.host?.lowercase(Locale.US) ?: return false
      val originAuthority =
        if (uri.port != -1) "$originHost:${uri.port}" else originHost
      val expectedAuthorityNoDefault = stripDefaultPort(hostHeader, uri.scheme)
      val originAuthorityNoDefault = stripDefaultPort(originAuthority, uri.scheme)
      return originAuthorityNoDefault == expectedAuthorityNoDefault
    }
    val refererRaw = headerIgnoreCase(req.headers, "Referer")?.trim()
    if (refererRaw != null) {
      if (hostHeader.isNullOrBlank()) return false
      val uri = runCatching { URI(refererRaw) }.getOrNull() ?: return false
      if (!uri.scheme.equals(expectedScheme, ignoreCase = true)) return false
      val refHost = uri.host?.lowercase(Locale.US) ?: return false
      val refAuthority = if (uri.port != -1) "$refHost:${uri.port}" else refHost
      return stripDefaultPort(refAuthority, uri.scheme) == stripDefaultPort(hostHeader, uri.scheme)
    }
    return true
  }

  private fun stripDefaultPort(authority: String, scheme: String?): String =
    when (scheme?.lowercase(Locale.US)) {
      "http" -> authority.removeSuffix(":80")
      "https" -> authority.removeSuffix(":443")
      else -> authority
    }

  private fun isHttpsRequest(req: HttpRequestData): Boolean {
    val xfp = headerIgnoreCase(req.headers, "X-Forwarded-Proto")?.trim()
    if (xfp.equals("https", ignoreCase = true)) return true
    val fwd = headerIgnoreCase(req.headers, "Forwarded")
    return fwd?.contains("proto=https", ignoreCase = true) == true
  }

  private fun httpStatusText(code: Int): String =
    when (code) {
      200 -> "OK"
      201 -> "Created"
      202 -> "Accepted"
      204 -> "No Content"
      400 -> "Bad Request"
      401 -> "Unauthorized"
      403 -> "Forbidden"
      404 -> "Not Found"
      405 -> "Method Not Allowed"
      409 -> "Conflict"
      413 -> "Payload Too Large"
      422 -> "Unprocessable Entity"
      429 -> "Too Many Requests"
      503 -> "Service Unavailable"
      else -> "Internal Server Error"
    }

  companion object {
    private val MAC_REGEX = Regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    private val SAFE_HTTP_METHODS = setOf("GET", "HEAD")
    const val WEB_ASSET_DIR = "web"
    const val DASHBOARD_ASSET_NAME = "web/index.html"

    /**
     * Decodes a single URI path segment exactly once from UTF-8 `%XX` escapes.
     * - Never treats `+` as a space.
     * - Never double-decodes (e.g. `%253A` becomes `%3A`, not `:`).
     * - Rejects malformed `%` escapes, NUL/control characters, and decoded `/` or `\`.
     */
    internal fun decodePathSegmentOnceOrNull(rawSegment: String): String? {
      if (rawSegment.isEmpty() || rawSegment.length > 128) return null
      val out = java.io.ByteArrayOutputStream(rawSegment.length)
      var i = 0
      while (i < rawSegment.length) {
        val ch = rawSegment[i]
        if (ch.code < 0x20 || ch.code >= 0x7f) return null
        if (ch == '%') {
          if (i + 2 >= rawSegment.length) return null
          val hi = Character.digit(rawSegment[i + 1], 16)
          val lo = Character.digit(rawSegment[i + 2], 16)
          if (hi < 0 || lo < 0) return null
          out.write((hi shl 4) or lo)
          i += 3
        } else {
          out.write(ch.code)
          i++
        }
      }
      val decoded = runCatching { out.toString(Charsets.UTF_8.name()) }.getOrNull() ?: return null
      if (decoded.any { it == '/' || it == '\\' || it.code < 0x20 || it.code >= 0x7f }) {
        return null
      }
      return decoded
    }

    internal fun sanitizeWebAssetPath(rawPathOnly: String): String? {
      if (rawPathOnly.contains('\\') || rawPathOnly.indexOf('\u0000') >= 0) return null
      val decoded =
        runCatching { URLDecoder.decode(rawPathOnly, "UTF-8") }.getOrNull() ?: return null
      if (decoded.contains('\\') || decoded.indexOf('\u0000') >= 0) return null
      val trimmed = decoded.trimStart('/')
      if (trimmed.isEmpty()) return "index.html"
      val parts = trimmed.split('/')
      if (parts.any { it.isEmpty() || it == "." || it == ".." || it.any { ch -> ch.code < 32 } }) {
        return null
      }
      return parts.joinToString("/")
    }

    internal fun mimeTypeForAsset(relativePath: String): String {
      val ext = relativePath.substringAfterLast('.', "").lowercase(Locale.US)
      return when (ext) {
        "html", "htm" -> "text/html; charset=utf-8"
        "css" -> "text/css; charset=utf-8"
        "js", "mjs" -> "application/javascript; charset=utf-8"
        "json" -> "application/json; charset=utf-8"
        "svg" -> "image/svg+xml"
        "png" -> "image/png"
        "ico" -> "image/x-icon"
        "txt" -> "text/plain; charset=utf-8"
        else -> "application/octet-stream"
      }
    }

    fun assetWebProvider(
      context: Context,
      baseDir: String = WEB_ASSET_DIR,
    ): (String) -> StaticWebAsset? {
      val appCtx = context.applicationContext
      val cache = java.util.concurrent.ConcurrentHashMap<String, StaticWebAsset>()
      return { relPath ->
        val clean = sanitizeWebAssetPath("/$relPath")
        if (clean == null) {
          null
        } else {
          cache[clean]
            ?: runCatching {
              appCtx.assets.open("$baseDir/$clean").use { input ->
                StaticWebAsset(
                  bytes = input.readBytes(),
                  contentType = mimeTypeForAsset(clean),
                )
              }
            }.getOrNull()?.also { loaded ->
              cache.putIfAbsent(clean, loaded)
            }
        }
      }
    }

    fun assetDashboardProvider(
      context: Context,
      assetName: String = DASHBOARD_ASSET_NAME,
    ): () -> String? {
      val appCtx = context.applicationContext
      val cached = AtomicReference<String?>(null)
      return {
        cached.get()
          ?: runCatching {
            appCtx.assets.open(assetName).bufferedReader(Charsets.UTF_8).use { it.readText() }
          }.getOrNull()?.also { loaded ->
            cached.compareAndSet(null, loaded)
          }
      }
    }
  }
}
