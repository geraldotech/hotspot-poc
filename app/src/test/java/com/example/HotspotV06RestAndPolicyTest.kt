package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.ApprovedBrowserSession
import com.example.model.ClientPolicyRecord
import com.example.model.ConnectivityVerificationStatus
import com.example.model.DetectedNetworkInterface
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.NativeApiCallStatus
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseLatencyMetrics
import com.example.model.PauseObservedState
import com.example.model.PendingBrowserPairing
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.RestServerUiState
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.TokenMetadata
import com.example.model.UserServiceState
import com.example.security.BrowserSessionManager
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.server.CorsOriginValidator
import com.example.server.EmbeddedRestServer
import com.example.server.LocalNetworkResolver
import com.example.server.NetworkDiscoverySnapshot
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.VerificationMonitor
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.ServerSocket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class HotspotV06RestAndPolicyTest {

  @get:Rule val composeTestRule = createComposeRule()

  /**
   * Fake Binder implementing [ISoftApPrivilegedService] with independent per-client pause map,
   * configurable byte counters, and optional forced failure/delay to test real repository + REST logic.
   */
  private class FakePrivilegedService : ISoftApPrivilegedService.Stub() {
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long>()
    val invokedCalls = CopyOnWriteArrayList<Pair<String, Boolean>>()
    var failPauseCall: Boolean = false
    var platformReflectsPausedOnSet: Boolean = true
    var callDelayMs: Long = 0L
    val extraClients = LinkedHashMap<String, String>()

    override fun getExecutionIdentity(): String =
      JSONObject()
        .put("ok", true)
        .put("uid", 2000)
        .put("pid", 4242)
        .put("rawContextPackage", "com.android.shell")
        .put("attributionPackage", "com.android.shell")
        .put("attributionUid", 2000)
        .put("wifiManagerOpPackage", "com.android.shell")
        .put("connectivityManagerOpPackage", "com.android.shell")
        .put("resolutionNote", "fake UID 2000 shell")
        .toString()

    override fun probeEnvironmentAndCapabilities(): String =
      JSONObject()
        .put(
          "env",
          JSONObject()
            .put("executionUid", 2000)
            .put("executionPackage", "com.android.shell")
            .put("executionPid", 4242)
            .put("attributionPackage", "com.android.shell")
            .put("selinuxContext", "u:r:shell:s0"),
        )
        .put("capabilities", JSONArray())
        .put("apiInventory", JSONArray())
        .put("hotspotState", "RUNNING")
        .put("upstreamMode", "CELLULAR")
        .put("softApConfig", JSONObject().put("ssidRedacted", "Gal***"))
        .put("globalQuota", JSONObject().put("readable", true).put("dailyDataLimitRaw", 0L))
        .toString()

    override fun getHotspotSnapshot(): String {
      val clients = JSONArray()
      val baseClients = linkedMapOf(
        "aa:bb:cc:dd:ee:01" to "192.168.43.11",
        "aa:bb:cc:dd:ee:02" to "192.168.43.12",
      )
      baseClients.putAll(extraClients)
      baseClients.forEach { (mac, ip) ->
        val bytes = totalBytesByMac[mac] ?: 0L
        clients.put(
          JSONObject()
            .put("mac", mac)
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", ip)
            .put("txBytes", bytes / 4L)
            .put("rxBytes", (bytes * 3L) / 4L)
            .put("totalBytes", bytes)
            .put("isPaused", pausedByMac[mac] ?: false)
            .put("telemetrySource", "SemWifiManager.getWifiApClientDetails")
            .put("lastSeenAtMs", System.currentTimeMillis())
        )
      }
      return JSONObject()
        .put("hotspotState", "RUNNING")
        .put("upstreamMode", "CELLULAR")
        .put("clients", clients)
        .put("globalQuota", JSONObject().put("readable", true))
        .toString()
    }

    override fun exportRawSoftApConfigBackup(): String =
      JSONObject().put("ok", false).toString()

    override fun applyClientPolicy(
      mac: String?,
      action: String?,
      configHash: String?,
      clientLabel: String?,
      allowlistExperiment: Boolean,
    ): String = JSONObject().put("ok", false).toString()

    override fun registerSoftApObservers() {}

    override fun unregisterSoftApObservers() {}

    override fun destroy() {}

    override fun restoreSoftApConfig(backupJson: String?): String =
      JSONObject().put("ok", true).toString()

    override fun inspectNativePauseCapabilities(): String =
      JSONObject()
        .put("verdict", "DISCOVERED_AND_AUTHORIZED")
        .put("canInvokePauseResume", true)
        .put("preferredMethodLabel", "SemWifiManager.setWifiApClientDataPaused(String, boolean)")
        .put("summary", "Callable from UID 2000")
        .toString()

    override fun capturePauseDiagnosticState(tag: String?): String =
      JSONObject().put("ok", true).put("tag", tag ?: "tag").toString()

    override fun invokeNativePauseSharing(mac: String?, pause: Boolean, candidateOverrideJson: String?): String {
      if (callDelayMs > 0L) Thread.sleep(callDelayMs)
      val cleanMac = mac.orEmpty().lowercase()
      invokedCalls.add(cleanMac to pause)
      if (failPauseCall) {
        return JSONObject()
          .put("ok", false)
          .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
          .put("macPassed", cleanMac)
          .put("error", "SecurityException: denied")
          .toString()
      }
      val pre = pausedByMac[cleanMac] ?: false
      val post = if (platformReflectsPausedOnSet) pause else pre
      if (platformReflectsPausedOnSet) {
        pausedByMac[cleanMac] = pause
      }
      return JSONObject()
        .put("ok", true)
        .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
        .put("macPassed", cleanMac)
        .put("returnValue", "true")
        .put("preCallPaused", pre)
        .put("postCallPaused", post)
        .toString()
    }

    override fun probePerClientNativeLimit(mac: String?, limitType: String?, rawValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeGlobalHotspotQuota(action: String?, rawLimitValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeDomainDnsCapabilities(): String =
      JSONObject().put("ok", true).put("samsungNativeDnsSupported", false).toString()

    override fun setTestNetworkTetheringPreference(preferTestNetworks: Boolean): String =
      JSONObject().put("ok", false).put("preferTestNetworks", preferTestNetworks).put("error", "Test stub").toString()
  }

  private data class HttpResponseCaptured(
    val code: Int,
    val contentType: String?,
    val headers: Map<String, List<String>>,
    val rawBody: String,
    val json: JSONObject,
  )

  private fun httpRequestRaw(
    urlStr: String,
    method: String = "GET",
    token: String? = null,
    body: String? = null,
    idempotencyKey: String? = null,
    extraHeaders: Map<String, String> = emptyMap(),
  ): HttpResponseCaptured {
    val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
      requestMethod = method
      connectTimeout = 3000
      readTimeout = 3000
      if (token != null) setRequestProperty("Authorization", "Bearer $token")
      if (idempotencyKey != null) setRequestProperty("Idempotency-Key", idempotencyKey)
      extraHeaders.forEach { (k, v) -> setRequestProperty(k, v) }
      if (body != null) {
        doOutput = true
        setRequestProperty("Content-Type", "application/json")
        OutputStreamWriter(outputStream, Charsets.UTF_8).use { it.write(body) }
      }
    }
    val code = conn.responseCode
    val contentType = conn.contentType
    val headers = conn.headerFields.filterKeys { it != null }.mapKeys { it.key!! }
    val stream = if (code in 200..299) conn.inputStream else conn.errorStream
    val raw = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
    conn.disconnect()
    val json = runCatching { JSONObject(raw) }.getOrElse { JSONObject().put("raw", raw) }
    return HttpResponseCaptured(
      code = code,
      contentType = contentType,
      headers = headers,
      rawBody = raw,
      json = json,
    )
  }

  private fun httpRequest(
    urlStr: String,
    method: String = "GET",
    token: String? = null,
    body: String? = null,
    idempotencyKey: String? = null,
  ): Pair<Int, JSONObject> {
    val res = httpRequestRaw(urlStr, method, token, body, idempotencyKey)
    return res.code to res.json
  }

  private fun socketHttpRequestRaw(
    port: Int,
    method: String,
    path: String,
    headers: Map<String, String> = emptyMap(),
    body: String? = null,
  ): HttpResponseCaptured {
    val bodyBytes = body?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
    val reqBuilder = StringBuilder()
      .append("$method $path HTTP/1.1\r\n")
      .append("Host: 127.0.0.1:$port\r\n")
      .append("Connection: close\r\n")
    headers.forEach { (k, v) -> reqBuilder.append("$k: $v\r\n") }
    if (body != null) {
      if (headers.keys.none { it.equals("Content-Type", ignoreCase = true) }) {
        reqBuilder.append("Content-Type: application/json\r\n")
      }
      if (headers.keys.none { it.equals("Content-Length", ignoreCase = true) }) {
        reqBuilder.append("Content-Length: ${bodyBytes.size}\r\n")
      }
    }
    reqBuilder.append("\r\n")

    val rawResp = java.net.Socket("127.0.0.1", port).use { sock ->
      sock.soTimeout = 3000
      val out = sock.getOutputStream()
      out.write(reqBuilder.toString().toByteArray(Charsets.ISO_8859_1))
      if (bodyBytes.isNotEmpty()) {
        out.write(bodyBytes)
      }
      out.flush()
      sock.getInputStream().bufferedReader(Charsets.UTF_8).readText()
    }

    val headerBlock = rawResp.substringBefore("\r\n\r\n")
    val bodyText = rawResp.substringAfter("\r\n\r\n", "")
    val headerLines = headerBlock.split("\r\n")
    val statusCode = headerLines.firstOrNull()?.split(' ')?.getOrNull(1)?.toIntOrNull() ?: 0
    val parsedHeaders = LinkedHashMap<String, MutableList<String>>()
    headerLines.drop(1).forEach { line ->
      val idx = line.indexOf(':')
      if (idx > 0) {
        val k = line.substring(0, idx).trim()
        val v = line.substring(idx + 1).trim()
        parsedHeaders.getOrPut(k) { mutableListOf() }.add(v)
      }
    }
    val contentType = parsedHeaders.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value?.firstOrNull()
    val json = runCatching { JSONObject(bodyText) }.getOrElse { JSONObject().put("raw", bodyText) }
    return HttpResponseCaptured(statusCode, contentType, parsedHeaders, bodyText, json)
  }

  @Test
  fun `local network resolver prefers swlan0 and rejects cellular and public ips`() {
    val discovered = listOf(
      LocalNetworkResolver.classifyInterface("rmnet_data0", "10.123.45.67"),
      LocalNetworkResolver.classifyInterface("ccmni1", "172.16.1.2"),
      LocalNetworkResolver.classifyInterface("wlan0", "8.8.8.8"),
      LocalNetworkResolver.classifyInterface("wlan0", "192.168.1.44"),
      LocalNetworkResolver.classifyInterface("swlan0", "192.168.43.1"),
      LocalNetworkResolver.classifyInterface("tun0", "100.98.42.15"),
      LocalNetworkResolver.classifyInterface("lo", "127.0.0.1", isLoopbackFlag = true),
    )

    assertFalse(discovered.first { it.name == "rmnet_data0" }.isEligible)
    assertFalse(discovered.first { it.name == "ccmni1" }.isEligible)
    assertFalse(discovered.first { it.ipv4Address == "8.8.8.8" }.isEligible)
    val tsIface = discovered.first { it.name == "tun0" }
    assertTrue(tsIface.isEligible)
    assertEquals("TAILSCALE_VPN", tsIface.category)

    val hotspotBind = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.HOTSPOT_ONLY,
      selectedInterfaceName = null,
      discovered = discovered,
    )
    assertTrue(hotspotBind.ok)
    assertEquals("swlan0", hotspotBind.interfaceName)
    assertEquals("192.168.43.1", hotspotBind.ipAddress)
    assertEquals("100.98.42.15", hotspotBind.tailscaleIp)

    // Refuses explicitly selecting cellular interface or cellular IP in CUSTOM_ADDRESS
    val deniedCell = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.CUSTOM_ADDRESS,
      selectedInterfaceName = "rmnet_data0",
      discovered = discovered,
    )
    assertFalse(deniedCell.ok)
    assertTrue(deniedCell.error!!.contains("not eligible"))

    val deniedCellIp = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.CUSTOM_ADDRESS,
      customBindIp = "10.123.45.67",
      discovered = discovered,
    )
    assertFalse(deniedCellIp.ok)
    assertTrue(deniedCellIp.error!!.contains("excluded", ignoreCase = true))

    val deniedZeroCustom = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.CUSTOM_ADDRESS,
      customBindIp = "0.0.0.0",
      discovered = discovered,
    )
    assertFalse(deniedZeroCustom.ok)

    val validTailscaleCustom = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.CUSTOM_ADDRESS,
      customBindIp = "100.98.42.15",
      discovered = discovered,
    )
    assertTrue(validTailscaleCustom.ok)
    assertEquals("tun0", validTailscaleCustom.interfaceName)
    assertEquals("100.98.42.15", validTailscaleCustom.ipAddress)

    // Explicit ALL_IPV4_INTERFACES resolves to 0.0.0.0 and surfaces real Hotspot + Tailscale + Localhost URLs
    val allIpv4 = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.ALL_IPV4_INTERFACES,
      discovered = discovered,
    )
    assertTrue(allIpv4.ok)
    assertEquals("0.0.0.0", allIpv4.ipAddress)
    val allSummary = LocalNetworkResolver.computeAccessSummary(
      isRunning = true,
      port = 5050,
      bindMode = RestBindMode.ALL_IPV4_INTERFACES,
      boundIp = "0.0.0.0",
      boundInterface = "all_ipv4",
      discovered = discovered,
      vpnTransportDetected = true,
    )
    assertEquals("http://192.168.43.1:5050/", allSummary.hotspotUrl)
    assertEquals("http://100.98.42.15:5050/", allSummary.tailscaleUrl)
    assertEquals("http://127.0.0.1:5050/", allSummary.localhostUrl)
    assertFalse(allSummary.tailscaleActiveWithoutKernelIp)

    // Userspace VPN transport without kernel 100.64.0.0/10 IP reports honestly without fabricating a Tailscale IP
    val userspaceOnlySummary = LocalNetworkResolver.computeAccessSummary(
      isRunning = true,
      port = 5050,
      bindMode = RestBindMode.ALL_IPV4_INTERFACES,
      boundIp = "0.0.0.0",
      boundInterface = "all_ipv4",
      discovered = discovered.filterNot { it.name == "tun0" },
      vpnTransportDetected = true,
    )
    assertTrue(userspaceOnlySummary.tailscaleActiveWithoutKernelIp)
    assertEquals(null, userspaceOnlySummary.tailscaleUrl)
    assertTrue(userspaceOnlySummary.tailscaleStatusNote.contains("UNVERIFIED", ignoreCase = true))

    // Never hardcodes 192.168.131.1 when hotspot interface is absent
    val missingHotspot = LocalNetworkResolver.resolveBindTarget(
      bindMode = RestBindMode.HOTSPOT_ONLY,
      selectedInterfaceName = null,
      discovered = listOf(LocalNetworkResolver.classifyInterface("lo", "127.0.0.1", true)),
    )
    assertFalse(missingHotspot.ok)
    assertFalse(missingHotspot.error.orEmpty().contains("192.168.131.1"))
  }

  @Test
  fun `bearer token manager supports generation rotation revocation and constant time verification`() =
    runTest {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val mgr = ServerTokenManager(context)
      // Explicitly establish an active token regardless of prior test DataStore state,
      // then verify ensureTokenInitialized() preserves it and does not overwrite it.
      val rotatedInit = mgr.rotateToken()
      assertTrue(rotatedInit.hasActiveToken)
      val meta1 = mgr.ensureTokenInitialized()
      assertTrue(meta1.hasActiveToken)
      val tok1 = mgr.getActiveTokenOrNull()!!
      assertTrue(tok1.startsWith("ghm_"))
      assertTrue(mgr.verifyBearerHeader("Bearer $tok1"))
      assertFalse(mgr.verifyBearerHeader("Bearer wrong_token"))
      assertFalse(mgr.verifyBearerHeader(null))

      val meta2 = mgr.rotateToken()
      val tok2 = mgr.getActiveTokenOrNull()!!
      assertNotEquals(tok1, tok2)
      assertTrue(meta2.hasActiveToken)
      assertFalse(mgr.verifyBearerHeader("Bearer $tok1"))
      assertTrue(mgr.verifyBearerHeader("Bearer $tok2"))

      val revMeta = mgr.revokeToken()
      assertFalse(revMeta.hasActiveToken)
      assertTrue(revMeta.revoked)
      assertFalse(mgr.verifyBearerHeader("Bearer $tok2"))
      // ensureTokenInitialized() must NOT auto-regenerate a revoked token
      val afterRevokeInit = mgr.ensureTokenInitialized()
      assertFalse(afterRevokeInit.hasActiveToken)
      assertTrue(afterRevokeInit.revoked)
    }

  @Test
  fun `monotonic counter reset byte tracker preserves usage across samsung counter resets`() {
    var rec = ClientPolicyRecord(
      mac = "aa:bb:cc:dd:ee:01",
      policyQuotaMb = 100L,
    )
    // First observation at 10 MB baseline -> 0 tracked delta yet
    rec = ClientPolicyStore.recordRawBytesObservation(rec, 10L * 1024L * 1024L, 1000L)
    assertEquals(0L, rec.trackedUsageBytes)
    assertEquals(0, rec.counterResetCount)

    // Client downloads 5 MB -> counter at 15 MB -> tracked = 5 MB
    rec = ClientPolicyStore.recordRawBytesObservation(rec, 15L * 1024L * 1024L, 2000L)
    assertEquals(5L * 1024L * 1024L, rec.trackedUsageBytes)

    // Counter resets (confirmed epoch reset) and reports 2 MB -> total must be 5 + 2 = 7 MB
    rec = ClientPolicyStore.recordRawBytesObservation(rec, 2L * 1024L * 1024L, 3000L, confirmedReset = true)
    assertEquals(1, rec.counterResetCount)
    assertEquals(7L * 1024L * 1024L, rec.trackedUsageBytes)
    assertEquals(93L * 1024L * 1024L, rec.remainingQuotaBytes)
  }

  @Test
  fun `put policy and additive credits never overwrite each other`() {
    val base = ClientPolicyStore.applyPutPolicy(
      existing = null,
      mac = "aa:bb:cc:dd:ee:01",
      label = "Phone 1",
      quotaMb = 50L,
      timeMinutes = 30,
      currentTotalBytes = 0L,
      nowMs = 10_000L,
    )
    assertEquals(50L, base.policyQuotaMb)
    assertEquals(0L, base.bonusCreditMb)
    assertEquals(50L, base.dataQuotaMb)

    val credited = ClientPolicyStore.grantCredits(
      existing = base,
      mac = "aa:bb:cc:dd:ee:01",
      label = "Phone 1",
      addDataMb = 250L,
      addTimeMinutes = 15,
      currentTotalBytes = 10L * 1024L * 1024L,
      nowMs = 20_000L,
    )
    assertEquals(50L, credited.policyQuotaMb)
    assertEquals(250L, credited.bonusCreditMb)
    assertEquals(300L, credited.dataQuotaMb)
    assertEquals(45, credited.timeLimitMinutes)

    // Updating policy to 100MB preserves +250MB bonus credit -> 350MB effective
    val updatedPolicy = ClientPolicyStore.applyPutPolicy(
      existing = credited,
      mac = "aa:bb:cc:dd:ee:01",
      label = "Phone 1",
      quotaMb = 100L,
      timeMinutes = 60,
      currentTotalBytes = 10L * 1024L * 1024L,
      nowMs = 30_000L,
    )
    assertEquals(100L, updatedPolicy.policyQuotaMb)
    assertEquals(250L, updatedPolicy.bonusCreditMb)
    assertEquals(350L, updatedPolicy.dataQuotaMb)
    assertEquals(15, updatedPolicy.bonusCreditMinutes)
  }

  @Test
  fun `embedded rest server handles all 10 routes auth rate limit idempotency and two client isolation`() =
    runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val policyStore = ClientPolicyStore(context)
      policyStore.clearAll()
      val fakeService = FakePrivilegedService()
      fakeService.totalBytesByMac["aa:bb:cc:dd:ee:01"] = 1_048_576L
      fakeService.totalBytesByMac["aa:bb:cc:dd:ee:02"] = 2_097_152L

      val logger = StructuredDiagnosticLogger()
      val tokenManager = ServerTokenManager(context)
      tokenManager.rotateToken()
      val token = tokenManager.getActiveTokenOrNull()!!

      val repo = HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 15L),
        tokenManager = tokenManager,
        serverPrefs = ServerPreferencesStore(context),
        testPrivilegedService = fakeService,
      )
      repo.runFullProbeAndSnapshot()

      val rateLimiter = RateLimiter(maxRequestsPerWindow = 40, windowMs = 60_000L)
      val router = RestApiRouter(repo, tokenManager, rateLimiter, logger)
      val loopbackDiscoverer = {
        listOf(DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", true, "loopback"))
      }
      val server = EmbeddedRestServer(router, logger, interfaceDiscoverer = loopbackDiscoverer)
      repo.attachRestServer(server)

      // Pick ephemeral free port
      val freePort = ServerSocket(0).use { it.localPort }
      assertTrue(server.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
      assertEquals(RestServerStatus.RUNNING, server.state.value.status)
      val baseUrl = server.state.value.reachableUrl!!

      try {
        // 1. Unauthorized rejected (401)
        val (unauthCode, unauthJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/status", token = null)
        }
        assertEquals(401, unauthCode)
        assertEquals("UNAUTHORIZED", unauthJson.getJSONObject("error").getString("code"))

        // 2. GET /status
        val (statusCode, statusJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/status", token = token)
        }
        assertEquals(200, statusCode)
        assertTrue(statusJson.getBoolean("ok"))
        assertEquals(2, statusJson.getJSONObject("clients_summary").getInt("connected_count"))

        // 3. GET /clients & /clients/{mac}
        val (clientsCode, clientsJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients", token = token)
        }
        assertEquals(200, clientsCode)
        assertEquals(2, clientsJson.getInt("count"))

        val (singleCode, singleJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01", token = token)
        }
        assertEquals(200, singleCode)
        assertEquals("aa:bb:cc:dd:ee:01", singleJson.getJSONObject("client").getString("mac"))

        // 4. Malformed MAC (400) & Unknown MAC (404) & Unprocessable range (422)
        val (badMacCode, _) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients/not-a-mac", token = token)
        }
        assertEquals(400, badMacCode)

        val (notFoundCode, _) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients/ff:ff:ff:ff:ff:99", token = token)
        }
        assertEquals(404, notFoundCode)

        val (badRangeCode, _) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/credits",
            method = "POST",
            token = token,
            body = "{\"data_mb\": -5}",
          )
        }
        assertEquals(422, badRangeCode)

        // 5. PUT /policy & POST /credits additive verification
        val (putCode, putJson) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/policy",
            method = "PUT",
            token = token,
            body = "{\"quota_mb\": 50, \"time_minutes\": 30, \"enabled\": true}",
            idempotencyKey = "k-pol-1",
          )
        }
        assertEquals(200, putCode)
        assertTrue(putJson.getBoolean("ok"))

        val (credCode, _) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/credits",
            method = "POST",
            token = token,
            body = "{\"data_mb\": 250, \"time_minutes\": 15}",
            idempotencyKey = "k-cred-1",
          )
        }
        assertEquals(200, credCode)

        val (_, getPolJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/policy", token = token)
        }
        assertEquals(50L, getPolJson.getLong("policy_quota_mb"))
        assertEquals(250L, getPolJson.getLong("bonus_credit_mb"))
        assertEquals(300L, getPolJson.getLong("effective_quota_mb"))

        // 6. POST /pause on client 01 with Idempotency-Key replay & verify client 02 untouched
        val (pause1Code, pause1Json) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            method = "POST",
            token = token,
            body = "{\"reason\": \"test_pause\"}",
            idempotencyKey = "idem-pause-01",
          )
        }
        assertEquals(200, pause1Code)
        assertEquals("PAUSED", pause1Json.getString("desired_state"))
        assertEquals("VERIFIED_PAUSED", pause1Json.getString("enforcement_status"))
        assertEquals(true, fakeService.pausedByMac["aa:bb:cc:dd:ee:01"])
        assertFalse(fakeService.pausedByMac["aa:bb:cc:dd:ee:02"] == true)

        val callsBeforeReplay = fakeService.invokedCalls.size
        val (pauseReplayCode, pauseReplayJson) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            method = "POST",
            token = token,
            body = "{\"reason\": \"test_pause\"}",
            idempotencyKey = "idem-pause-01",
          )
        }
        assertEquals(200, pauseReplayCode)
        assertEquals(callsBeforeReplay, fakeService.invokedCalls.size)
        assertEquals(pause1Json.getString("operation_id"), pauseReplayJson.getString("operation_id"))

        // 7. GET /usage & POST /resume & GET /events
        val (usageCode, usageJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/usage", token = token)
        }
        assertEquals(200, usageCode)
        assertTrue(usageJson.getBoolean("counter_available"))
        assertEquals(300L, usageJson.getLong("effective_quota_mb"))

        val (resumeCode, resumeJson) = withContext(Dispatchers.IO) {
          httpRequest(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/resume",
            method = "POST",
            token = token,
            body = "{}",
          )
        }
        assertEquals(200, resumeCode)
        assertEquals("ACTIVE", resumeJson.getString("desired_state"))
        assertEquals(false, fakeService.pausedByMac["aa:bb:cc:dd:ee:01"])

        val (eventsCode, eventsJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/events?limit=20", token = token)
        }
        assertEquals(200, eventsCode)
        assertTrue(eventsJson.getInt("count") > 0)
        // Ensure raw token never leaked into events
        assertFalse(eventsJson.toString().contains(token))

        // 8. Port conflict fails cleanly with ERROR when binding same 127.0.0.1:port
        val conflictServer = EmbeddedRestServer(router, logger, interfaceDiscoverer = loopbackDiscoverer)
        assertFalse(conflictServer.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
        assertEquals(RestServerStatus.ERROR, conflictServer.state.value.status)
        assertTrue(conflictServer.state.value.lastError.orEmpty().contains("already in use", ignoreCase = true))

        // 9. CORS OPTIONS rejected (403)
        val (optCode, optJson) = withContext(Dispatchers.IO) {
          httpRequest("$baseUrl/api/v1/status", method = "OPTIONS", token = token)
        }
        assertEquals(403, optCode)
        assertEquals("CORS_DISABLED", optJson.getJSONObject("error").getString("code"))
      } finally {
        server.stop()
        repo.stop()
      }
      assertEquals(RestServerStatus.STOPPED, server.state.value.status)
    }

  @Test
  fun `rate limiter and oversized body and token revocation return 429 413 401`() = runTest {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context)
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context)
    tokenManager.rotateToken()
    val token = tokenManager.getActiveTokenOrNull()!!
    val repo = HotspotRepository(
      context = context,
      policyStore = policyStore,
      logger = logger,
      verificationMonitor = VerificationMonitor(20L, 10L),
      tokenManager = tokenManager,
      serverPrefs = ServerPreferencesStore(context),
      testPrivilegedService = FakePrivilegedService(),
    )
    val rl = RateLimiter(maxRequestsPerWindow = 2, windowMs = 60_000L)
    val router = RestApiRouter(repo, tokenManager, rl, logger)
    val server = EmbeddedRestServer(
      router,
      logger,
      interfaceDiscoverer = { listOf(DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", true, "lo")) },
    )
    val freePort = ServerSocket(0).use { it.localPort }
    assertTrue(server.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
    val baseUrl = server.state.value.reachableUrl!!

    try {
      val (c1, _) = withContext(Dispatchers.IO) { httpRequest("$baseUrl/api/v1/status", token = token) }
      val (c2, _) = withContext(Dispatchers.IO) { httpRequest("$baseUrl/api/v1/status", token = token) }
      val (c3, j3) = withContext(Dispatchers.IO) { httpRequest("$baseUrl/api/v1/status", token = token) }
      assertEquals(200, c1)
      assertEquals(200, c2)
      assertEquals(429, c3)
      assertEquals("RATE_LIMITED", j3.getJSONObject("error").getString("code"))

      rl.clear()
      val bigBody = "{\"data\":\"" + "A".repeat(70_000) + "\"}"
      val (c413, _) = withContext(Dispatchers.IO) {
        httpRequest("$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/credits", "POST", token, bigBody)
      }
      assertEquals(413, c413)

      tokenManager.revokeToken()
      val (c401, _) = withContext(Dispatchers.IO) { httpRequest("$baseUrl/api/v1/status", token = token) }
      assertEquals(401, c401)
    } finally {
      server.stop()
      repo.stop()
    }
  }

  @Test
  fun `concurrent rest and ui mutations are serialized safely per mac`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context)
    policyStore.clearAll()
    val fake = FakePrivilegedService().apply { callDelayMs = 20L }
    val logger = StructuredDiagnosticLogger()
    val repo = HotspotRepository(
      context = context,
      policyStore = policyStore,
      logger = logger,
      verificationMonitor = VerificationMonitor(30L, 10L),
      tokenManager = ServerTokenManager(context),
      serverPrefs = ServerPreferencesStore(context),
      testPrivilegedService = fake,
    )
    repo.runFullProbeAndSnapshot()
    val initialVersion = repo.getPolicyRecord("aa:bb:cc:dd:ee:01")?.policyVersion ?: 0L

    val jobs = (1..6).map { idx ->
      async(Dispatchers.Default) {
        if (idx % 2 == 0) {
          repo.pauseClientByMac("aa:bb:cc:dd:ee:01", caller = "REST", reason = "concurrent_$idx")
        } else {
          repo.resumeClientByMac("aa:bb:cc:dd:ee:01", caller = "UI", reason = "concurrent_$idx")
        }
      }
    }
    val results = jobs.awaitAll()
    assertTrue(results.all { it.ok })
    val stored = repo.getPolicyRecord("aa:bb:cc:dd:ee:01")
    assertNotNull(stored)
    val nonIdempotentCount =
      results.count { it.reasonNote?.startsWith("Already paused and verified") != true }.toLong()
    assertEquals(initialVersion + nonIdempotentCount, stored!!.policyVersion)
    assertEquals(results.maxOf { it.policyVersion }, stored.policyVersion)
    repo.stop()
  }

  @Test
  fun `diagnostic logger redacts bearer tokens and latency metrics record delays`() {
    val logger = StructuredDiagnosticLogger()
    logger.logInfo("REST_ERR", "Rejected header Authorization: Bearer ghm_AbCdEf1234567890_secret")
    val line = logger.entries.value.single().line
    assertFalse(line.contains("ghm_AbCdEf1234567890_secret"))
    assertTrue(line.contains("[REDACTED]"))

    val metrics = PauseLatencyMetrics(
      quotaExhaustedAtMs = 1000L,
      pauseApiInvokedAtMs = 1250L,
      pauseApiReturnedAtMs = 1320L,
      nativePausedObservedAtMs = 1480L,
      trafficStallObservedAtMs = 1820L,
    )
    assertEquals(250L, metrics.quotaToApiDelayMs)
    assertEquals(70L, metrics.apiCallLatencyMs)
    assertEquals(230L, metrics.nativePauseDelayMs)
    assertEquals(500L, metrics.apiToTrafficStallMs)
  }

  @Test
  fun `compose navigation across Home Clients Server Settings and Advanced Diagnostics`() {
    val client = TestClient(
      associationMac = "aa:bb:cc:dd:ee:01",
      label = "Laptop",
      discoverySource = "WifiManager.SoftApCallback",
      isCurrentlyAssociated = true,
      desiredSharing = SharingAuthState.ACTIVE,
      nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
      pauseState = PauseObservedState.SHARING_ACTIVE,
      connectivityStatus = ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_FLOWING,
      enforcementVerdict = EnforcementVerdict.VERIFIED_ACTIVE,
      ipAddress = "192.168.43.10",
      totalBytes = 12_582_912L,
      lastSeenAtMs = 5000L,
    )
    val state = HotspotUiState(
      shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
      shizukuDiagnostics = ShizukuDiagnostics(
        providerRegistered = true,
        binderAlive = true,
        permissionGranted = true,
        userServiceState = UserServiceState.BOUND,
      ),
      hotspotState = HotspotRuntimeState.RUNNING,
      pauseInvestigation = com.example.model.NativePauseInvestigationState(
        verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
        canInvokePauseResume = true,
      ),
      clients = listOf(client),
      restServer = RestServerUiState(
        status = RestServerStatus.STOPPED,
        port = 5050,
        hotspotInterfaceName = "swlan0",
        hotspotInterfaceIp = "192.168.43.1",
        tokenMetadata = TokenMetadata(hasActiveToken = true, maskedPreview = "ghm_••••9abc", sha256Prefix = "a1b2c3"),
      ),
    )

    var rotated = false
    var creditsGrantedMb: Long? = null

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
          onRotateBearerToken = { rotated = true },
          onRenewClientCredits = { _, _, addMb -> creditsGrantedMb = addMb },
        )
      }
    }
    composeTestRule.waitForIdle()

    // Home Tab
    composeTestRule.onNodeWithTag("home_hotspot_hero_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("home_tab_list").performScrollToNode(hasTestTag("home_server_quick_card"))
    composeTestRule.onNodeWithTag("home_server_quick_card").assertIsDisplayed()

    // Clients Tab + Quick Credits dialog
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("credits_client_aa:bb:cc:dd:ee:01").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("quick_credit_250mb").performClick()
    assertEquals(250L, creditsGrantedMb)

    // Server Tab
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("cors_status_pill"))
    composeTestRule.onNodeWithTag("cors_status_pill").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("lan_security_warning_banner"))
    composeTestRule.onNodeWithTag("lan_security_warning_banner").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("cors_origins_input"))
    composeTestRule.onNodeWithTag("cors_origins_input").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("token_masked_preview"))
    composeTestRule.onNodeWithTag("token_masked_preview").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("rotate_token_button"))
    composeTestRule.onNodeWithTag("rotate_token_button").performClick()
    assertTrue(rotated)

    // Settings Tab defaults + Server Tab -> Advanced Diagnostics
    composeTestRule.onNodeWithTag("nav_settings").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("settings_tab_list").performScrollToNode(hasTestTag("default_quota_input"))
    composeTestRule.onNodeWithTag("default_quota_input").performTextInput("200")
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("open_advanced_diagnostics_button"))
    composeTestRule.onNodeWithTag("open_advanced_diagnostics_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("advanced_diagnostics_list").assertIsDisplayed()
    composeTestRule.onNodeWithTag("advanced_diagnostics_back_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("server_tab_list").assertIsDisplayed()
  }

  @Test
  fun `bundled web assets are served cleanly on root with same-origin config and optional strict cors`() =
    runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val policyStore = ClientPolicyStore(context)
      policyStore.clearAll()
      val browserSessions = BrowserSessionManager(context).apply { resetForTests() }
      val fakeService = FakePrivilegedService()
      fakeService.totalBytesByMac["aa:bb:cc:dd:ee:01"] = 524_288L

      val logger = StructuredDiagnosticLogger()
      val tokenManager = ServerTokenManager(context)
      tokenManager.rotateToken()
      val token = tokenManager.getActiveTokenOrNull()!!

      val repo = HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 15L),
        tokenManager = tokenManager,
        browserSessionManager = browserSessions,
        serverPrefs = ServerPreferencesStore(context),
        testPrivilegedService = fakeService,
      )
      repo.runFullProbeAndSnapshot()

      // Validate strict CORS parser rejects wildcard and unsafe schemes
      val parsed = CorsOriginValidator.parseAndValidateList(
        "*, http://192.168.1.50:3000, javascript:alert(1), https://admin.local/path, https://admin.local"
      )
      assertEquals(listOf("http://192.168.1.50:3000", "https://admin.local"), parsed.validOrigins)
      assertEquals(3, parsed.rejectedEntries.size)

      val allowedCors = java.util.concurrent.atomic.AtomicReference<Set<String>>(emptySet())
      val router = RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(maxRequestsPerWindow = 80, windowMs = 60_000L),
        logger = logger,
        browserSessionManager = browserSessions,
        webAssetProvider = RestApiRouter.assetWebProvider(context),
        allowedCorsOriginsProvider = { allowedCors.get() },
      )
      val loopbackDiscoverer = {
        listOf(DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", true, "loopback"))
      }
      val server = EmbeddedRestServer(router, logger, interfaceDiscoverer = loopbackDiscoverer)
      repo.attachRestServer(server)

      val freePort = ServerSocket(0).use { it.localPort }
      assertTrue(server.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
      val baseUrl = server.state.value.reachableUrl!!
      val boundPort = server.state.value.port

      try {
        // 1. GET / serves bundled web/index.html + /styles.css + /app.js with strict CSP and NO secrets or hardcoded IPs
        val dashRes = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/") }
        assertEquals(200, dashRes.code)
        assertTrue(dashRes.contentType.orEmpty().contains("text/html", ignoreCase = true))
        assertTrue(dashRes.contentType.orEmpty().contains("utf-8", ignoreCase = true))
        assertTrue(dashRes.rawBody.contains("<link rel=\"stylesheet\" href=\"/styles.css\""))
        assertTrue(dashRes.rawBody.contains("<script src=\"/app.js\""))
        assertTrue(dashRes.rawBody.contains("id=\"pairingGate\""))
        assertFalse(dashRes.rawBody.contains("<style>"))
        assertFalse(dashRes.rawBody.contains("<script>"))
        assertFalse(dashRes.rawBody.contains("192.168.131.16"))
        assertFalse(dashRes.rawBody.contains(token))
        assertFalse(dashRes.rawBody.contains("ghm_"))
        assertFalse(dashRes.rawBody.contains("https://"))
        assertEquals("DENY", dashRes.headers.entries.firstOrNull { it.key.equals("X-Frame-Options", true) }?.value?.firstOrNull())
        val csp = dashRes.headers.entries.firstOrNull { it.key.equals("Content-Security-Policy", true) }?.value?.firstOrNull().orEmpty()
        assertTrue(csp.contains("script-src 'self'"))

        val cssRes = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/styles.css") }
        assertEquals(200, cssRes.code)
        assertTrue(cssRes.contentType.orEmpty().contains("text/css", ignoreCase = true))
        assertTrue(cssRes.rawBody.contains(".pairing-card"))

        val jsRes = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/app.js") }
        assertEquals(200, jsRes.code)
        assertTrue(jsRes.contentType.orEmpty().contains("application/javascript", ignoreCase = true))
        assertTrue(jsRes.rawBody.contains("const BASE = '/api/v1';"))
        assertTrue(jsRes.rawBody.contains("credentials: 'same-origin'"))
        assertTrue(jsRes.rawBody.contains("X-CSRF-Token"))
        assertFalse(jsRes.rawBody.contains("192.168.131.16"))
        assertFalse(jsRes.rawBody.contains("ghm_"))
        assertFalse(jsRes.rawBody.contains(token))

        // Path traversal rejected
        val traversalRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(boundPort, "GET", "/..%2f..%2fetc/passwd")
        }
        assertEquals(400, traversalRes.code)
        assertEquals("INVALID_PATH", traversalRes.json.getJSONObject("error").getString("code"))

        // 2. Unauthorized API requests still return 401
        val unauthStatus = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/api/v1/status") }
        assertEquals(401, unauthStatus.code)

        // 3. Complete authenticated Bearer workflow via actual HTTP server
        val statusRes = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/api/v1/status", token = token) }
        assertEquals(200, statusRes.code)
        assertEquals(BuildConfig.VERSION_NAME, statusRes.json.getString("app_version"))
        val restSrv = statusRes.json.getJSONObject("rest_server")
        assertTrue(restSrv.getBoolean("dashboard_bundled"))
        assertFalse(restSrv.getBoolean("cors_enabled"))
        assertTrue(restSrv.getBoolean("ipv6_disabled"))
        assertTrue(restSrv.getJSONArray("active_listeners").length() > 0)
        assertFalse(restSrv.isNull("access_urls"))

        val clientsRes = withContext(Dispatchers.IO) { httpRequestRaw("$baseUrl/api/v1/clients", token = token) }
        assertEquals(200, clientsRes.code)
        assertEquals(2, clientsRes.json.getInt("count"))

        val pauseRes = withContext(Dispatchers.IO) {
          httpRequestRaw(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            method = "POST",
            token = token,
            body = "{\"reason\":\"dashboard_click\"}",
            idempotencyKey = "dash-pause-1",
          )
        }
        assertEquals(200, pauseRes.code)
        assertEquals("VERIFIED_PAUSED", pauseRes.json.getString("enforcement_status"))
        assertEquals(true, fakeService.pausedByMac["aa:bb:cc:dd:ee:01"])

        val resumeRes = withContext(Dispatchers.IO) {
          httpRequestRaw(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/resume",
            method = "POST",
            token = token,
            body = "{\"reason\":\"dashboard_click\"}",
            idempotencyKey = "dash-resume-1",
          )
        }
        assertEquals(200, resumeRes.code)
        assertEquals("VERIFIED_ACTIVE", resumeRes.json.getString("enforcement_status"))
        assertEquals(false, fakeService.pausedByMac["aa:bb:cc:dd:ee:01"])

        val putPolRes = withContext(Dispatchers.IO) {
          httpRequestRaw(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/policy",
            method = "PUT",
            token = token,
            body = "{\"quota_mb\": 100, \"time_minutes\": 45, \"enabled\": true}",
          )
        }
        assertEquals(200, putPolRes.code)

        val credRes = withContext(Dispatchers.IO) {
          httpRequestRaw(
            "$baseUrl/api/v1/clients/aa:bb:cc:dd:ee:01/credits",
            method = "POST",
            token = token,
            body = "{\"data_mb\": 250}",
          )
        }
        assertEquals(200, credRes.code)

        // 4. CORS is disabled by default
        val defaultOpt = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "OPTIONS",
            path = "/api/v1/status",
            headers = mapOf("Origin" to "http://192.168.1.50:3000"),
          )
        }
        assertEquals(403, defaultOpt.code)
        assertEquals("CORS_DISABLED", defaultOpt.json.getJSONObject("error").getString("code"))
        assertTrue(defaultOpt.headers.keys.none { it.equals("Access-Control-Allow-Origin", true) })

        // 5. Optional explicit allowed origin works without allowing wildcards or unlisted origins
        allowedCors.set(setOf("*", "http://192.168.1.50:3000")) // '*' must be ignored by router
        val allowedOpt = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "OPTIONS",
            path = "/api/v1/status",
            headers = mapOf("Origin" to "http://192.168.1.50:3000"),
          )
        }
        assertEquals(204, allowedOpt.code)
        assertEquals(
          "http://192.168.1.50:3000",
          allowedOpt.headers.entries.firstOrNull { it.key.equals("Access-Control-Allow-Origin", true) }?.value?.firstOrNull(),
        )

        val allowedGet = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "GET",
            path = "/api/v1/status",
            headers = mapOf(
              "Authorization" to "Bearer $token",
              "Origin" to "http://192.168.1.50:3000",
            ),
          )
        }
        assertEquals(200, allowedGet.code)
        assertEquals(
          "http://192.168.1.50:3000",
          allowedGet.headers.entries.firstOrNull { it.key.equals("Access-Control-Allow-Origin", true) }?.value?.firstOrNull(),
        )

        val deniedOtherOrigin = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "OPTIONS",
            path = "/api/v1/status",
            headers = mapOf("Origin" to "http://evil.local:9000"),
          )
        }
        assertEquals(403, deniedOtherOrigin.code)
        assertTrue(deniedOtherOrigin.headers.keys.none { it.equals("Access-Control-Allow-Origin", true) })
      } finally {
        server.stop()
        repo.stop()
      }
    }

  @Test
  fun `browser pairing creates httponly cookie session enforces csrf and supports revocation and ttl expiry`() =
    runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val policyStore = ClientPolicyStore(context)
      policyStore.clearAll()

      var fakeNowMs = 1_700_000_000_000L
      val browserSessions =
        BrowserSessionManager(
          context = context,
          sessionTtlMs = 120_000L, // 2 minutes deterministic window
          pairingTtlMs = 60_000L,
          clockMs = { fakeNowMs },
        ).apply { resetForTests() }

      val fakeService = FakePrivilegedService().apply {
        totalBytesByMac["aa:bb:cc:dd:ee:01"] = 1_048_576L
        totalBytesByMac["aa:bb:cc:dd:ee:02"] = 524_288L
      }
      val logger = StructuredDiagnosticLogger()
      val tokenManager = ServerTokenManager(context).apply { rotateToken() }
      val repo = HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 15L),
        tokenManager = tokenManager,
        browserSessionManager = browserSessions,
        serverPrefs = ServerPreferencesStore(context),
        testPrivilegedService = fakeService,
      )
      repo.runFullProbeAndSnapshot()

      val router = RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(maxRequestsPerWindow = 100, windowMs = 60_000L),
        logger = logger,
        browserSessionManager = browserSessions,
        webAssetProvider = RestApiRouter.assetWebProvider(context),
      )
      val server = EmbeddedRestServer(
        router = router,
        logger = logger,
        interfaceDiscoverer = {
          listOf(DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", true, "loopback"))
        },
      )
      repo.attachRestServer(server)

      val freePort = ServerSocket(0).use { it.localPort }
      assertTrue(server.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
      val boundPort = server.state.value.port

      try {
        // 1. Unauthenticated browser session check indicates pairing required
        val unauthSess = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(boundPort, "GET", "/api/v1/auth/session")
        }
        assertEquals(200, unauthSess.code)
        assertFalse(unauthSess.json.getBoolean("authenticated"))
        assertTrue(unauthSess.json.getBoolean("pairing_required"))
        assertEquals("http_plaintext_lan", unauthSess.json.getString("transport_mode"))

        // Wi-Fi/local access alone cannot call protected routes
        val unauthClients = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(boundPort, "GET", "/api/v1/clients")
        }
        assertEquals(401, unauthClients.code)

        // Cross-origin pair/request rejected
        val crossOriginPair = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/request",
            headers = mapOf("Origin" to "http://evil.local"),
            body = "{\"browser_label\":\"Evil\"}",
          )
        }
        assertEquals(403, crossOriginPair.code)
        assertEquals("CSRF_ORIGIN_MISMATCH", crossOriginPair.json.getJSONObject("error").getString("code"))

        // 2. Submit same-origin browser pairing request
        val pairReq = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/request",
            headers = mapOf(
              "Origin" to "http://127.0.0.1:$boundPort",
              "User-Agent" to "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
            ),
            body = "{\"browser_label\":\"Admin Laptop Chrome\"}",
          )
        }
        assertEquals(200, pairReq.code)
        assertEquals("PENDING", pairReq.json.getString("status"))
        val pairId = pairReq.json.getString("pair_id")
        val pairSecret = pairReq.json.getString("pair_secret")
        val code = pairReq.json.getString("verification_code")
        assertTrue(code.matches(Regex("^\\d{6}$")))

        // Pending pairing visible in BrowserSessionManager snapshot & repo UI state
        assertTrue(
          browserSessions.uiSnapshot.value.pendingPairings.any {
            it.pairId == pairId && it.verificationCode == code
          }
        )

        // Claiming BEFORE operator approval returns PENDING and emits NO Set-Cookie
        val pendingClaim = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$pairId\",\"pair_secret\":\"$pairSecret\"}",
          )
        }
        assertEquals(200, pendingClaim.code)
        assertEquals("PENDING", pendingClaim.json.getString("status"))
        assertFalse(pendingClaim.json.getBoolean("authenticated"))
        assertTrue(pendingClaim.headers.keys.none { it.equals("Set-Cookie", true) })

        // Wrong pair_secret rejected (anti-hijack)
        val badSecretClaim = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$pairId\",\"pair_secret\":\"wrong_secret\"}",
          )
        }
        assertEquals(403, badSecretClaim.code)
        assertEquals("PAIRING_CLAIM_INVALID", badSecretClaim.json.getJSONObject("error").getString("code"))

        // 3. Operator explicitly approves pairing in the Android app -> browser claims HttpOnly cookie + CSRF token
        assertNotNull(browserSessions.approvePairing(pairId))
        val approvedClaim = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$pairId\",\"pair_secret\":\"$pairSecret\"}",
          )
        }
        assertEquals(200, approvedClaim.code)
        assertEquals("APPROVED", approvedClaim.json.getString("status"))
        assertTrue(approvedClaim.json.getBoolean("authenticated"))
        val sessionId1 = approvedClaim.json.getString("session_id")
        val csrf1 = approvedClaim.json.getString("csrf_token")
        assertTrue(csrf1.startsWith("ghc_"))

        val setCookieHeader =
          approvedClaim.headers.entries.firstOrNull { it.key.equals("Set-Cookie", true) }?.value?.firstOrNull()
        assertNotNull(setCookieHeader)
        assertTrue(setCookieHeader!!.contains("ghm_session=ghs_"))
        assertTrue(setCookieHeader.contains("HttpOnly"))
        assertTrue(setCookieHeader.contains("SameSite=Strict"))
        assertTrue(setCookieHeader.contains("Path=/"))
        assertTrue(setCookieHeader.contains("Max-Age=120"))
        assertFalse(setCookieHeader.contains("; Secure")) // Plaintext HTTP must NOT set Secure

        val cookiePair = setCookieHeader.substringBefore(';')

        // One-time claim replay rejected
        val replayClaim = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$pairId\",\"pair_secret\":\"$pairSecret\"}",
          )
        }
        assertEquals(404, replayClaim.code)

        // 4. Subsequent visits authenticate automatically via cookie without Bearer token
        val autoSessionRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "GET",
            path = "/api/v1/auth/session",
            headers = mapOf("Cookie" to cookiePair),
          )
        }
        assertEquals(200, autoSessionRes.code)
        assertTrue(autoSessionRes.json.getBoolean("authenticated"))
        assertEquals(csrf1, autoSessionRes.json.getString("csrf_token"))

        val cookieClientsRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "GET",
            path = "/api/v1/clients",
            headers = mapOf("Cookie" to cookiePair),
          )
        }
        assertEquals(200, cookieClientsRes.code)
        assertEquals(2, cookieClientsRes.json.getInt("count"))

        // 5. Cookie mutations enforce BOTH X-CSRF-Token and Same-Origin Origin/Referer
        val missingCsrf = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            headers = mapOf(
              "Cookie" to cookiePair,
              "Origin" to "http://127.0.0.1:$boundPort",
            ),
            body = "{\"reason\":\"no_csrf\"}",
          )
        }
        assertEquals(403, missingCsrf.code)
        assertEquals("CSRF_INVALID", missingCsrf.json.getJSONObject("error").getString("code"))

        val badOrigin = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            headers = mapOf(
              "Cookie" to cookiePair,
              "X-CSRF-Token" to csrf1,
              "Origin" to "http://evil.local",
            ),
            body = "{\"reason\":\"bad_origin\"}",
          )
        }
        assertEquals(403, badOrigin.code)
        assertEquals("CSRF_ORIGIN_MISMATCH", badOrigin.json.getJSONObject("error").getString("code"))

        // Valid cookie + CSRF + Same-Origin pause/resume/credits work and isolate client 02
        val pauseOk = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/clients/aa:bb:cc:dd:ee:01/pause",
            headers = mapOf(
              "Cookie" to cookiePair,
              "X-CSRF-Token" to csrf1,
              "Origin" to "http://127.0.0.1:$boundPort",
            ),
            body = "{\"reason\":\"cookie_ui_pause\"}",
          )
        }
        assertEquals(200, pauseOk.code)
        assertEquals("VERIFIED_PAUSED", pauseOk.json.getString("enforcement_status"))
        assertEquals(true, fakeService.pausedByMac["aa:bb:cc:dd:ee:01"])
        assertFalse(fakeService.pausedByMac["aa:bb:cc:dd:ee:02"] == true)

        val resumeOk = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/clients/aa:bb:cc:dd:ee:01/resume",
            headers = mapOf(
              "Cookie" to cookiePair,
              "X-CSRF-Token" to csrf1,
              "Origin" to "http://127.0.0.1:$boundPort",
            ),
            body = "{\"reason\":\"cookie_ui_resume\"}",
          )
        }
        assertEquals(200, resumeOk.code)
        assertEquals("VERIFIED_ACTIVE", resumeOk.json.getString("enforcement_status"))

        // 6. Logout clears cookie and revokes server-side session
        val logoutRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/logout",
            headers = mapOf(
              "Cookie" to cookiePair,
              "X-CSRF-Token" to csrf1,
              "Origin" to "http://127.0.0.1:$boundPort",
            ),
            body = "{}",
          )
        }
        assertEquals(200, logoutRes.code)
        assertTrue(logoutRes.json.getBoolean("logged_out"))
        val clearedCookie =
          logoutRes.headers.entries.firstOrNull { it.key.equals("Set-Cookie", true) }?.value?.firstOrNull().orEmpty()
        assertTrue(clearedCookie.contains("Max-Age=0"))

        val afterLogout = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "GET",
            path = "/api/v1/status",
            headers = mapOf("Cookie" to cookiePair),
          )
        }
        assertEquals(401, afterLogout.code)

        // 7. Also verify denyPairing + X-Forwarded-Proto HTTPS Secure cookie + in-app revoke & TTL expiration
        val denyReq = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/request",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"browser_label\":\"Untrusted Guest\"}",
          )
        }
        val denyId = denyReq.json.getString("pair_id")
        val denySec = denyReq.json.getString("pair_secret")
        assertTrue(browserSessions.denyPairing(denyId))
        val deniedClaim = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$denyId\",\"pair_secret\":\"$denySec\"}",
          )
        }
        assertEquals(403, deniedClaim.code)
        assertEquals("PAIRING_DENIED", deniedClaim.json.getJSONObject("error").getString("code"))

        // Second session via HTTPS reverse-proxy indicator sets `; Secure` and gets revoked by app UI action
        val pair2 = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/request",
            headers = mapOf(
              "Origin" to "https://127.0.0.1:$boundPort",
              "X-Forwarded-Proto" to "https",
            ),
            body = "{\"browser_label\":\"Proxied Browser\"}",
          )
        }
        val pair2Id = pair2.json.getString("pair_id")
        val pair2Sec = pair2.json.getString("pair_secret")
        assertNotNull(browserSessions.approvePairing(pair2Id))
        val claim2 = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf(
              "Origin" to "https://127.0.0.1:$boundPort",
              "X-Forwarded-Proto" to "https",
            ),
            body = "{\"pair_id\":\"$pair2Id\",\"pair_secret\":\"$pair2Sec\"}",
          )
        }
        assertEquals(200, claim2.code)
        val setCookie2 =
          claim2.headers.entries.firstOrNull { it.key.equals("Set-Cookie", true) }?.value?.firstOrNull().orEmpty()
        assertTrue(setCookie2.contains("; Secure"))
        val cookie2 = setCookie2.substringBefore(';')
        val session2Id = claim2.json.getString("session_id")
        assertNotEquals(sessionId1, session2Id)

        assertTrue(browserSessions.revokeSession(session2Id))
        val afterRevoke = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "GET",
            path = "/api/v1/status",
            headers = mapOf("Cookie" to cookie2),
          )
        }
        assertEquals(401, afterRevoke.code)

        // Third session expires automatically after 120s TTL
        val pair3 = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/request",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"browser_label\":\"Expiring Browser\"}",
          )
        }
        val p3Id = pair3.json.getString("pair_id")
        val p3Sec = pair3.json.getString("pair_secret")
        assertNotNull(browserSessions.approvePairing(p3Id))
        val claim3 = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            port = boundPort,
            method = "POST",
            path = "/api/v1/auth/pair/claim",
            headers = mapOf("Origin" to "http://127.0.0.1:$boundPort"),
            body = "{\"pair_id\":\"$p3Id\",\"pair_secret\":\"$p3Sec\"}",
          )
        }
        val cookie3 =
          claim3.headers.entries.firstOrNull { it.key.equals("Set-Cookie", true) }?.value?.firstOrNull()!!
            .substringBefore(';')
        assertEquals(
          200,
          withContext(Dispatchers.IO) {
            socketHttpRequestRaw(boundPort, "GET", "/api/v1/status", mapOf("Cookie" to cookie3))
          }.code,
        )

        // Advance clock beyond 120s TTL
        fakeNowMs += 125_000L
        val afterExpiry = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(boundPort, "GET", "/api/v1/status", mapOf("Cookie" to cookie3))
        }
        assertEquals(401, afterExpiry.code)
      } finally {
        server.stop()
        repo.stop()
      }
    }

  @Test
  fun `compose pairing approval banner and approved browser session controls trigger callbacks`() {
    val pending = PendingBrowserPairing(
      pairId = "pair_abc123",
      verificationCode = "482910",
      browserLabel = "Chrome · Windows",
      remoteIp = "192.168.131.42",
      userAgentSummary = "Chrome · Windows",
      createdAtMs = 1_000L,
      expiresAtMs = 181_000L,
    )
    val active = ApprovedBrowserSession(
      sessionId = "sess_xyz789",
      browserLabel = "Samsung Internet · Android",
      remoteIp = "192.168.131.55",
      userAgentSummary = "Samsung Internet · Android",
      createdAtMs = 1_000L,
      expiresAtMs = 7_201_000L,
      lastSeenAtMs = 2_000L,
    )
    val state = HotspotUiState(
      shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
      hotspotState = HotspotRuntimeState.RUNNING,
      restServer = RestServerUiState(
        status = RestServerStatus.RUNNING,
        port = 5050,
        boundInterface = "swlan0",
        boundIp = "192.168.131.16",
        reachableUrl = "http://192.168.131.16:5050",
        pendingPairings = listOf(pending),
        activeBrowserSessions = listOf(active),
        tokenMetadata = TokenMetadata(hasActiveToken = true, maskedPreview = "ghm_••••9abc", sha256Prefix = "a1b2c3"),
      ),
    )

    var approvedId: String? = null
    var deniedId: String? = null
    var revokedId: String? = null
    var revokedAll = false

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
          onApproveBrowserPairing = { approvedId = it },
          onDenyBrowserPairing = { deniedId = it },
          onRevokeBrowserSession = { revokedId = it },
          onRevokeAllBrowserSessions = { revokedAll = true },
        )
      }
    }
    composeTestRule.waitForIdle()

    // Home Tab shows pending pairing banner and tapping Review navigates to Server Tab
    composeTestRule.onNodeWithTag("home_tab_list").performScrollToNode(hasTestTag("home_pending_pairing_banner"))
    composeTestRule.onNodeWithTag("home_pending_pairing_banner").assertIsDisplayed()
    composeTestRule.onNodeWithTag("home_review_pairing_button").performClick()
    composeTestRule.waitForIdle()

    // Server Tab displays pending pairing card, code, active session, and action buttons
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("browser_pairing_card"))
    composeTestRule.onNodeWithTag("browser_pairing_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("pairing_code_pair_abc123").assertIsDisplayed()
    composeTestRule.onNodeWithTag("approve_pairing_pair_abc123").performClick()
    assertEquals("pair_abc123", approvedId)
    composeTestRule.onNodeWithTag("deny_pairing_pair_abc123").performClick()
    assertEquals("pair_abc123", deniedId)

    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("active_browser_sessions_card"))
    composeTestRule.onNodeWithTag("revoke_session_sess_xyz789").assertIsDisplayed()
    composeTestRule.onNodeWithTag("revoke_session_sess_xyz789").performClick()
    assertEquals("sess_xyz789", revokedId)

    composeTestRule.onNodeWithTag("revoke_all_sessions_button").assertIsDisplayed()
    composeTestRule.onNodeWithTag("revoke_all_sessions_button").performClick()
    assertTrue(revokedAll)
  }

  @Test
  fun `url encoded mac addresses work identically across all client routes and reject malformed encodings`() =
    runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val policyStore = ClientPolicyStore(context)
      policyStore.clearAll()
      val browserSessions = BrowserSessionManager(context).apply { resetForTests() }

      val targetMac = "00:a5:54:56:d0:d3"
      val encodedLower = "00%3Aa5%3A54%3A56%3Ad0%3Ad3"
      val encodedUpper = "00%3AA5%3A54%3A56%3AD0%3AD3"

      val fakeService = FakePrivilegedService().apply {
        extraClients[targetMac] = "192.168.131.44"
        totalBytesByMac[targetMac] = 4_194_304L
      }
      val logger = StructuredDiagnosticLogger()
      val tokenManager = ServerTokenManager(context).apply { rotateToken() }
      val token = tokenManager.getActiveTokenOrNull()!!

      val repo = HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(observationWindowMs = 60L, pollIntervalMs = 15L),
        tokenManager = tokenManager,
        browserSessionManager = browserSessions,
        serverPrefs = ServerPreferencesStore(context),
        testPrivilegedService = fakeService,
      )
      repo.runFullProbeAndSnapshot()

      val router = RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(maxRequestsPerWindow = 100, windowMs = 60_000L),
        logger = logger,
        browserSessionManager = browserSessions,
      )
      val server = EmbeddedRestServer(
        router = router,
        logger = logger,
        interfaceDiscoverer = {
          listOf(DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", true, "loopback"))
        },
      )
      repo.attachRestServer(server)

      val freePort = ServerSocket(0).use { it.localPort }
      assertTrue(server.start(freePort, RestBindMode.LOCALHOST_ONLY, null))
      val boundPort = server.state.value.port

      try {
        // 1. Unauthorized encoded MAC request still returns 401
        val unauthEncoded = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(boundPort, "GET", "/api/v1/clients/$encodedLower")
        }
        assertEquals(401, unauthEncoded.code)

        // 2. Both single-pass URL-encoded (lower & upper hex) and raw unencoded colons succeed across ALL client routes
        for (macSegment in listOf(encodedLower, encodedUpper, targetMac)) {
          val getClient = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "GET",
              "/api/v1/clients/$macSegment",
              headers = mapOf("Authorization" to "Bearer $token"),
            )
          }
          assertEquals(200, getClient.code)
          assertEquals(targetMac, getClient.json.getJSONObject("client").getString("mac"))

          val getUsage = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "GET",
              "/api/v1/clients/$macSegment/usage",
              headers = mapOf("Authorization" to "Bearer $token"),
            )
          }
          assertEquals(200, getUsage.code)
          assertEquals(targetMac, getUsage.json.getString("mac"))

          val putPolicy = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "PUT",
              "/api/v1/clients/$macSegment/policy",
              headers = mapOf("Authorization" to "Bearer $token"),
              body = "{\"quota_mb\": 120, \"time_minutes\": 45, \"enabled\": true}",
            )
          }
          assertEquals(200, putPolicy.code)
          assertEquals(targetMac, putPolicy.json.getString("client_mac"))

          val getPolicy = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "GET",
              "/api/v1/clients/$macSegment/policy",
              headers = mapOf("Authorization" to "Bearer $token"),
            )
          }
          assertEquals(200, getPolicy.code)
          assertEquals(targetMac, getPolicy.json.getString("mac"))
          assertEquals(120L, getPolicy.json.getLong("policy_quota_mb"))

          val pauseRes = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "POST",
              "/api/v1/clients/$macSegment/pause",
              headers = mapOf("Authorization" to "Bearer $token"),
              body = "{\"reason\":\"encoded_mac_pause\"}",
            )
          }
          assertEquals(200, pauseRes.code)
          assertEquals(targetMac, pauseRes.json.getString("client_mac"))
          assertEquals(true, fakeService.pausedByMac[targetMac])

          val resumeRes = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "POST",
              "/api/v1/clients/$macSegment/resume",
              headers = mapOf("Authorization" to "Bearer $token"),
              body = "{\"reason\":\"encoded_mac_resume\"}",
            )
          }
          assertEquals(200, resumeRes.code)
          assertEquals(targetMac, resumeRes.json.getString("client_mac"))
          assertEquals(false, fakeService.pausedByMac[targetMac])

          val creditRes = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "POST",
              "/api/v1/clients/$macSegment/credits",
              headers = mapOf("Authorization" to "Bearer $token"),
              body = "{\"data_mb\": 25}",
            )
          }
          assertEquals(200, creditRes.code)
          assertEquals(targetMac, creditRes.json.getString("client_mac"))
        }

        // 3. Malformed, double-encoded, or separator-smuggling MAC segments return 400 INVALID_MAC
        val invalidSegments = listOf(
          "00%253Aa5%253A54%253A56%253Ad0%253Ad3", // double-encoded %3A -> must NOT double-decode
          "00%3Za5%3A54%3A56%3Ad0%3Ad3",           // invalid hex escape
          "00%2Fa5%3A54%3A56%3Ad0%3Ad3",           // encoded '/' separator
          "00%5Ca5%3A54%3A56%3Ad0%3Ad3",           // encoded '\' backslash
          "00%00a5%3A54%3A56%3Ad0%3Ad3",           // NUL byte
          "00%20a5%3A54%3A56%3Ad0%3Ad3",           // space
          "00:a5:54:56:d0:d3+x",                   // literal '+' not valid in MAC
          "00:a5:54:56:d0",                        // short MAC
        )
        for (badSeg in invalidSegments) {
          val badRes = withContext(Dispatchers.IO) {
            socketHttpRequestRaw(
              boundPort,
              "POST",
              "/api/v1/clients/$badSeg/pause",
              headers = mapOf("Authorization" to "Bearer $token"),
              body = "{}",
            )
          }
          assertEquals("Expected 400 for malformed MAC '$badSeg'", 400, badRes.code)
          assertEquals("INVALID_MAC", badRes.json.getJSONObject("error").getString("code"))
        }
      } finally {
        server.stop()
        repo.stop()
      }
    }

  @Test
  fun `all ipv4 interfaces binds socket as ipv4 only exposes hotspot tailscale localhost access urls and flags restart required`() =
    runBlocking {
      val context = ApplicationProvider.getApplicationContext<Context>()
      val policyStore = ClientPolicyStore(context)
      policyStore.clearAll()
      val browserSessions = BrowserSessionManager(context).apply { resetForTests() }

      // Verify legacy SPECIFIC_INTERFACE preference migrates cleanly to CUSTOM_ADDRESS and v0.9 fields persist
      assertEquals(RestBindMode.CUSTOM_ADDRESS, ServerPreferencesStore.parseBindModeOrMigrate("SPECIFIC_INTERFACE"))
      val prefs = ServerPreferencesStore(context)
      prefs.saveServerConfig(
        port = 5055,
        bindMode = RestBindMode.CUSTOM_ADDRESS,
        selectedInterfaceName = "swlan0",
        allowedCorsOrigins = emptyList(),
        customBindIp = "192.168.131.16",
      )
      val savedCfg = prefs.getServerConfig()
      assertEquals(5055, savedCfg.port)
      assertEquals(RestBindMode.CUSTOM_ADDRESS, savedCfg.bindMode)
      assertEquals("192.168.131.16", savedCfg.customBindIp)

      val fakeService = FakePrivilegedService()
      val logger = StructuredDiagnosticLogger()
      val tokenManager = ServerTokenManager(context).apply { rotateToken() }
      val token = tokenManager.getActiveTokenOrNull()!!
      val repo = HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(60L, 15L),
        tokenManager = tokenManager,
        browserSessionManager = browserSessions,
        serverPrefs = prefs,
        testPrivilegedService = fakeService,
      )
      repo.runFullProbeAndSnapshot()

      val router = RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(80, 60_000L),
        logger = logger,
        browserSessionManager = browserSessions,
        webAssetProvider = RestApiRouter.assetWebProvider(context),
      )
      val multiIfaceSnapshot = NetworkDiscoverySnapshot(
        interfaces = listOf(
          LocalNetworkResolver.classifyInterface("swlan0", "192.168.131.16"),
          LocalNetworkResolver.classifyInterface("tun0", "100.88.77.66"),
          LocalNetworkResolver.classifyInterface("lo", "127.0.0.1", isLoopbackFlag = true),
        ),
        vpnTransportDetected = true,
      )
      val server = EmbeddedRestServer(
        router = router,
        logger = logger,
        networkSnapshotDiscoverer = { multiIfaceSnapshot },
      )
      repo.attachRestServer(server)

      val freePort = ServerSocket(0).use { it.localPort }
      assertTrue(server.start(freePort, RestBindMode.ALL_IPV4_INTERFACES, null, null))
      val st = server.state.value
      try {
        assertEquals(RestServerStatus.RUNNING, st.status)
        assertEquals("0.0.0.0", st.boundIp)
        assertEquals(freePort, st.boundPort)
        assertEquals(RestBindMode.ALL_IPV4_INTERFACES, st.boundMode)
        assertTrue(st.ipv6Disabled)
        assertFalse(st.restartRequired)
        assertEquals("http://192.168.131.16:$freePort/", st.hotspotAccessUrl)
        assertEquals("http://100.88.77.66:$freePort/", st.tailscaleAccessUrl)
        assertEquals("http://127.0.0.1:$freePort/", st.localhostAccessUrl)
        assertEquals("100.88.77.66", st.tailscaleIp)
        assertEquals("tun0", st.tailscaleInterfaceName)
        assertTrue(st.activeListeners.any { it.contains("0.0.0.0:$freePort") })

        // Verify loopback request hits the live 0.0.0.0 IPv4 listener and /api/v1/status reflects multi-interface info
        val rootRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(freePort, "GET", "/")
        }
        assertEquals(200, rootRes.code)
        assertTrue(rootRes.rawBody.contains("CONTROL CENTER v${BuildConfig.VERSION_NAME}"))

        val statusRes = withContext(Dispatchers.IO) {
          socketHttpRequestRaw(
            freePort,
            "GET",
            "/api/v1/status",
            headers = mapOf("Authorization" to "Bearer $token"),
          )
        }
        assertEquals(200, statusRes.code)
        val restJson = statusRes.json.getJSONObject("rest_server")
        assertEquals("ALL_IPV4_INTERFACES", restJson.getString("bind_mode"))
        assertEquals("0.0.0.0", restJson.getString("bound_ip"))
        assertEquals(freePort, restJson.getInt("bound_port"))
        assertTrue(restJson.getBoolean("ipv6_disabled"))
        assertFalse(restJson.getBoolean("restart_required"))
        assertEquals("100.88.77.66", restJson.getString("tailscale_ip"))
        val urls = restJson.getJSONObject("access_urls")
        assertEquals("http://192.168.131.16:$freePort/", urls.getString("hotspot"))
        assertEquals("http://100.88.77.66:$freePort/", urls.getString("tailscale"))
        assertEquals("http://127.0.0.1:$freePort/", urls.getString("localhost"))

        // Changing saved config while running marks restartRequired = true without killing the live socket
        server.updateConfigPreview(
          port = freePort + 1,
          bindMode = RestBindMode.LOCALHOST_ONLY,
          selectedInterfaceName = null,
          allowedCorsOrigins = emptyList(),
          customBindIp = null,
        )
        assertTrue(server.state.value.restartRequired)
      } finally {
        server.stop()
        repo.stop()
      }
    }

  @Test
  fun `compose v09 server tab displays all ipv4 warning custom ip input access urls and restart required banner`() {
    val state = HotspotUiState(
      shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
      hotspotState = HotspotRuntimeState.RUNNING,
      restServer = RestServerUiState(
        status = RestServerStatus.RUNNING,
        port = 5060,
        bindMode = RestBindMode.CUSTOM_ADDRESS,
        customBindIp = "100.88.77.66",
        boundPort = 5050,
        boundMode = RestBindMode.ALL_IPV4_INTERFACES,
        boundInterface = "all_ipv4",
        boundIp = "0.0.0.0",
        reachableUrl = "http://192.168.131.16:5050",
        localhostAccessUrl = "http://127.0.0.1:5050/",
        hotspotAccessUrl = "http://192.168.131.16:5050/",
        tailscaleAccessUrl = "http://100.88.77.66:5050/",
        tailscaleInterfaceName = "tun0",
        tailscaleIp = "100.88.77.66",
        tailscaleStatusNote = "Tailscale 100.88.77.66 (tun0) is covered by 0.0.0.0:5050.",
        activeListeners = listOf("IPv4 0.0.0.0:5050 (AF_INET wildcard · IPv6 disabled)"),
        availableInterfaces = listOf(
          DetectedNetworkInterface("swlan0", "192.168.131.16", "HOTSPOT_DOWNSTREAM", true, "Samsung Hotspot"),
          DetectedNetworkInterface("tun0", "100.88.77.66", "TAILSCALE_VPN", true, "Tailscale CGNAT"),
        ),
        tokenMetadata = TokenMetadata(hasActiveToken = true, maskedPreview = "ghm_••••9abc", sha256Prefix = "a1b2c3"),
      ),
    )
    assertTrue(state.restServer.restartRequired)

    var restarted = false
    var savedPort: Int? = null
    var savedMode: RestBindMode? = null
    var savedCustomIp: String? = null

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = state,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
          onRestartServer = { restarted = true },
          onUpdateServerConfig = { port, mode, _, _, customIp, _ ->
            savedPort = port
            savedMode = mode
            savedCustomIp = customIp
          },
        )
      }
    }
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("ipv4_only_pill").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_active_listeners").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_restart_required_banner").assertIsDisplayed()
    composeTestRule.onNodeWithTag("restart_required_action_button").performClick()
    assertTrue(restarted)

    composeTestRule.onNodeWithTag("all_ipv4_warning_banner").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("access_url_hotspot").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("access_url_tailscale").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("tailscale_status_note").performScrollTo().assertIsDisplayed()

    // Custom IPv4 input & save config callback
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("custom_bind_ip_input"))
    composeTestRule.onNodeWithTag("custom_bind_ip_input").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("save_server_config_button"))
    composeTestRule.onNodeWithTag("save_server_config_button").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("save_server_config_button").performClick()
    composeTestRule.waitForIdle()
    assertEquals(5060, savedPort)
    assertEquals(RestBindMode.CUSTOM_ADDRESS, savedMode)
    assertEquals("100.88.77.66", savedCustomIp)
  }
}
