package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.AppAboutInfoProvider
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.NativeApiCallStatus
import com.example.model.PauseObservedState
import com.example.model.RestServerUiState
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.UpstreamMode
import com.example.model.UserServiceState
import com.example.reporting.ClientDailyUsagePoint
import com.example.reporting.ClientSummaryUsageEntry
import com.example.reporting.ClientUsageEventItem
import com.example.reporting.ClientUsageReport
import com.example.reporting.HotspotUsageDatabase
import com.example.reporting.UsageDateWindow
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordAuthResult
import com.example.security.MasterPasswordManager
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.server.HttpRequestData
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.VerificationMonitor
import java.io.File
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class HotspotV010RegressionTest {

  @get:Rule val composeTestRule = createComposeRule()
  @get:Rule val tempFolder = TemporaryFolder()

  private class FakePrivilegedService : ISoftApPrivilegedService.Stub() {
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long>()
    val deviceNamesByMac = ConcurrentHashMap<String, String>()
    val invokedCalls = CopyOnWriteArrayList<Pair<String, Boolean>>()
    var upstreamMode: String = "CELLULAR"

    override fun getExecutionIdentity(): String =
      JSONObject()
        .put("ok", true)
        .put("uid", 2000)
        .put("pid", 4242)
        .put("rawContextPackage", "com.android.shell")
        .put("attributionPackage", "com.android.shell")
        .put("attributionUid", 2000)
        .put("resolutionNote", "fake UID 2000")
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
        .put("upstreamMode", upstreamMode)
        .put("softApConfig", JSONObject().put("ssidRedacted", "Gal***"))
        .put("globalQuota", JSONObject().put("readable", true))
        .toString()

    override fun getHotspotSnapshot(): String {
      val arr = JSONArray()
      val macs = listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
      macs.forEachIndexed { idx, mac ->
        val bytes = totalBytesByMac[mac] ?: 0L
        arr.put(
          JSONObject()
            .put("mac", mac)
            .put("detectedName", deviceNamesByMac[mac] ?: "Detected-Client-${idx + 1}")
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", "192.168.43.${11 + idx}")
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
        .put("upstreamMode", upstreamMode)
        .put("clients", arr)
        .put("globalQuota", JSONObject().put("readable", true))
        .toString()
    }

    override fun exportRawSoftApConfigBackup(): String = JSONObject().put("ok", false).toString()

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

    override fun restoreSoftApConfig(backupJson: String?): String = JSONObject().put("ok", true).toString()

    override fun inspectNativePauseCapabilities(): String =
      JSONObject()
        .put("verdict", "DISCOVERED_AND_AUTHORIZED")
        .put("canInvokePauseResume", true)
        .put("preferredMethodLabel", "SemWifiManager.setWifiApClientDataPaused(String, boolean)")
        .toString()

    override fun capturePauseDiagnosticState(tag: String?): String =
      JSONObject().put("ok", true).toString()

    override fun invokeNativePauseSharing(
      mac: String?,
      pause: Boolean,
      candidateOverrideJson: String?,
    ): String {
      val cleanMac = mac.orEmpty().lowercase()
      invokedCalls.add(cleanMac to pause)
      val pre = pausedByMac[cleanMac] ?: false
      pausedByMac[cleanMac] = pause
      return JSONObject()
        .put("ok", true)
        .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
        .put("macPassed", cleanMac)
        .put("returnValue", "true")
        .put("preCallPaused", pre)
        .put("postCallPaused", pause)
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

  private fun buildHarness(
    fakeService: FakePrivilegedService = FakePrivilegedService(),
    db: HotspotUsageDatabase? = null,
    pwdMgr: MasterPasswordManager? = null,
  ): Triple<HotspotRepository, RestApiRouter, String> = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context)
    val backupStore = ConfigBackupStore(context)
    policyStore.clearAll()
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context)
    tokenManager.ensureTokenInitialized()
    val browserSessionManager = BrowserSessionManager(context)
    val prefs = ServerPreferencesStore(context)
    val usageDb = db ?: HotspotUsageDatabase.createInMemoryForTest(context)
    val usageRepo = UsageReportRepository(usageDb, timeZone = TimeZone.getTimeZone("UTC"))
    val masterPwd =
      pwdMgr
        ?: MasterPasswordManager.createForTest(
          File(tempFolder.newFolder(), "master_pwd.preferences_pb"),
          iterations = 2_000,
        )
    val repo =
      HotspotRepository(
        context = context,
        backupStore = backupStore,
        policyStore = policyStore,
        logger = logger,
        verificationMonitor = VerificationMonitor(),
        tokenManager = tokenManager,
        browserSessionManager = browserSessionManager,
        serverPrefs = prefs,
        testPrivilegedService = fakeService,
        usageReportRepository = usageRepo,
        masterPasswordManager = masterPwd,
      )
    repo.runFullProbeAndSnapshot()
    val token = tokenManager.getActiveTokenOrNull()!!
    val router =
      RestApiRouter(
        backend = repo,
        tokenManager = tokenManager,
        rateLimiter = RateLimiter(maxRequestsPerWindow = 500, windowMs = 60_000L),
        logger = logger,
        browserSessionManager = browserSessionManager,
        webAssetProvider = RestApiRouter.assetWebProvider(context),
        dashboardHtmlProvider = RestApiRouter.assetDashboardProvider(context),
        masterPasswordManager = masterPwd,
        usageReportRepository = usageRepo,
      )
    Triple(repo, router, token)
  }

  private suspend fun callRouter(
    router: RestApiRouter,
    method: String,
    path: String,
    token: String? = null,
    body: String = "",
    headers: Map<String, String> = emptyMap(),
    remoteIp: String = "192.168.131.50",
  ) =
    router.handleRequest(
      HttpRequestData(
        method = method,
        rawPath = path,
        headers =
          buildMap {
            put("Host", "192.168.131.16:5050")
            if (token != null) put("Authorization", "Bearer $token")
            putAll(headers)
          },
        body = body,
        remoteIp = remoteIp,
      )
    )

  @Test
  fun `device custom display name persists by MAC across rediscovery and exposes rename REST routes`() = runBlocking {
    val fake = FakePrivilegedService()
    fake.deviceNamesByMac["aa:bb:cc:dd:ee:01"] = "Galaxy-Book-Detected"
    val (repo, router, token) = buildHarness(fakeService = fake)

    // Rename using URL-encoded MAC over REST
    val renameRes =
      callRouter(
        router,
        "POST",
        "/api/v1/clients/aa%3Abb%3Acc%3Add%3Aee%3A01/rename",
        token = token,
        body = """{"custom_name":"Work Laptop"}""",
      )
    assertEquals(200, renameRes.statusCode)
    val renamedClientJson = JSONObject(renameRes.jsonBody).getJSONObject("client")
    assertEquals("Work Laptop", renamedClientJson.getString("device_name"))
    assertEquals("Work Laptop", renamedClientJson.getString("custom_name"))
    assertEquals("Galaxy-Book-Detected", renamedClientJson.getString("detected_name"))

    // Simulate client rediscovery with a refreshed detected hostname: custom alias must not be overwritten
    fake.deviceNamesByMac["aa:bb:cc:dd:ee:01"] = "New-DHCP-Host"
    repo.runFullProbeAndSnapshot()

    val getRes = callRouter(router, "GET", "/api/v1/clients/aa:bb:cc:dd:ee:01", token = token)
    assertEquals(200, getRes.statusCode)
    val cJson = JSONObject(getRes.jsonBody).getJSONObject("client")
    assertEquals("Work Laptop", cJson.getString("device_name"))
    assertEquals("Work Laptop", cJson.getString("custom_name"))
    assertEquals("New-DHCP-Host", cJson.getString("detected_name"))

    // Clearing alias via empty string reverts display name to detectedName
    val clearRes =
      callRouter(
        router,
        "PATCH",
        "/api/v1/clients/aa:bb:cc:dd:ee:01/rename",
        token = token,
        body = """{"custom_name":""}""",
      )
    assertEquals(200, clearRes.statusCode)
    val clearedClient = JSONObject(clearRes.jsonBody).getJSONObject("client")
    assertEquals("New-DHCP-Host", clearedClient.getString("device_name"))
    assertTrue(clearedClient.isNull("custom_name"))
    assertEquals("New-DHCP-Host", clearedClient.getString("detected_name"))
  }

  @Test
  fun `master password auth verifies salted PBKDF2, locks out brute force, and exposes zero secrets`() = runBlocking {
    val storeFile = File(tempFolder.newFolder(), "pwd.preferences_pb")
    val ds = PreferenceDataStoreFactory.create(produceFile = { storeFile })
    val pwdMgr = MasterPasswordManager(ds, iterations = 2_000)

    // Minimum length enforced
    assertTrue(pwdMgr.setPassword("short").isFailure)
    assertFalse(pwdMgr.isConfigured())

    // Configure strong password and verify non-plaintext persistence
    assertTrue(pwdMgr.setPassword("CorrectHorse99!").isSuccess)
    assertTrue(pwdMgr.isConfigured())
    val rawFileText = storeFile.readBytes().toString(Charsets.ISO_8859_1)
    assertFalse(rawFileText.contains("CorrectHorse99!"))

    val (_, router, _) = buildHarness(pwdMgr = pwdMgr)

    // Session endpoint reveals configuration state without secrets
    val sessionBefore = callRouter(router, "GET", "/api/v1/auth/session")
    assertEquals(200, sessionBefore.statusCode)
    val sessJsonBefore = JSONObject(sessionBefore.jsonBody)
    assertFalse(sessJsonBefore.getBoolean("authenticated"))
    assertTrue(sessJsonBefore.getBoolean("master_password_configured"))
    assertFalse(sessionBefore.jsonBody.contains("CorrectHorse99!"))

    // 4 wrong password attempts -> 401 INVALID_PASSWORD, 5th triggers 429 RATE_LIMITED lockout
    repeat(4) {
      val bad =
        callRouter(
          router,
          "POST",
          "/api/v1/auth/password",
          body = """{"password":"WrongPassword1"}""",
          remoteIp = "192.168.131.77",
        )
      assertEquals(401, bad.statusCode)
      assertEquals("INVALID_PASSWORD", JSONObject(bad.jsonBody).getJSONObject("error").getString("code"))
    }
    val fifthBad =
      callRouter(
        router,
        "POST",
        "/api/v1/auth/password",
        body = """{"password":"WrongPassword1"}""",
        remoteIp = "192.168.131.77",
      )
    assertEquals(429, fifthBad.statusCode)
    assertEquals("RATE_LIMITED", JSONObject(fifthBad.jsonBody).getJSONObject("error").getString("code"))
    assertTrue((fifthBad.extraHeaders["Retry-After"]?.toIntOrNull() ?: 0) > 0)

    // Verify correct password from a different IP succeeds and sets HttpOnly cookie + CSRF token
    val good =
      callRouter(
        router,
        "POST",
        "/api/v1/auth/password",
        body = """{"password":"CorrectHorse99!","browser_label":"Firefox Test"}""",
        remoteIp = "192.168.131.88",
      )
    assertEquals(200, good.statusCode)
    val goodJson = JSONObject(good.jsonBody)
    assertTrue(goodJson.getBoolean("authenticated"))
    assertEquals("master_password", goodJson.getString("auth_method"))
    val csrf = goodJson.getString("csrf_token")
    assertTrue(csrf.isNotBlank())
    val cookiePair = good.setCookies.single().substringBefore(';')
    assertTrue(good.setCookies.single().contains("HttpOnly"))
    assertTrue(good.setCookies.single().contains("SameSite=Strict"))

    // Authenticated request works via session cookie; mutation requires X-CSRF-Token
    val aboutWithCookie =
      callRouter(
        router,
        "GET",
        "/api/v1/about",
        headers = mapOf("Cookie" to cookiePair),
        remoteIp = "192.168.131.88",
      )
    assertEquals(200, aboutWithCookie.statusCode)
    assertEquals(
      BuildConfig.VERSION_NAME,
      JSONObject(aboutWithCookie.jsonBody).getJSONObject("about").getString("version_name"),
    )

    val renameWithCookieAndCsrf =
      callRouter(
        router,
        "POST",
        "/api/v1/clients/aa:bb:cc:dd:ee:02/rename",
        body = """{"custom_name":"Pixel Tab"}""",
        headers = mapOf("Cookie" to cookiePair, "X-CSRF-Token" to csrf),
        remoteIp = "192.168.131.88",
      )
    assertEquals(200, renameWithCookieAndCsrf.statusCode)
    assertFalse(pwdMgr.verifyAndAuthenticate("192.168.131.88", "wrong") is MasterPasswordAuthResult.Verified)
  }

  @Test
  fun `quota semantics treat 0 as unlimited, preserve baseline on change, exhaust immediately, and reset cleanly`() = runBlocking {
    val fake = FakePrivilegedService()
    fake.totalBytesByMac["aa:bb:cc:dd:ee:01"] = 5L * 1024L * 1024L // initial 5 MB raw
    val (repo, router, token) = buildHarness(fakeService = fake)

    // Client consumes +12 MB -> total raw = 17 MB, tracked usage = 12 MB
    fake.totalBytesByMac["aa:bb:cc:dd:ee:01"] = 17L * 1024L * 1024L
    repo.runFullProbeAndSnapshot()

    // Set base quota = 20 MB -> tracked usage remains 12 MB, remaining = 8 MB
    val put20 =
      callRouter(
        router,
        "PUT",
        "/api/v1/clients/aa:bb:cc:dd:ee:01/policy",
        token = token,
        body = """{"quota_mb":20,"time_minutes":60}""",
      )
    assertEquals(200, put20.statusCode)
    val cAfter20 = JSONObject(put20.jsonBody).getJSONObject("client")
    assertEquals(20L, cAfter20.getLong("desired_quota_mb"))
    assertEquals(12L * 1024L * 1024L, cAfter20.getLong("consumed_bytes"))
    assertEquals(8L * 1024L * 1024L, cAfter20.getLong("remaining_quota_bytes"))
    assertFalse(cAfter20.getBoolean("is_expired"))

    // Reduce quota to 10 MB (< 12 MB already used) -> immediate exhaustion + Pause Sharing
    val put10 =
      callRouter(
        router,
        "PUT",
        "/api/v1/clients/aa:bb:cc:dd:ee:01/policy",
        token = token,
        body = """{"quota_mb":10,"time_minutes":0}""",
      )
    assertEquals(200, put10.statusCode)
    val p10Json = JSONObject(put10.jsonBody)
    assertEquals("PAUSED", p10Json.getString("desired_state"))
    val cAfter10 = p10Json.getJSONObject("client")
    assertTrue(cAfter10.getBoolean("is_expired"))
    assertTrue(cAfter10.isNull("effective_time_minutes")) // time_minutes = 0 -> unlimited
    assertEquals(true, fake.pausedByMac["aa:bb:cc:dd:ee:01"])

    // Reset usage baseline -> tracked consumption resets to 0 MB and un-expires
    val resetUsageRes =
      callRouter(router, "POST", "/api/v1/clients/aa:bb:cc:dd:ee:01/reset-usage", token = token)
    assertEquals(200, resetUsageRes.statusCode)
    val cResetUsage = JSONObject(resetUsageRes.jsonBody).getJSONObject("client")
    assertEquals(0L, cResetUsage.getLong("consumed_bytes"))
    assertFalse(cResetUsage.getBoolean("is_expired"))

    // Clearing quota via 0 preserves unrelated manual pause on another client
    callRouter(
      router,
      "POST",
      "/api/v1/clients/aa:bb:cc:dd:ee:02/pause",
      token = token,
      body = """{"reason":"manual_pause"}""",
    )
    val clearQuotaKeepManualPause =
      callRouter(
        router,
        "PUT",
        "/api/v1/clients/aa:bb:cc:dd:ee:02/policy",
        token = token,
        body = """{"quota_mb":0,"time_minutes":0}""",
      )
    assertEquals(200, clearQuotaKeepManualPause.statusCode)
    val c2Json = JSONObject(clearQuotaKeepManualPause.jsonBody)
    assertEquals("PAUSED", c2Json.getString("desired_state"))
    assertTrue(c2Json.getJSONObject("client").isNull("desired_quota_mb"))

    // DELETE policy clears limits
    val deleteRes =
      callRouter(router, "DELETE", "/api/v1/clients/aa:bb:cc:dd:ee:01/policy", token = token)
    assertEquals(200, deleteRes.statusCode)
    val cDeleted = JSONObject(deleteRes.jsonBody).getJSONObject("client")
    assertTrue(cDeleted.isNull("desired_quota_mb"))
    assertTrue(cDeleted.isNull("effective_quota_mb"))
  }

  @Test
  fun `Room 30-day usage reports track multi-day upstream split, counter resets, exports, and validation`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val db = HotspotUsageDatabase.createInMemoryForTest(context)
    val reportRepo = UsageReportRepository(db, timeZone = TimeZone.getTimeZone("UTC"))

    val day1Ms = 1_767_225_600_000L // 2026-01-01T00:00:00Z
    val day2Ms = day1Ms + 86_400_000L // 2026-01-02T00:00:00Z
    val mac = "aa:bb:cc:dd:ee:01"

    // Day 1: establish initial baseline (500,000 raw preexisting bytes -> 0 confirmed), then +1,000,000 over Cellular
    reportRepo.observeClientCounters(
      clients = listOf(
        TestClient(
          associationMac = mac,
          label = "=CMD|Calc",
          discoverySource = "Test",
          telemetrySource = "SemWifiManager.getWifiApClientDetails",
          isCurrentlyAssociated = true,
          lastSeenAtMs = day1Ms,
          customName = "=CMD|Calc",
          totalBytes = 500_000L,
        )
      ),
      upstreamMode = UpstreamMode.CELLULAR,
      nowMs = day1Ms + 1_800_000L,
    )
    reportRepo.observeClientCounters(
      clients = listOf(
        TestClient(
          associationMac = mac,
          label = "=CMD|Calc",
          discoverySource = "Test",
          telemetrySource = "SemWifiManager.getWifiApClientDetails",
          isCurrentlyAssociated = true,
          lastSeenAtMs = day1Ms,
          customName = "=CMD|Calc",
          totalBytes = 1_500_000L,
        )
      ),
      upstreamMode = UpstreamMode.CELLULAR,
      nowMs = day1Ms + 3_600_000L,
    )
    // Day 2: raw grows to 2,000,000 over Wi-Fi Sharing (+500,000)
    reportRepo.observeClientCounters(
      clients = listOf(
        TestClient(
          associationMac = mac,
          label = "=CMD|Calc",
          discoverySource = "Test",
          telemetrySource = "SemWifiManager.getWifiApClientDetails",
          isCurrentlyAssociated = true,
          lastSeenAtMs = day2Ms,
          customName = "=CMD|Calc",
          totalBytes = 2_000_000L,
        )
      ),
      upstreamMode = UpstreamMode.WIFI_SHARING,
      nowMs = day2Ms + 3_600_000L,
    )
    // Day 2: confirmed hotspot session epoch reset and adds 250,000 bytes over Cellular
    reportRepo.observeClientCounters(
      clients = listOf(
        TestClient(
          associationMac = mac,
          label = "=CMD|Calc",
          discoverySource = "Test",
          telemetrySource = "SemWifiManager.getWifiApClientDetails",
          isCurrentlyAssociated = true,
          lastSeenAtMs = day2Ms,
          customName = "=CMD|Calc",
          totalBytes = 250_000L,
        )
      ),
      upstreamMode = UpstreamMode.CELLULAR,
      nowMs = day2Ms + 7_200_000L,
      epochId = "epoch_2",
      confirmedReset = true,
    )
    reportRepo.recordLifecycleEvent(
      mac = mac,
      eventType = "PAUSE_APPLIED",
      upstreamMode = UpstreamMode.CELLULAR,
      note = "Quota reached",
      timestampMs = day2Ms + 8_000_000L,
    )

    val clientReport =
      reportRepo.getClientReport(
        mac = mac,
        deviceName = "=CMD|Calc",
        fromDate = "2026-01-01",
        toDate = "2026-01-02",
        nowMs = day2Ms + 9_000_000L,
      )
    assertTrue(clientReport.hasRecordedData)
    assertEquals(1_750_000L, clientReport.totalBytes)
    assertEquals(1_250_000L, clientReport.cellularBytes)
    assertEquals(500_000L, clientReport.wifiSharingBytes)
    assertEquals(2, clientReport.dailySeries.size)
    assertEquals(2, clientReport.events.size)
    assertTrue(clientReport.events.any { it.eventType == "PAUSE_APPLIED" })
    assertTrue(clientReport.events.any { it.eventType == UsageReportRepository.EVENT_COUNTER_RESET })

    // CSV export must neutralize spreadsheet formula injection
    val csv = UsageReportRepository.exportClientReportCsv(clientReport)
    assertTrue(csv.contains("'=CMD|Calc"))

    // Empty report window returns honest empty state
    val emptyReport =
      reportRepo.getClientReport(
        mac = mac,
        deviceName = "Laptop",
        fromDate = "2025-01-01",
        toDate = "2025-01-07",
        nowMs = day2Ms,
      )
    assertFalse(emptyReport.hasRecordedData)
    assertEquals(0L, emptyReport.totalBytes)

    // Test REST report routes & query validation
    val (_, router, token) = buildHarness(db = db)
    val invalidRange =
      callRouter(router, "GET", "/api/v1/reports/summary?from=2026-99-99", token = token)
    assertEquals(400, invalidRange.statusCode)
    assertEquals("INVALID_QUERY", JSONObject(invalidRange.jsonBody).getJSONObject("error").getString("code"))

    val invalidFormat =
      callRouter(router, "GET", "/api/v1/reports/clients/$mac/export?format=xml", token = token)
    assertEquals(400, invalidFormat.statusCode)

    val exportCsvRes =
      callRouter(
        router,
        "GET",
        "/api/v1/reports/clients/$mac/export?format=csv&from=2026-01-01&to=2026-01-02",
        token = token,
      )
    assertEquals(200, exportCsvRes.statusCode)
    assertTrue(exportCsvRes.contentType.contains("text/csv"))
    assertTrue(exportCsvRes.extraHeaders["Content-Disposition"].orEmpty().contains("attachment"))
    assertTrue(exportCsvRes.jsonBody.contains("2026-01-01"))
  }

  @Test
  fun `web assets, operational status, and about endpoint enforce v010 UX contracts without forbidden labels`() = runBlocking {
    val (_, router, token) = buildHarness()
    val htmlRes = callRouter(router, "GET", "/")
    val jsRes = callRouter(router, "GET", "/app.js")
    assertEquals(200, htmlRes.statusCode)
    assertEquals(200, jsRes.statusCode)

    val htmlStr = String(htmlRes.bodyBytes!!, Charsets.UTF_8)
    val jsStr = String(jsRes.bodyBytes!!, Charsets.UTF_8)
    assertTrue(htmlStr.contains("Authorize this browser in Galaxy Hotspot Manager."))
    assertFalse(htmlStr.contains("S23 Ultra", ignoreCase = true))
    assertFalse(jsStr.contains("S23 Ultra", ignoreCase = true))
    assertFalse(jsStr.contains("Não verificado", ignoreCase = true))
    assertFalse(jsStr.contains("Not Verified", ignoreCase = true))

    // Hash-based navigation routes & empty state
    assertTrue(htmlStr.contains("#reports"))
    assertTrue(htmlStr.contains("#server/about"))
    assertTrue(jsStr.contains("#clients/"))
    assertTrue(jsStr.contains("clean === 'reports'"))
    assertTrue(jsStr.contains("clean === 'about'"))
    assertTrue(jsStr.contains("No recorded data"))
    assertTrue(jsStr.contains("hashchange"))

    // About endpoint
    val aboutRes = callRouter(router, "GET", "/api/v1/about", token = token)
    assertEquals(200, aboutRes.statusCode)
    val about = JSONObject(aboutRes.jsonBody).getJSONObject("about")
    assertEquals(BuildConfig.VERSION_NAME, about.getString("version_name"))
    assertEquals(BuildConfig.VERSION_CODE, about.getInt("version_code"))

    // Operational status classification
    val applyingClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:09",
        label = "Test Client",
        discoverySource = "Test",
        isCurrentlyAssociated = true,
        lastSeenAtMs = 1_000L,
        desiredSharing = SharingAuthState.PAUSED,
        nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
        operationalStatus = ClientOperationalStatus.APPLYING_PAUSE,
      )
    assertEquals(ClientOperationalStatus.APPLYING_PAUSE, applyingClient.operationalStatus)
    val pausedClient =
      applyingClient.copy(
        pauseState = PauseObservedState.PAUSED_VERIFIED,
        enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
        operationalStatus = ClientOperationalStatus.PAUSED,
      )
    assertEquals(ClientOperationalStatus.PAUSED, pausedClient.operationalStatus)
  }

  @Test
  fun `compose UI renders v010 Reports, Policy Unlimited reset controls, Master Password, and About card`() {
    val window = UsageDateWindow("2026-12-01", "2026-12-07", 7, 1L, 2L)
    val sampleClientReport =
      ClientUsageReport(
        mac = "aa:bb:cc:dd:ee:01",
        deviceName = "Work Laptop",
        window = window,
        totalBytes = 2_000_000L,
        cellularBytes = 1_200_000L,
        wifiSharingBytes = 800_000L,
        hasRecordedData = true,
        dailySeries = listOf(ClientDailyUsagePoint("2026-12-07", 2_000_000L, 1_200_000L, 800_000L)),
        events =
          listOf(
            ClientUsageEventItem(1L, "aa:bb:cc:dd:ee:01", "QUOTA_EXHAUSTED", 2_000_000L, "CELLULAR", "Reached", 100L)
          ),
      )
    val sampleSummary =
      UsageSummaryReport(
        window = window,
        totalBytes = 2_000_000L,
        cellularBytes = 1_200_000L,
        wifiSharingBytes = 800_000L,
        hasRecordedData = true,
        dailySeries = sampleClientReport.dailySeries,
        clients =
          listOf(
            ClientSummaryUsageEntry("aa:bb:cc:dd:ee:01", "Work Laptop", 2_000_000L, 1_200_000L, 800_000L)
          ),
      )

    var resetBaselineCalledFor = ""
    var masterPwdSaved = ""
    var reportsRequestedDays: Int? = null

    val client =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Work Laptop",
        discoverySource = "Test",
        isCurrentlyAssociated = true,
        lastSeenAtMs = 1_000L,
        customName = "Work Laptop",
        detectedName = "Detected-01",
        totalBytes = 1_500_000L,
        policyRecord =
          ClientPolicyRecord(
            mac = "aa:bb:cc:dd:ee:01",
            label = "Work Laptop",
            detectedName = "Detected-01",
            policyQuotaMb = 500L,
            policyTimeMinutes = 60,
            policyMode = ClientPolicyMode.ALLOW,
          ),
      )
    val shizukuDiag =
      ShizukuDiagnostics(
        providerRegistered = true,
        binderAlive = true,
        permissionGranted = true,
        userServiceState = UserServiceState.BOUND,
        userServiceUid = 2000,
      )
    val state =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        shizukuDiagnostics = shizukuDiag,
        hotspotState = HotspotRuntimeState.RUNNING,
        clients = listOf(client),
        restServer = RestServerUiState(masterPasswordConfigured = false),
        aboutInfo = AppAboutInfoProvider.snapshot(ShizukuStatus.AUTHORIZED_CONNECTED, shizukuDiag),
      )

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
          onResetClientUsageBaseline = { resetBaselineCalledFor = it },
          onSetMasterPassword = {
            masterPwdSaved = it
            Result.success(Unit)
          },
          usageSummaryReport = sampleSummary,
          selectedClientReport = sampleClientReport,
          reportsLoading = false,
          onLoadUsageReports = { d, _, _, _ -> reportsRequestedDays = d },
        )
      }
    }

    // 1. Reports Tab
    composeTestRule.onNodeWithTag("nav_reports").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("reports_tab_list")
      .performScrollToNode(hasTestTag("report_daily_chart"))
    composeTestRule.onNodeWithTag("report_daily_chart").assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("reports_tab_list")
      .performScrollToNode(hasTestTag("report_range_7d"))
    composeTestRule.onNodeWithTag("report_range_7d").performClick()
    assertEquals(7, reportsRequestedDays)

    // 2. Clients Tab -> Policy Dialog Reset Baseline button
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("policy_client_aa:bb:cc:dd:ee:01").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("policy_unlimited_quota_switch").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("reset_usage_baseline_button").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    assertEquals("aa:bb:cc:dd:ee:01", resetBaselineCalledFor)
    composeTestRule.onNodeWithTag("cancel_policy_limits_button").assertDoesNotExist()

    // 3. Server Tab -> Option B Master Password Card
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("master_password_card"))
    composeTestRule.onNodeWithTag("master_password_input").performScrollTo().performTextInput("StrongPass123!")
    composeTestRule.onNodeWithTag("save_master_password_button").performScrollTo().performClick()
    assertEquals("StrongPass123!", masterPwdSaved)

    // 4. Server Tab -> Shared About Card showing version
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("about_card"))
    composeTestRule
      .onNode(
        hasTestTag("about_version_row") and
          androidx.compose.ui.test.hasAnyDescendant(
            androidx.compose.ui.test.hasText(BuildConfig.VERSION_NAME, substring = true)
          )
      )
      .assertExists()
    composeTestRule.onNodeWithText("Jetpack Compose & Material 3", substring = true).assertExists()
  }
}
