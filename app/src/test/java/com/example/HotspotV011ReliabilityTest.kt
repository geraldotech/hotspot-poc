package com.example

import android.content.Context
import android.content.ContextWrapper
import android.database.sqlite.SQLiteDatabase
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.DetectedNetworkInterface
import com.example.model.EffectiveEnforcementPath
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.ListenerBindOutcome
import com.example.model.NativeApiCallStatus
import com.example.model.NativePauseInvestigationState
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseMethodCandidate
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.RestServerUiState
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.UpstreamMode
import com.example.model.UserServiceState
import com.example.policy.LimitEnforcementEvaluator
import com.example.reporting.ClientDailyUsagePoint
import com.example.reporting.ClientSummaryUsageEntry
import com.example.reporting.ClientUsageEventItem
import com.example.reporting.ClientUsageReport
import com.example.reporting.HotspotUsageDatabase
import com.example.reporting.UsageDateWindow
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordManager
import com.example.security.PairingClaimOutcome
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.security.SessionStorageCipher
import com.example.server.EmbeddedRestServer
import com.example.server.HttpRequestData
import com.example.server.HttpResponseData
import com.example.server.NetworkDiscoverySnapshot
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.shizuku.SamsungPauseSharingInspector
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.VerificationMonitor
import java.io.File
import java.net.HttpURLConnection
import java.net.ServerSocket
import java.net.URL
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
class HotspotV011ReliabilityTest {

  @get:Rule val composeTestRule = createComposeRule()
  @get:Rule val tempFolder = TemporaryFolder()

  private class FakePrivilegedService : ISoftApPrivilegedService.Stub() {
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long?>()
    val telemetrySourceByMac = ConcurrentHashMap<String, String>()
    val invokedCalls = CopyOnWriteArrayList<Pair<String, Boolean>>()
    val nativeLimitCalls = CopyOnWriteArrayList<Triple<String, String, Long>>()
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
        val hasNull = telemetrySourceByMac[mac] == "Unavailable"
        val bytes = if (hasNull) null else (totalBytesByMac[mac] ?: 0L)
        val obj =
          JSONObject()
            .put("mac", mac)
            .put("detectedName", "Detected-Client-${idx + 1}")
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", "192.168.43.${11 + idx}")
            .put("isPaused", pausedByMac[mac] ?: false)
            .put(
              "telemetrySource",
              telemetrySourceByMac[mac] ?: "SemWifiManager.getWifiApClientDetails",
            )
            .put("lastSeenAtMs", System.currentTimeMillis())
        if (bytes != null) {
          obj.put("txBytes", bytes / 4L).put("rxBytes", (bytes * 3L) / 4L).put("totalBytes", bytes)
        } else {
          obj.put("txBytes", JSONObject.NULL).put("rxBytes", JSONObject.NULL).put("totalBytes", JSONObject.NULL)
        }
        arr.put(obj)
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
        .put(
          "methodCandidates",
          JSONArray()
            .put(
              JSONObject()
                .put("owner", "SemWifiManager")
                .put("signature", "SemWifiManager.setWifiApClientMobileDataLimit(String, long)")
                .put("category", "SCOPE_B_CLIENT_LIMIT")
                .put("authStatus", "CANDIDATE_CALLABLE")
                .put("detail", "Mock callable data limit")
            )
            .put(
              JSONObject()
                .put("owner", "SemWifiManager")
                .put("signature", "SemWifiManager.setWifiApClientTimeLimit(String, long)")
                .put("category", "SCOPE_B_CLIENT_LIMIT")
                .put("authStatus", "CANDIDATE_CALLABLE")
                .put("detail", "Mock callable time limit")
            ),
        )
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

    override fun probePerClientNativeLimit(mac: String?, limitType: String?, rawValue: Long): String {
      val cleanMac = mac.orEmpty().lowercase()
      val type = limitType.orEmpty()
      nativeLimitCalls.add(Triple(cleanMac, type, rawValue))
      return JSONObject()
        .put("ok", true)
        .put("targetMac", cleanMac)
        .put("limitType", type)
        .put("rawValuePassed", rawValue)
        .put("readbackMatched", false)
        .put("verificationNote", "Stub probe")
        .toString()
    }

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
    cipher: SessionStorageCipher? = null,
    discoverer: (() -> NetworkDiscoverySnapshot)? = null,
  ): HarnessBundle = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val policyStore = ClientPolicyStore(context)
    val backupStore = ConfigBackupStore(context)
    policyStore.clearAll()
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context)
    tokenManager.ensureTokenInitialized()
    val browserSessionManager =
      if (cipher != null) BrowserSessionManager(context = context, storageCipher = cipher)
      else BrowserSessionManager(context = context)
    browserSessionManager.resetForTests()
    val prefs = ServerPreferencesStore(context)
    prefs.saveLimitEnforcementMode(LimitEnforcementMode.AUTO)
    val usageDb = db ?: HotspotUsageDatabase.createInMemoryForTest(context)
    val usageRepo = UsageReportRepository(usageDb, timeZone = TimeZone.getTimeZone("UTC"))
    val masterPwd =
      MasterPasswordManager.createForTest(
        File(tempFolder.newFolder(), "master_pwd_v011.preferences_pb"),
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
    val server =
      EmbeddedRestServer(
        router =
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
          ),
        logger = logger,
        networkSnapshotDiscoverer = discoverer ?: { NetworkDiscoverySnapshot(emptyList()) },
      )
    repo.attachRestServer(server)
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
    HarnessBundle(repo, router, token, server, browserSessionManager, usageRepo, fakeService)
  }

  private data class HarnessBundle(
    val repo: HotspotRepository,
    val router: RestApiRouter,
    val token: String,
    val server: EmbeddedRestServer,
    val sessionManager: BrowserSessionManager,
    val usageRepo: UsageReportRepository,
    val fakeService: FakePrivilegedService,
  )

  private suspend fun callRouter(
    router: RestApiRouter,
    method: String,
    path: String,
    token: String? = null,
    body: String = "",
    remoteIp: String = "192.168.131.50",
  ): HttpResponseData {
    val h = LinkedHashMap<String, String>()
    if (token != null) h["Authorization"] = "Bearer $token"
    if (body.isNotEmpty()) h["Content-Type"] = "application/json"
    return router.handleRequest(
      HttpRequestData(method = method, rawPath = path, headers = h, body = body, remoteIp = remoteIp)
    )
  }

  @Test
  fun `1 Room MIGRATION_1_2 preserves existing v1 rows without destructive wipe`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val dbFile = tempFolder.newFile("usage_v1_upgrade.db")
    val day1 = "2026-01-01"
    val day1Ts = 1_767_225_600_000L + 3_600_000L
    val mac = "aa:bb:cc:dd:ee:01"

    // Seed an authentic Room schema version 1 database file
    SQLiteDatabase.openOrCreateDatabase(dbFile, null).use { sql ->
      sql.execSQL(
        "CREATE TABLE IF NOT EXISTS `daily_client_usage` (`date_yyyy_mm_dd` TEXT NOT NULL, `mac` TEXT NOT NULL, `total_bytes` INTEGER NOT NULL, `cellular_bytes` INTEGER NOT NULL, `wifi_sharing_bytes` INTEGER NOT NULL, `updated_at_ms` INTEGER NOT NULL, PRIMARY KEY(`date_yyyy_mm_dd`, `mac`))"
      )
      sql.execSQL(
        "CREATE TABLE IF NOT EXISTS `client_usage_events` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `mac` TEXT NOT NULL, `event_type` TEXT NOT NULL, `delta_bytes` INTEGER, `upstream_mode` TEXT NOT NULL, `note` TEXT NOT NULL, `timestamp_ms` INTEGER NOT NULL)"
      )
      sql.execSQL(
        "CREATE TABLE IF NOT EXISTS `usage_accounting_checkpoints` (`mac` TEXT NOT NULL, `last_raw_counter_bytes` INTEGER NOT NULL, `last_observed_at_ms` INTEGER NOT NULL, PRIMARY KEY(`mac`))"
      )
      sql.execSQL(
        "INSERT INTO daily_client_usage VALUES (?, ?, 3000000, 2000000, 1000000, ?)",
        arrayOf<Any>(day1, mac, day1Ts),
      )
      sql.execSQL(
        "INSERT INTO client_usage_events (mac, event_type, delta_bytes, upstream_mode, note, timestamp_ms) VALUES (?, 'PAUSE_APPLIED', 0, 'CELLULAR', 'v1 persisted event', ?)",
        arrayOf<Any>(mac, day1Ts),
      )
      sql.execSQL(
        "INSERT INTO usage_accounting_checkpoints VALUES (?, 5000000, ?)",
        arrayOf<Any>(mac, day1Ts),
      )
      sql.version = 1
    }

    val migratedDb =
      androidx.room.Room.databaseBuilder(
        context,
        HotspotUsageDatabase::class.java,
        dbFile.absolutePath,
      )
        .addMigrations(HotspotUsageDatabase.MIGRATION_1_2)
        .build()

    try {
      val repo = UsageReportRepository(migratedDb, timeZone = TimeZone.getTimeZone("UTC"))
      val before =
        repo.getClientReport(
          mac = mac,
          deviceName = "Migrated Laptop",
          fromDate = day1,
          toDate = day1,
          nowMs = day1Ts + 1000L,
        )
      assertTrue(before.hasRecordedData)
      assertEquals(3_000_000L, before.totalBytes)
      assertEquals(2_000_000L, before.cellularBytes)
      assertEquals(1_000_000L, before.wifiSharingBytes)
      assertEquals(0L, before.unattributedBytes)
      assertEquals(1, before.events.size)

      // Next observation delta (+1,200,000 from 5,000,000 -> 6,200,000) accumulates atop v1 checkpoint
      repo.observeClientCounters(
        clients = listOf(
          TestClient(
            associationMac = mac,
            label = "Migrated Laptop",
            discoverySource = "Test",
            telemetrySource = "SemWifiManager.getWifiApClientDetails",
            isCurrentlyAssociated = true,
            lastSeenAtMs = day1Ts + 60_000L,
            totalBytes = 6_200_000L,
          )
        ),
        upstreamMode = UpstreamMode.CELLULAR,
        nowMs = day1Ts + 60_000L,
      )
      val after =
        repo.getClientReport(
          mac = mac,
          deviceName = "Migrated Laptop",
          fromDate = day1,
          toDate = day1,
          nowMs = day1Ts + 65_000L,
        )
      assertEquals(4_200_000L, after.totalBytes)
      assertEquals(3_200_000L, after.cellularBytes)
    } finally {
      migratedDb.close()
    }
  }

  @Test
  fun `2 Day-1 preexisting counters anchor baseline at zero and duplicate polls are idempotent`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val db = HotspotUsageDatabase.createInMemoryForTest(context)
    try {
      val repo = UsageReportRepository(db, timeZone = TimeZone.getTimeZone("UTC"))
      val dayMs = 1_767_225_600_000L + 3_600_000L
      val mac = "aa:bb:cc:dd:ee:01"

      fun clientWithRaw(raw: Long) =
        TestClient(
          associationMac = mac,
          label = "Pixel",
          discoverySource = "Test",
          telemetrySource = "SemWifiManager.getWifiApClientDetails",
          isCurrentlyAssociated = true,
          lastSeenAtMs = dayMs,
          totalBytes = raw,
        )

      // First sighting with 10,000,000 preexisting session bytes -> 0 confirmed daily usage
      repo.observeClientCounters(listOf(clientWithRaw(10_000_000L)), UpstreamMode.CELLULAR, dayMs)
      // Duplicate identical poll -> still 0 confirmed daily usage
      repo.observeClientCounters(listOf(clientWithRaw(10_000_000L)), UpstreamMode.CELLULAR, dayMs + 5_000L)
      val baselineReport =
        repo.getClientReport(mac, "Pixel", fromDate = "2026-01-01", toDate = "2026-01-01", nowMs = dayMs + 5_000L)
      assertEquals(0L, baselineReport.totalBytes)

      // Genuine +2,500,000 increment
      repo.observeClientCounters(listOf(clientWithRaw(12_500_000L)), UpstreamMode.CELLULAR, dayMs + 10_000L)
      // Repeated poll at same counter value -> remains 2,500,000
      repo.observeClientCounters(listOf(clientWithRaw(12_500_000L)), UpstreamMode.CELLULAR, dayMs + 15_000L)

      val after =
        repo.getClientReport(mac, "Pixel", fromDate = "2026-01-01", toDate = "2026-01-01", nowMs = dayMs + 15_000L)
      assertEquals(2_500_000L, after.totalBytes)
      assertEquals(2_500_000L, after.cellularBytes)
      assertEquals("CONFIRMED", after.telemetryStatus)
      assertEquals(0, after.discontinuityCount)
    } finally {
      db.close()
    }
  }

  @Test
  fun `3 Ambiguous counter drops and source switches record discontinuities with zero fabricated bytes vs confirmed epoch reset`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val db = HotspotUsageDatabase.createInMemoryForTest(context)
    try {
      val repo = UsageReportRepository(db, timeZone = TimeZone.getTimeZone("UTC"))
      val dayMs = 1_767_225_600_000L + 3_600_000L
      val mac = "aa:bb:cc:dd:ee:02"

      fun client(raw: Long, source: String) =
        TestClient(
          associationMac = mac,
          label = "Laptop",
          discoverySource = "Test",
          telemetrySource = source,
          isCurrentlyAssociated = true,
          lastSeenAtMs = dayMs,
          totalBytes = raw,
        )

      // Baseline 1,000,000 -> +1,500,000
      repo.observeClientCounters(listOf(client(1_000_000L, "SemWifiManager.getWifiApClientDetails")), UpstreamMode.CELLULAR, dayMs, epochId = "epoch_1")
      repo.observeClientCounters(listOf(client(2_500_000L, "SemWifiManager.getWifiApClientDetails")), UpstreamMode.CELLULAR, dayMs + 10_000L, epochId = "epoch_1")

      // Ambiguous drop (2,500,000 -> 400,000) without confirmedReset=true: emits COUNTER_DISCONTINUITY and fabricates 0 bytes
      repo.observeClientCounters(listOf(client(400_000L, "SemWifiManager.getWifiApClientDetails")), UpstreamMode.CELLULAR, dayMs + 20_000L, epochId = "epoch_1", confirmedReset = false)

      // Source switch -> emits COUNTER_DISCONTINUITY and fabricates 0 bytes
      repo.observeClientCounters(listOf(client(900_000L, "Kernel /proc/net/arp")), UpstreamMode.CELLULAR, dayMs + 30_000L, epochId = "epoch_1", confirmedReset = false)

      // Confirmed new hotspot epoch reset -> records 300,000 confirmed bytes + COUNTER_RESET
      repo.observeClientCounters(listOf(client(300_000L, "Kernel /proc/net/arp")), UpstreamMode.CELLULAR, dayMs + 40_000L, epochId = "epoch_2", confirmedReset = true)

      val report = repo.getClientReport(mac, "Laptop", fromDate = "2026-01-01", toDate = "2026-01-01", nowMs = dayMs + 45_000L)
      assertEquals(1_800_000L, report.totalBytes) // 1,500,000 + 300,000
      assertEquals(2, report.discontinuityCount)
      assertEquals("PARTIAL", report.telemetryStatus)
      assertTrue(report.events.any { it.eventType == UsageReportRepository.EVENT_COUNTER_RESET && it.deltaBytes == 300_000L })
      assertEquals(2, report.events.count { it.eventType == UsageReportRepository.EVENT_COUNTER_DISCONTINUITY && it.deltaBytes == 0L })

      // Verify ClientPolicyStore.recordRawBytesObservation keeps tracked delta monotonic across drop & source shift
      var pol =
        ClientPolicyRecord(
          mac = mac,
          policyQuotaMb = 10L,
        )
      pol = ClientPolicyStore.recordRawBytesObservation(pol, 1_000_000L, dayMs, "SemWifiManager.getWifiApClientDetails")
      pol = ClientPolicyStore.recordRawBytesObservation(pol, 2_500_000L, dayMs + 10_000L, "SemWifiManager.getWifiApClientDetails")
      assertEquals(1_500_000L, pol.trackedUsageBytes)
      pol = ClientPolicyStore.recordRawBytesObservation(pol, 400_000L, dayMs + 20_000L, "SemWifiManager.getWifiApClientDetails", confirmedReset = false)
      assertEquals(1_500_000L, pol.trackedUsageBytes)
      assertEquals(1, pol.discontinuityCount)
    } finally {
      db.close()
    }
  }

  @Test
  fun `4 Unavailable Wi-Fi Sharing counters emit one COUNTER_UNAVAILABLE event and never report 0 confirmed bytes`() = runBlocking {
    val fake =
      FakePrivilegedService().apply {
        upstreamMode = "WIFI_SHARING"
        telemetrySourceByMac["aa:bb:cc:dd:ee:01"] = "Unavailable"
        telemetrySourceByMac["aa:bb:cc:dd:ee:02"] = "Unavailable"
      }
    val harness = buildHarness(fakeService = fake)
    harness.repo.runFullProbeAndSnapshot()

    val dayMs = System.currentTimeMillis()
    val today = harness.usageRepo.formatDate(dayMs)
    val reportAfterTwoPolls = harness.usageRepo.getClientReport("aa:bb:cc:dd:ee:01", "Tablet", fromDate = today, toDate = today, nowMs = dayMs + 5_000L)
    assertEquals("UNAVAILABLE", reportAfterTwoPolls.telemetryStatus)
    assertEquals(1, reportAfterTwoPolls.events.count { it.eventType == UsageReportRepository.EVENT_COUNTER_UNAVAILABLE })
    assertEquals(0L, reportAfterTwoPolls.totalBytes)

    // Subsequent distinct epoch emits once even on repeated polls within that epoch
    val client =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Tablet",
        discoverySource = "Test",
        telemetrySource = "Unavailable",
        isCurrentlyAssociated = true,
        lastSeenAtMs = dayMs,
        totalBytes = null,
      )
    harness.usageRepo.observeClientCounters(listOf(client), UpstreamMode.WIFI_SHARING, dayMs + 2_000L, epochId = "epoch_wifi_next")
    harness.usageRepo.observeClientCounters(listOf(client), UpstreamMode.WIFI_SHARING, dayMs + 5_000L, epochId = "epoch_wifi_next")

    val report = harness.usageRepo.getClientReport("aa:bb:cc:dd:ee:01", "Tablet", fromDate = today, toDate = today, nowMs = dayMs + 5_000L)
    assertEquals("UNAVAILABLE", report.telemetryStatus)
    assertEquals(2, report.events.count { it.eventType == UsageReportRepository.EVENT_COUNTER_UNAVAILABLE })
    assertEquals(0L, report.totalBytes)

    // REST /clients reflects telemetry_unavailable = true and consumed_bytes = null
    val clientsRes = callRouter(harness.router, "GET", "/api/v1/clients", token = harness.token)
    assertEquals(200, clientsRes.statusCode)
    val arr = JSONObject(clientsRes.jsonBody).getJSONArray("clients")
    val first = arr.getJSONObject(0)
    assertTrue(first.getBoolean("telemetry_unavailable"))
    assertTrue(first.isNull("consumed_bytes"))
    assertTrue(first.isNull("raw_total_bytes"))
  }

  @Test
  fun `5 PauseReason precedence preserves MANUAL_PAUSE across credits and baseline reset and rejects stale resume with 409`() = runBlocking {
    val harness = buildHarness()
    val mac = "aa:bb:cc:dd:ee:01"
    harness.fakeService.totalBytesByMac[mac] = 5_000_000L
    harness.repo.runFullProbeAndSnapshot()

    // 1. Apply 20 MB quota (unlimited -> 20 MB quota) then manually pause
    val putRes =
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/clients/$mac/policy",
        token = harness.token,
        body = JSONObject().put("quota_mb", 20).toString(),
      )
    assertEquals(200, putRes.statusCode)

    val pauseRes = callRouter(harness.router, "POST", "/api/v1/clients/$mac/pause", token = harness.token)
    assertEquals(200, pauseRes.statusCode)
    assertTrue(JSONObject(pauseRes.jsonBody).getJSONObject("client").getJSONArray("pause_reasons").toString().contains("MANUAL_PAUSE"))

    // 2. Grant +10 MB credits while MANUAL_PAUSE is active -> MANUAL_PAUSE MUST survive!
    val creditRes =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/clients/$mac/credits",
        token = harness.token,
        body = JSONObject().put("data_mb", 10).toString(),
      )
    assertEquals(200, creditRes.statusCode)
    val creditClient = JSONObject(creditRes.jsonBody).getJSONObject("client")
    assertEquals("PAUSED", creditClient.getString("desired_state"))
    assertTrue(creditClient.getJSONArray("pause_reasons").toString().contains("MANUAL_PAUSE"))
    assertEquals(30, creditClient.getInt("effective_quota_mb"))

    // 3. Reset usage baseline while MANUAL_PAUSE is active -> MANUAL_PAUSE STILL survives!
    val resetBaseRes = callRouter(harness.router, "POST", "/api/v1/clients/$mac/reset-usage", token = harness.token)
    assertEquals(200, resetBaseRes.statusCode)
    assertEquals("PAUSED", JSONObject(resetBaseRes.jsonBody).getJSONObject("client").getString("desired_state"))

    // 4. Resume clears MANUAL_PAUSE cleanly
    val resumeOk = callRouter(harness.router, "POST", "/api/v1/clients/$mac/resume", token = harness.token)
    assertEquals(200, resumeOk.statusCode)
    assertEquals("ACTIVE", JSONObject(resumeOk.jsonBody).getJSONObject("client").getString("desired_state"))

    // 5. Exhaust quota (consume 35 MB against 30 MB effective quota)
    harness.fakeService.totalBytesByMac[mac] = 5_000_000L + 35L * 1024L * 1024L
    harness.repo.runFullProbeAndSnapshot()
    val exhaustedClient = harness.repo.uiState.value.clients.first { it.associationMac == mac }
    assertTrue(PauseReason.DATA_QUOTA_EXHAUSTED in exhaustedClient.policyRecord!!.effectivePauseReasons)

    // 6. Adding +15 MB credits when ONLY DATA_QUOTA_EXHAUSTED blocked restores access immediately!
    val creditRestore =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/clients/$mac/credits",
        token = harness.token,
        body = JSONObject().put("data_mb", 15).toString(),
      )
    assertEquals(200, creditRestore.statusCode)
    assertEquals("ACTIVE", JSONObject(creditRestore.jsonBody).getJSONObject("client").getString("desired_state"))

    // 7. Re-exhaust AND set MANUAL_PAUSE, then call POST /resume -> returns 409 POLICY_LIMIT_STILL_ACTIVE,
    // removes MANUAL_PAUSE while keeping DATA_QUOTA_EXHAUSTED, and does NOT invoke native resume!
    harness.fakeService.totalBytesByMac[mac] = 5_000_000L + 50L * 1024L * 1024L
    harness.repo.runFullProbeAndSnapshot()
    callRouter(harness.router, "POST", "/api/v1/clients/$mac/pause", token = harness.token)
    val callsBefore409 = harness.fakeService.invokedCalls.size
    val conflictRes = callRouter(harness.router, "POST", "/api/v1/clients/$mac/resume", token = harness.token)
    assertEquals(409, conflictRes.statusCode)
    val conflictJson = JSONObject(conflictRes.jsonBody)
    assertFalse(conflictJson.getBoolean("ok"))
    assertEquals("POLICY_LIMIT_STILL_ACTIVE", conflictJson.getJSONObject("error").getString("code"))
    // Native resume was NOT invoked
    assertEquals(callsBefore409, harness.fakeService.invokedCalls.size)

    // Verify unlimited base (quota_mb = 0) stays unlimited even when bonusCreditMb > 0
    val unlimitedPut =
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/clients/$mac/policy",
        token = harness.token,
        body = JSONObject().put("quota_mb", 0).toString(),
      )
    assertEquals(200, unlimitedPut.statusCode)
    val unlimitedClient = JSONObject(unlimitedPut.jsonBody).getJSONObject("client")
    assertTrue(unlimitedClient.isNull("desired_quota_mb"))
    assertTrue(unlimitedClient.isNull("effective_quota_mb"))
  }

  @Test
  fun `6 Enforcement mode API and SamsungPauseSharingInspector MOBILE_DATA classification work accurately`() = runBlocking {
    val harness = buildHarness()

    // Initial GET enforcement mode -> AUTO (App-Managed fallback until native limits verified)
    val getRes = callRouter(harness.router, "GET", "/api/v1/settings/enforcement-mode", token = harness.token)
    assertEquals(200, getRes.statusCode)
    val initialMode = JSONObject(getRes.jsonBody).getJSONObject("limit_enforcement")
    assertEquals("AUTO", initialMode.getString("configured_mode"))
    assertEquals("APP_MANAGED_PAUSE_SHARING", initialMode.getString("effective_data_mode"))

    // Switch to SAMSUNG_NATIVE -> calls Scope B probe cleanly on cellular
    val putNative =
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/settings/enforcement-mode",
        token = harness.token,
        body = JSONObject().put("mode", "SAMSUNG_NATIVE").toString(),
      )
    assertEquals(200, putNative.statusCode)
    val nativeJson = JSONObject(putNative.jsonBody).getJSONObject("limit_enforcement")
    assertEquals("SAMSUNG_NATIVE", nativeJson.getString("configured_mode"))
    assertEquals("SAMSUNG_NATIVE_LIMIT", nativeJson.getString("effective_data_mode"))

    // Verify /api/v1/status mirrors limit_enforcement
    val statusRes = callRouter(harness.router, "GET", "/api/v1/status", token = harness.token)
    assertEquals("SAMSUNG_NATIVE", JSONObject(statusRes.jsonBody).getJSONObject("limit_enforcement").getString("configured_mode"))

    // Validation errors (400 missing field, 422 invalid enum)
    assertEquals(400, callRouter(harness.router, "PUT", "/api/v1/settings/enforcement-mode", token = harness.token, body = "{}").statusCode)
    assertEquals(
      422,
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/settings/enforcement-mode",
        token = harness.token,
        body = JSONObject().put("mode", "MAGIC_VPN").toString(),
      ).statusCode,
    )

    // Verify inspector handles MOBILE_DATA vs TIME distinction accurately (regression for line 628 data vs time bug)
    class FakeSemWifiManager {
      @Suppress("unused")
      fun setWifiApClientMobileDataLimit(mac: String, limit: Long) {}
      @Suppress("unused")
      fun setWifiApClientTimeLimit(mac: String, limit: Long) {}
      @Suppress("unused")
      fun getWifiApClientDetails(mac: String): Any =
        object {
          @Suppress("unused") fun getMacAddress(): String = mac
          @Suppress("unused") fun getDataLimit(): Long = 5_000_000L
          @Suppress("unused") fun getTimeLimit(): Long = 90L
          @Suppress("unused") val mIsDataPaused: Boolean = false
        }
    }
    val baseCtx = ApplicationProvider.getApplicationContext<Context>()
    val fakeSem = FakeSemWifiManager()
    val semCtx =
      object : ContextWrapper(baseCtx) {
        override fun getSystemService(name: String): Any? =
          if (name == "sem_wifi") fakeSem else super.getSystemService(name)
      }
    val inspector =
      SamsungPauseSharingInspector(
        resolvedExec = com.example.shizuku.ShellContextResolver.resolve(semCtx),
        wifiManager = null,
        connectivityManager = null,
      )
    val dataProbe = JSONObject(inspector.probePerClientNativeLimitJson("aa:bb:cc:dd:ee:01", "MOBILE_DATA", 5_000_000L))
    assertTrue(dataProbe.getBoolean("ok"))
    assertEquals(5_000_000L, dataProbe.getLong("postDataLimitRaw"))
    assertTrue("MOBILE_DATA readback must match postDataLimitRaw", dataProbe.getBoolean("readbackMatched"))

    val timeProbe = JSONObject(inspector.probePerClientNativeLimitJson("aa:bb:cc:dd:ee:01", "TIME", 90L))
    assertTrue(timeProbe.getBoolean("ok"))
    assertEquals(90L, timeProbe.getLong("postTimeLimitRaw"))
    assertTrue("TIME readback must match postTimeLimitRaw", timeProbe.getBoolean("readbackMatched"))

    // DISCOVERED (without CANDIDATE_CALLABLE/AUTHORIZED) must NOT be treated as supported by LimitEnforcementEvaluator
    val discoveredOnlyState =
      NativePauseInvestigationState(
        methodCandidates =
          listOf(
            PauseMethodCandidate(
              owner = "SemWifiManager",
              signature = "SemWifiManager.setWifiApClientMobileDataLimit(String, long)",
              category = "SCOPE_B_CLIENT_LIMIT",
              returnType = "void",
              authStatus = "DISCOVERED",
              detail = "Not verified callable",
            )
          )
      )
    val eval =
      LimitEnforcementEvaluator.evaluate(
        configuredMode = LimitEnforcementMode.SAMSUNG_NATIVE,
        upstreamMode = UpstreamMode.CELLULAR,
        pauseInvestigation = discoveredOnlyState,
        clients = emptyList(),
      )
    assertFalse(eval.nativeDataLimitSupported)
    assertEquals(EffectiveEnforcementPath.APP_MANAGED_PAUSE_SHARING, eval.effectiveDataMode)
  }

  @Test
  fun `7 BrowserSessionManager fails closed to in-memory only when Keystore unavailable and wipes legacy plaintext fallback`() = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val failingCipher =
      object : SessionStorageCipher {
        override fun encrypt(plain: String): Pair<String, String>? = null
        override fun decrypt(encB64: String, ivB64: String): String? = null
      }
    val mgr = BrowserSessionManager(context = context, storageCipher = failingCipher)
    // Seed a legacy unencrypted fallback_sessions_b64 key and load under failing Keystore cipher
    val legacyPayload =
      android.util.Base64.encodeToString(
        """[{"sessionId":"legacy1","cookieHashB64":"AAAA","csrfToken":"ghc_plain","expiresAtMs":${System.currentTimeMillis() + 60_000L}}]""".toByteArray(),
        android.util.Base64.NO_WRAP,
      )
    mgr.seedLegacyFallbackForTest(legacyPayload)
    val snap = mgr.ensureLoaded()
    assertEquals(BrowserSessionManager.MODE_IN_MEMORY_ONLY, snap.sessionPersistenceMode)
    // Legacy plaintext sessions are wiped rather than trusted/persisted unencrypted
    assertTrue(snap.activeSessions.isEmpty())
    assertFalse(mgr.inspectPersistedPreferenceEntriesForTest().containsKey("fallback_sessions_b64"))

    // Issue a fresh session while Keystore is unavailable -> works in memory, NEVER writes secrets to DataStore
    val issued = mgr.issueDirectSession("192.168.131.22", "Chrome", "Laptop")
    assertNotNull(mgr.verifySessionCookie(issued.rawCookieToken))
    val storedAfter = mgr.inspectPersistedPreferenceEntriesForTest()
    assertFalse(storedAfter.containsKey("fallback_sessions_b64"))
    assertFalse(storedAfter.containsKey("enc_sessions_b64"))
    assertEquals("false", storedAfter["sessions_keystore_backed"])
    val dumped = storedAfter.values.joinToString("\n")
    assertFalse(dumped.contains(issued.rawCookieToken))
    assertFalse(dumped.contains(issued.csrfToken))

    // Also verify pairing flow honors fail-closed mode cleanly
    val req = mgr.requestPairing("192.168.131.33", "Firefox", "Desktop")
    mgr.approvePairing(req.pairId)
    val claimed = mgr.claimPairing(req.pairId, req.pairSecret, "192.168.131.33")
    assertTrue(claimed is PairingClaimOutcome.ApprovedIssued)
    assertFalse(mgr.inspectPersistedPreferenceEntriesForTest().containsKey("fallback_sessions_b64"))
  }

  @Test
  fun `8 EmbeddedRestServer SELECTED_INTERFACES binds multiple IPv4 sockets handles partial failure and excludes cellular WAN`() = runBlocking {
    val port = ServerSocket(0).use { it.localPort }
    val snap =
      NetworkDiscoverySnapshot(
        interfaces =
          listOf(
            DetectedNetworkInterface("lo", "127.0.0.1", "LOOPBACK", isEligible = true, note = "loopback 1"),
            DetectedNetworkInterface("lo1", "127.0.0.2", "LOOPBACK", isEligible = true, note = "loopback 2"),
            DetectedNetworkInterface("rmnet_data0", "10.22.33.44", "CELLULAR_WAN_EXCLUDED", isEligible = false, note = "Carrier cellular"),
            DetectedNetworkInterface("eth_down", "192.0.2.250", "PRIVATE_LAN", isEligible = true, note = "Unbindable test IP"),
          )
      )
    val harness = buildHarness(discoverer = { snap })
    try {
      // 1. Multi-bind two real loopback IPv4 addresses while also requesting excluded cellular IP
      val started =
        harness.server.start(
          port = port,
          bindMode = RestBindMode.SELECTED_INTERFACES,
          selectedInterfaceAddresses = listOf("127.0.0.1", "127.0.0.2", "10.22.33.44"),
        )
      assertTrue("Server should bind 127.0.0.1 and 127.0.0.2", started)
      val state = harness.server.state.value
      assertEquals(RestServerStatus.RUNNING, state.status)
      assertTrue(state.listenerOutcomes.any { it.ipv4Address == "127.0.0.1" && it.bound })
      assertTrue(state.listenerOutcomes.any { it.ipv4Address == "127.0.0.2" && it.bound })
      assertTrue(state.listenerOutcomes.any { !it.bound && it.error.orEmpty().contains("Excluded interface rmnet_data0") })

      // Verify both IPv4 sockets accept HTTP requests through the shared router & auth
      listOf("127.0.0.1", "127.0.0.2").forEach { ip ->
        val conn = (URL("http://$ip:$port/api/v1/status").openConnection() as HttpURLConnection).apply {
          requestMethod = "GET"
          setRequestProperty("Authorization", "Bearer ${harness.token}")
          connectTimeout = 2_000
          readTimeout = 2_000
        }
        assertEquals("Listener $ip:$port should return 200", 200, conn.responseCode)
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        assertTrue(JSONObject(body).getBoolean("ok"))
        conn.disconnect()
      }

      // 2. Partial bind failure: 127.0.0.1 succeeds while 192.0.2.250 (not assigned locally) fails bind; server stays RUNNING
      val port2 = ServerSocket(0).use { it.localPort }
      val partialOk =
        harness.server.restart(
          port = port2,
          bindMode = RestBindMode.SELECTED_INTERFACES,
          selectedInterfaceAddresses = listOf("127.0.0.1", "192.0.2.250"),
        )
      assertTrue(partialOk)
      val partialState = harness.server.state.value
      assertEquals(RestServerStatus.RUNNING, partialState.status)
      assertEquals(1, partialState.listenerOutcomes.count { it.bound })
      assertEquals(1, partialState.listenerOutcomes.count { !it.bound })

      // 3. Zero listeners bound -> server reports ERROR cleanly
      val port3 = ServerSocket(0).use { it.localPort }
      val noneOk =
        harness.server.restart(
          port = port3,
          bindMode = RestBindMode.SELECTED_INTERFACES,
          selectedInterfaceAddresses = listOf("10.22.33.44"),
        )
      assertFalse(noneOk)
      assertEquals(RestServerStatus.ERROR, harness.server.state.value.status)
    } finally {
      harness.server.stop()
      assertEquals(RestServerStatus.STOPPED, harness.server.state.value.status)
      assertTrue(harness.server.state.value.listenerOutcomes.isEmpty())
    }
  }

  @Test
  fun `9 Compose UI renders v011 PauseReason pills, Enforcement Mode card, Reports telemetry integrity, and Multi-Bind controls`() {
    var selectedMode: LimitEnforcementMode? = null
    var savedMultiAddrs: List<String>? = null

    val window = UsageDateWindow("2026-12-01", "2026-12-07", 7, 1L, 2L)
    val summary =
      UsageSummaryReport(
        window = window,
        totalBytes = 4_000_000L,
        cellularBytes = 3_000_000L,
        wifiSharingBytes = 0L,
        hasRecordedData = true,
        dailySeries = listOf(ClientDailyUsagePoint("2026-12-07", 4_000_000L, 3_000_000L, 0L, 1_000_000L)),
        clients = listOf(ClientSummaryUsageEntry("aa:bb:cc:dd:ee:01", "Laptop", 4_000_000L, 3_000_000L, 0L, 1_000_000L)),
        unattributedBytes = 1_000_000L,
        discontinuityCount = 2,
        telemetryStatus = "PARTIAL",
      )
    val client =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Laptop",
        discoverySource = "Test",
        isCurrentlyAssociated = true,
        lastSeenAtMs = 1_000L,
        desiredSharing = SharingAuthState.PAUSED,
        pauseState = PauseObservedState.PAUSED_VERIFIED,
        operationalStatus = ClientOperationalStatus.PAUSED,
        enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
        telemetrySource = "SemWifiManager.getWifiApClientDetails",
        policyRecord =
          ClientPolicyRecord(
            mac = "aa:bb:cc:dd:ee:01",
            label = "Laptop",
            desiredSharing = SharingAuthState.PAUSED,
            pauseReasons = setOf(PauseReason.MANUAL_PAUSE, PauseReason.DATA_QUOTA_EXHAUSTED),
            policyMode = ClientPolicyMode.PAUSED,
            policyQuotaMb = 10L,
            discontinuityCount = 1,
          ),
      )

    val state =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        shizukuDiagnostics =
          ShizukuDiagnostics(
            providerRegistered = true,
            binderAlive = true,
            permissionGranted = true,
            userServiceState = UserServiceState.BOUND,
          ),
        hotspotState = HotspotRuntimeState.RUNNING,
        clients = listOf(client),
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
            canInvokePauseResume = true,
          ),
        restServer =
          RestServerUiState(
            status = RestServerStatus.RUNNING,
            port = 5050,
            bindMode = RestBindMode.SELECTED_INTERFACES,
            selectedInterfaceAddresses = listOf("192.168.131.16"),
            sessionPersistenceMode = BrowserSessionManager.MODE_IN_MEMORY_ONLY,
            availableInterfaces =
              listOf(
                DetectedNetworkInterface("swlan0", "192.168.131.16", "HOTSPOT_DOWNSTREAM", isEligible = true, note = "Hotspot"),
                DetectedNetworkInterface("tun0", "100.88.1.2", "TAILSCALE_VPN", isEligible = true, note = "Tailscale"),
                DetectedNetworkInterface("rmnet_data0", "10.1.2.3", "CELLULAR_WAN_EXCLUDED", isEligible = false, note = "WAN excluded"),
              ),
            listenerOutcomes =
              listOf(
                ListenerBindOutcome("swlan0", "192.168.131.16", 5050, bound = true),
                ListenerBindOutcome("tun0", "100.88.1.2", 5050, bound = false, error = "Address not assigned"),
              ),
          ),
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
          onUpdateLimitEnforcementMode = { selectedMode = it },
          onUpdateServerConfig = { _, _, _, _, _, addrs -> savedMultiAddrs = addrs },
          usageSummaryReport = summary,
          selectedClientReport =
            ClientUsageReport(
              mac = "aa:bb:cc:dd:ee:01",
              deviceName = "Laptop",
              window = window,
              totalBytes = 4_000_000L,
              cellularBytes = 3_000_000L,
              wifiSharingBytes = 0L,
              hasRecordedData = true,
              dailySeries = summary.dailySeries,
              events = listOf(ClientUsageEventItem(1L, "aa:bb:cc:dd:ee:01", "COUNTER_DISCONTINUITY", 0L, "CELLULAR", "Drop", 10L)),
              unattributedBytes = 1_000_000L,
              discontinuityCount = 1,
              telemetryStatus = "PARTIAL",
            ),
        )
      }
    }
    composeTestRule.waitForIdle()

    // 1. Clients Tab -> PauseReason pills + conflict guidance
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("clients_tab_list")
      .performScrollToNode(hasTestTag("client_pause_reason_aa:bb:cc:dd:ee:01_MANUAL_PAUSE"))
    composeTestRule.onNodeWithTag("client_pause_reason_aa:bb:cc:dd:ee:01_MANUAL_PAUSE").assertIsDisplayed()
    composeTestRule.onNodeWithTag("client_pause_reason_aa:bb:cc:dd:ee:01_DATA_QUOTA_EXHAUSTED").assertIsDisplayed()
    composeTestRule.onNodeWithTag("client_pause_reason_note_aa:bb:cc:dd:ee:01").assertIsDisplayed()

    // 2. Reports Tab -> telemetryStatus + discontinuity + unattributed pills
    composeTestRule.onNodeWithTag("nav_reports").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("reports_tab_list")
      .performScrollToNode(hasTestTag("report_telemetry_status"))
    composeTestRule.onNodeWithTag("report_telemetry_status").assertIsDisplayed()
    composeTestRule.onNodeWithTag("report_discontinuity_pill").assertIsDisplayed()
    composeTestRule.onNodeWithTag("report_unattributed_pill").assertIsDisplayed()

    // 3. Server Tab -> Session persistence mode pill, listener outcomes, SELECTED_INTERFACES checkboxes, disabled WAN checkbox
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("session_persistence_mode_pill").assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("listener_outcome_192.168.131.16"))
    composeTestRule.onNodeWithTag("listener_outcome_192.168.131.16").assertIsDisplayed()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("iface_checkbox_rmnet_data0"))
    composeTestRule.onNodeWithTag("iface_checkbox_rmnet_data0").assertIsNotEnabled()
    composeTestRule.onNodeWithTag("iface_checkbox_tun0").performScrollTo().performClick()
    composeTestRule
      .onNodeWithTag("server_tab_list")
      .performScrollToNode(hasTestTag("save_server_config_button"))
    composeTestRule.onNodeWithTag("save_server_config_button").performScrollTo().performClick()
    composeTestRule.waitForIdle()
    assertEquals(listOf("192.168.131.16", "100.88.1.2"), savedMultiAddrs)

    // 4. Settings Tab -> Limit Enforcement Mode card
    composeTestRule.onNodeWithTag("nav_settings").performClick()
    composeTestRule.waitForIdle()
    composeTestRule
      .onNodeWithTag("settings_tab_list")
      .performScrollToNode(hasTestTag("limit_enforcement_card"))
    composeTestRule.onNodeWithTag("enforcement_mode_SAMSUNG_NATIVE").performScrollTo().performClick()
    assertEquals(LimitEnforcementMode.SAMSUNG_NATIVE, selectedMode)
    composeTestRule
      .onNode(hasTestTag("effective_data_mode_row") and hasAnyDescendant(hasText("App-Managed", substring = true)))
      .assertExists()
  }
}
