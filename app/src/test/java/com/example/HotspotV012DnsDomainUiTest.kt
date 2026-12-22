package com.example

import android.content.Context
import android.content.Intent
import android.os.BatteryManager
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
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import com.example.data.ClientPolicyStore
import com.example.data.ConfigBackupStore
import com.example.data.HotspotRepository
import com.example.device.HostDeviceDiagnostics
import com.example.device.HostDeviceMonitor
import com.example.dns.ConfigOnlyDomainBackend
import com.example.dns.ConnectionHostnameClassifier
import com.example.dns.DnsDomainController
import com.example.dns.DnsDomainUiState
import com.example.dns.DnsPreset
import com.example.dns.DnsRefusedResponseBuilder
import com.example.dns.DnsSettings
import com.example.dns.DnsWirePacketParser
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainDropOrSkipReason
import com.example.dns.DomainEnforcementCoordinator
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainEnforcementState
import com.example.dns.DomainFilterEngine
import com.example.dns.DomainMatchMode
import com.example.dns.DomainNormalizer
import com.example.dns.DomainRule
import com.example.dns.DomainRuleScope
import com.example.dns.SamsungNativeDnsBackend
import com.example.dns.TestNetworkPlatformBridge
import com.example.dns.TestTunDomainBackend
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyRecord
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LimitEnforcementMode
import com.example.model.NativePauseInvestigationState
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseObservedState
import com.example.model.RestServerUiState
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.TestClient
import com.example.model.UserServiceState
import com.example.reporting.HotspotUsageDatabase
import com.example.reporting.UsageReportRepository
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordManager
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.server.EmbeddedRestServer
import com.example.server.HttpRequestData
import com.example.server.HttpResponseData
import com.example.server.NetworkDiscoverySnapshot
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.ui.HotspotScreen
import com.example.ui.theme.HotspotPocTheme
import com.example.verification.VerificationMonitor
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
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
class HotspotV012DnsDomainUiTest {

  @get:Rule val composeTestRule = createComposeRule()
  @get:Rule val tempFolder = TemporaryFolder()

  private class FakePrivilegedService : ISoftApPrivilegedService.Stub() {
    val pausedByMac = ConcurrentHashMap<String, Boolean>()
    val totalBytesByMac = ConcurrentHashMap<String, Long?>()
    val telemetrySourceByMac = ConcurrentHashMap<String, String>()
    var readbackPauseOnSet: Boolean = true
    var upstreamMode: String = "CELLULAR"
    var testNetworkPrefCalls = mutableListOf<Boolean>()

    override fun getExecutionIdentity(): String =
      JSONObject()
        .put("ok", true)
        .put("uid", 2000)
        .put("pid", 5150)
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
            .put("executionPid", 5150)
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
      listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02").forEachIndexed { idx, mac ->
        val unavailable = telemetrySourceByMac[mac] == "Unavailable"
        val bytes = if (unavailable) null else (totalBytesByMac[mac] ?: 0L)
        val obj =
          JSONObject()
            .put("mac", mac)
            .put("detectedName", "Device-${idx + 1}")
            .put("discoverySource", "WifiManager.SoftApCallback")
            .put("ipAddress", "192.168.43.${20 + idx}")
            .put("isPaused", pausedByMac[mac] ?: false)
            .put("telemetrySource", telemetrySourceByMac[mac] ?: "SemWifiManager.getWifiApClientDetails")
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
        .put("methodCandidates", JSONArray())
        .toString()

    override fun capturePauseDiagnosticState(tag: String?): String = JSONObject().put("ok", true).toString()

    override fun invokeNativePauseSharing(
      mac: String?,
      pause: Boolean,
      candidateOverrideJson: String?,
    ): String {
      val cleanMac = mac.orEmpty().lowercase()
      val pre = pausedByMac[cleanMac] ?: false
      if (readbackPauseOnSet) {
        pausedByMac[cleanMac] = pause
      }
      return JSONObject()
        .put("ok", true)
        .put("methodInvoked", "SemWifiManager.setWifiApClientDataPaused")
        .put("macPassed", cleanMac)
        .put("returnValue", "true")
        .put("preCallPaused", pre)
        .put("postCallPaused", pausedByMac[cleanMac] ?: false)
        .toString()
    }

    override fun probePerClientNativeLimit(mac: String?, limitType: String?, rawValue: Long): String =
      JSONObject().put("ok", true).put("targetMac", mac.orEmpty()).toString()

    override fun probeGlobalHotspotQuota(action: String?, rawLimitValue: Long): String =
      JSONObject().put("ok", true).toString()

    override fun probeDomainDnsCapabilities(): String =
      JSONObject()
        .put("ok", true)
        .put("executionUid", 2000)
        .put("semWifiDnsMethods", JSONArray())
        .put("tetherResolverMethods", JSONArray())
        .put("samsungNativeDnsSupported", false)
        .put("testNetworkSupported", false)
        .put("setPreferTestNetworksSupported", false)
        .put("tailscaleActive", false)
        .put("tailscaleInterfaces", JSONArray())
        .put("upstreamMode", upstreamMode)
        .put("summary", "Config Only recommended on mock")
        .toString()

    override fun setTestNetworkTetheringPreference(preferTestNetworks: Boolean): String {
      testNetworkPrefCalls.add(preferTestNetworks)
      return JSONObject()
        .put("ok", false)
        .put("preferTestNetworks", preferTestNetworks)
        .put("error", "Not permitted without TestApi")
        .toString()
    }
  }

  private data class Harness(
    val repo: HotspotRepository,
    val router: RestApiRouter,
    val token: String,
    val sessionManager: BrowserSessionManager,
    val fakeService: FakePrivilegedService,
  )

  private fun buildHarness(fakeService: FakePrivilegedService = FakePrivilegedService()): Harness = runBlocking {
    val context = ApplicationProvider.getApplicationContext<Context>()
    ClientPolicyStore(context).clearAll()
    val logger = StructuredDiagnosticLogger()
    val tokenManager = ServerTokenManager(context)
    tokenManager.ensureTokenInitialized()
    val browserSessionManager = BrowserSessionManager(context).apply { resetForTests() }
    val prefs = ServerPreferencesStore(context)
    prefs.saveLimitEnforcementMode(LimitEnforcementMode.AUTO)
    val usageDb = HotspotUsageDatabase.createInMemoryForTest(context)
    val usageRepo = UsageReportRepository(usageDb, timeZone = TimeZone.getTimeZone("UTC"))
    val masterPwd =
      MasterPasswordManager.createForTest(
        File(tempFolder.newFolder(), "master_pwd_v012.preferences_pb"),
        iterations = 2_000,
      )
    val repo =
      HotspotRepository(
        context = context,
        backupStore = ConfigBackupStore(context),
        policyStore = ClientPolicyStore(context),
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
        networkSnapshotDiscoverer = { NetworkDiscoverySnapshot(emptyList()) },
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
    Harness(repo, router, token, browserSessionManager, fakeService)
  }

  private suspend fun callRouter(
    router: RestApiRouter,
    method: String,
    path: String,
    token: String? = null,
    cookieHeader: String? = null,
    csrfHeader: String? = null,
    body: String = "",
  ): HttpResponseData {
    val h = LinkedHashMap<String, String>()
    if (token != null) h["Authorization"] = "Bearer $token"
    if (cookieHeader != null) h["Cookie"] = cookieHeader
    if (csrfHeader != null) h["X-CSRF-Token"] = csrfHeader
    if (body.isNotEmpty()) h["Content-Type"] = "application/json"
    return router.handleRequest(
      HttpRequestData(method = method, rawPath = path, headers = h, body = body, remoteIp = "192.168.131.50")
    )
  }

  @Test
  fun `1 DNS presets resolve exact IPv4 IPv6 and custom validation rejects invalid input without Google fallback`() {
    assertEquals(emptyList<String>(), DnsSettings(preset = DnsPreset.SYSTEM).effectiveIpv4Servers())
    assertEquals(listOf("8.8.8.8", "8.8.4.4"), DnsSettings(preset = DnsPreset.GOOGLE).effectiveIpv4Servers())
    assertEquals(listOf("1.1.1.1", "1.0.0.1"), DnsSettings(preset = DnsPreset.CLOUDFLARE).effectiveIpv4Servers())
    assertEquals(listOf("9.9.9.9", "149.112.112.112"), DnsSettings(preset = DnsPreset.QUAD9).effectiveIpv4Servers())
    assertEquals(listOf("94.140.14.14", "94.140.15.15"), DnsSettings(preset = DnsPreset.ADGUARD).effectiveIpv4Servers())

    // Invalid custom literals fail cleanly without switching preset
    assertFalse(DnsSettings(preset = DnsPreset.CUSTOM, customPrimaryIpv4 = "dns.google").validate().valid)
    assertFalse(DnsSettings(preset = DnsPreset.CUSTOM, customPrimaryIpv4 = "8.8.8.8:53").validate().valid)
    assertFalse(DnsSettings(preset = DnsPreset.CUSTOM, customPrimaryIpv4 = "08.8.8.8").validate().valid)
    assertFalse(
      DnsSettings(preset = DnsPreset.CUSTOM, customPrimaryIpv4 = "1.1.1.1", customPrimaryIpv6 = "not-ipv6").validate().valid
    )

    val validCustom =
      DnsSettings(
        preset = DnsPreset.CUSTOM,
        customPrimaryIpv4 = "9.9.9.9",
        customSecondaryIpv4 = "149.112.112.112",
        customPrimaryIpv6 = "2620:fe::fe",
      ).validate()
    assertTrue(validCustom.valid)
    assertEquals(DnsPreset.CUSTOM, validCustom.normalizedSettings?.preset)
    assertEquals(listOf("9.9.9.9", "149.112.112.112"), validCustom.normalizedSettings?.effectiveIpv4Servers())
  }

  @Test
  fun `2 DomainNormalizer and DomainFilterEngine enforce label boundaries scope isolation and atomic updates`() {
    // Reject URLs, paths, ports, IPv4/IPv6 literals, mid-domain wildcards
    assertFalse(DomainNormalizer.validateAndNormalize("https://example.com").isValid)
    assertFalse(DomainNormalizer.validateAndNormalize("example.com/path").isValid)
    assertFalse(DomainNormalizer.validateAndNormalize("example.com:443").isValid)
    assertFalse(DomainNormalizer.validateAndNormalize("1.2.3.4").isValid)
    assertFalse(DomainNormalizer.validateAndNormalize("sub.*.example.com").isValid)
    assertFalse(DomainNormalizer.validateAndNormalize("localhost").isValid)

    // Normalize case, trailing dot, leading wildcard, and IDNA
    val normTrail = DomainNormalizer.validateAndNormalize("Example.COM.", DomainMatchMode.EXACT_HOSTNAME)
    assertTrue(normTrail.isValid)
    assertEquals("example.com", normTrail.normalizedDomain)
    assertEquals(DomainMatchMode.EXACT_HOSTNAME, normTrail.effectiveMatchMode)

    val normWildcard = DomainNormalizer.validateAndNormalize("*.ads.example.net", DomainMatchMode.EXACT_HOSTNAME)
    assertTrue(normWildcard.isValid)
    assertEquals("ads.example.net", normWildcard.normalizedDomain)
    assertEquals(DomainMatchMode.INCLUDE_SUBDOMAINS, normWildcard.effectiveMatchMode)

    // Label boundaries: example.com MUST NOT match notexample.com
    assertTrue(DomainNormalizer.matchesDomain("example.com", "example.com", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertTrue(DomainNormalizer.matchesDomain("sub.example.com", "example.com", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertFalse(DomainNormalizer.matchesDomain("notexample.com", "example.com", DomainMatchMode.INCLUDE_SUBDOMAINS))
    assertFalse(DomainNormalizer.matchesDomain("sub.example.com", "example.com", DomainMatchMode.EXACT_HOSTNAME))

    val engine = DomainFilterEngine(initialGlobalEnabled = true)
    val globalRule = engine.addRule("example.com", DomainMatchMode.INCLUDE_SUBDOMAINS, DomainRuleScope.GLOBAL).getOrThrow()
    val gen1 = engine.generationId()
    assertTrue(gen1 > 0L)

    // Duplicate rule rejected
    assertTrue(engine.addRule("EXAMPLE.COM", DomainMatchMode.EXACT_HOSTNAME, DomainRuleScope.GLOBAL).isFailure)

    // Global rule blocks hotspot client traffic but NEVER blocks host phone traffic
    val clientBlocked = engine.evaluateDnsQuery("sub.example.com", isHotspotClientTraffic = true, clientMac = "aa:bb:cc:dd:ee:01")
    assertFalse(clientBlocked.allowed)
    assertEquals(DomainDropOrSkipReason.DOMAIN_BLOCK_GLOBAL_DNS, clientBlocked.reason)

    val hostAllowed = engine.evaluateDnsQuery("sub.example.com", isHotspotClientTraffic = false, clientMac = null)
    assertTrue(hostAllowed.allowed)
    assertEquals(DomainDropOrSkipReason.DOMAIN_HOST_TRAFFIC_EXCLUDED, hostAllowed.reason)

    // Client-scoped rule only blocks matching verified MAC; unknown MAC stays allowed
    val clientRule =
      engine.addRule(
        "social.test",
        DomainMatchMode.INCLUDE_SUBDOMAINS,
        DomainRuleScope.CLIENT,
        clientMac = "aa:bb:cc:dd:ee:01",
      ).getOrThrow()
    assertTrue(engine.generationId() > gen1)

    assertFalse(engine.evaluateDnsQuery("m.social.test", true, "aa:bb:cc:dd:ee:01").allowed)
    assertTrue(engine.evaluateDnsQuery("m.social.test", true, "aa:bb:cc:dd:ee:02").allowed)
    val unknownMacDecision = engine.evaluateDnsQuery("m.social.test", true, null)
    assertTrue(unknownMacDecision.allowed)
    assertEquals(DomainDropOrSkipReason.DOMAIN_CLIENT_OWNER_UNKNOWN, unknownMacDecision.reason)

    // Disable & delete rule + JSON export/import roundtrip
    engine.updateRule(globalRule.id, enabled = false)
    assertTrue(engine.evaluateDnsQuery("example.com", true, "aa:bb:cc:dd:ee:01").allowed)
    val exported = engine.exportRulesJson()
    assertTrue(engine.deleteRule(clientRule.id))
    assertEquals(1, engine.currentSnapshot().rules.size)
    assertTrue(engine.importRulesJson(exported).isSuccess)
    assertEquals(2, engine.currentSnapshot().rules.size)
  }

  @Test
  fun `3 DnsWirePacketParser DnsRefusedResponseBuilder and HostnameClassifier handle IPv4 IPv6 TCP SNI and malformed packets`() {
    val engine = DomainFilterEngine(initialGlobalEnabled = true).apply {
      addRule("blocked.test", DomainMatchMode.INCLUDE_SUBDOMAINS, DomainRuleScope.GLOBAL)
    }

    val ipv4DnsReq = buildIpv4UdpDnsPacket("sub.blocked.test", txId = 0x4242)
    val parsedV4 = DnsWirePacketParser.parseIpPacket(ipv4DnsReq)
    assertTrue(parsedV4.isDnsCandidate)
    assertEquals("sub.blocked.test", parsedV4.query?.normalizedQName)

    val outV4 =
      TestTunDomainBackend.processOutboundPacket(
        packet = ipv4DnsReq,
        length = ipv4DnsReq.size,
        filterEngine = engine,
        clientMac = "aa:bb:cc:dd:ee:01",
        isHotspotClientTraffic = true,
      )
    assertFalse(outV4.forwardToUpstream)
    assertNotNull(outV4.refusedReplyPacket)
    val replyV4 = outV4.refusedReplyPacket!!
    // DNS flags RCODE == 5 (REFUSED), QR == 1, TXID matches 0x4242, src port == 53
    val udpOffV4 = 20
    assertEquals(53, ((replyV4[udpOffV4].toInt() and 0xFF) shl 8) or (replyV4[udpOffV4 + 1].toInt() and 0xFF))
    val dnsOffV4 = udpOffV4 + 8
    assertEquals(0x42, replyV4[dnsOffV4].toInt() and 0xFF)
    assertEquals(0x42, replyV4[dnsOffV4 + 1].toInt() and 0xFF)
    val flagsV4 = ((replyV4[dnsOffV4 + 2].toInt() and 0xFF) shl 8) or (replyV4[dnsOffV4 + 3].toInt() and 0xFF)
    assertTrue((flagsV4 and 0x8000) != 0)
    assertEquals(5, flagsV4 and 0x000F)

    // IPv6 UDP/53 query & REFUSED reply
    val ipv6DnsReq = buildIpv6UdpDnsPacket("blocked.test", txId = 0x1337)
    val parsedV6 = DnsWirePacketParser.parseIpPacket(ipv6DnsReq)
    assertTrue(parsedV6.isDnsCandidate)
    assertEquals(6, parsedV6.query?.ipVersion)
    val refusedV6 = DnsRefusedResponseBuilder.buildRefusedResponse(ipv6DnsReq, ipv6DnsReq.size, parsedV6.query!!)!!
    assertEquals(0x60, refusedV6[0].toInt() and 0xF0)
    assertEquals(5, refusedV6[40 + 8 + 3].toInt() and 0x0F)

    // TCP/53 single-packet DNS query parsing
    val tcp53Packet = buildIpv4Tcp53DnsPacket("blocked.test")
    val parsedTcp = DnsWirePacketParser.parseIpPacket(tcp53Packet)
    assertTrue(parsedTcp.isDnsCandidate)
    assertEquals(6, parsedTcp.query?.protocol)
    assertEquals("blocked.test", parsedTcp.query?.normalizedQName)

    // Malformed compression pointer loop & truncated bytes do not crash
    val malformed = ipv4DnsReq.copyOf()
    malformed[20 + 8 + 12] = 0xC0.toByte()
    malformed[20 + 8 + 13] = 0x0C.toByte() // points to itself!
    val badRes = DnsWirePacketParser.parseIpPacket(malformed)
    assertTrue(badRes.isDnsCandidate)
    assertNull(badRes.query)
    assertNotNull(badRes.parseErrorReason)
    assertFalse(DnsWirePacketParser.parseIpPacket(byteArrayOf(0x45, 0x00)).isDnsCandidate)

    // Plaintext HTTP Host & TLS SNI extraction
    val httpPayload = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
    assertEquals("blocked.test", ConnectionHostnameClassifier.extractHttpHost(httpPayload))
    val sniPayload = buildTlsClientHello("api.blocked.test")
    assertEquals("api.blocked.test", ConnectionHostnameClassifier.extractTlsSni(sniPayload))
  }

  @Test
  fun `4 TestTunDomainBackend requires explicit opt-in rolls back on startup failure and respects Tailscale coexistence`() = runBlocking {
    val engine = DomainFilterEngine(initialGlobalEnabled = true)
    var optIn = false
    val prefHistory = mutableListOf<Boolean>()
    val journalHistory = mutableListOf<Pair<Boolean, Boolean?>>()
    var simulatedTailscale = false
    var simulatedTestNetSupported = true

    val bridge =
      object : TestNetworkPlatformBridge {
        override suspend fun probeCapabilities(): DomainCapabilityProbeResult =
          DomainCapabilityProbeResult(
            samsungNativeDnsSupported = false,
            testNetworkSupported = simulatedTestNetSupported,
            setPreferTestNetworksSupported = simulatedTestNetSupported,
            tailscaleActive = simulatedTailscale,
            tailscaleInterfaces = if (simulatedTailscale) listOf("tun0") else emptyList(),
            upstreamMode = "CELLULAR",
          )

        override suspend fun readPreferTestNetworks(): Result<Boolean?> = Result.success(false)

        override suspend fun isDatapathReady(): Result<Unit> = Result.success(Unit)

        override suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean> {
          prefHistory.add(prefer)
          return Result.success(prefer)
        }

        override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
          journalHistory.add(pending to previousPreferTestNetworks)
        }

        override suspend fun startTestTunDatapath(
          dnsConfig: DnsSettings,
          filterEngine: DomainFilterEngine,
          onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
        ): Result<String> = Result.failure(IllegalStateException("Simulated TUN failure"))

        override suspend fun stopTestTunDatapath(): Result<Unit> = Result.success(Unit)
      }

    val testTun = TestTunDomainBackend(bridge, engine) { optIn }
    val coordinator =
      DomainEnforcementCoordinator(
        configOnlyBackend = ConfigOnlyDomainBackend { bridge.probeCapabilities() },
        samsungNativeBackend = SamsungNativeDnsBackend { bridge.probeCapabilities() },
        testTunBackend = testTun,
      )

    // AUTO must NEVER auto-select Test TUN
    val autoRes = coordinator.startOrApply(DomainEnforcementMode.AUTO, DnsSettings(), emptyList())
    assertTrue(autoRes.ok)
    assertEquals(DomainEnforcementMode.CONFIG_ONLY, autoRes.status.effectiveBackend)
    assertTrue(prefHistory.isEmpty())

    // Explicit TEST_TUN without optIn rejected without touching network state
    val deniedRes = coordinator.startOrApply(DomainEnforcementMode.TEST_TUN_SHIZZY_PORT, DnsSettings(), emptyList())
    assertFalse(deniedRes.ok)
    assertEquals("OPT_IN_REQUIRED", deniedRes.errorCode)
    assertTrue(prefHistory.isEmpty())

    // Opt-in + Tailscale active aborts cleanly without mutating setPreferTestNetworks
    optIn = true
    simulatedTailscale = true
    val tailscaleRes = coordinator.startOrApply(DomainEnforcementMode.TEST_TUN_SHIZZY_PORT, DnsSettings(), emptyList())
    assertFalse(tailscaleRes.ok)
    assertTrue(tailscaleRes.status.tailscaleConflictDetected)
    assertTrue(prefHistory.isEmpty())

    // Opt-in + TUN failure rolls back preferTestNetworks(false) cleanly and clears rollback journal
    simulatedTailscale = false
    val failRes = coordinator.startOrApply(DomainEnforcementMode.TEST_TUN_SHIZZY_PORT, DnsSettings(), emptyList())
    assertFalse(failRes.ok)
    assertEquals(DomainEnforcementState.DEGRADED, failRes.status.state)
    assertEquals(listOf(true, false), prefHistory)
    assertEquals(false, journalHistory.last().first)

    // SamsungNativeDnsBackend never misreports active
    val samRes = coordinator.startOrApply(DomainEnforcementMode.SAMSUNG_NATIVE_DNS, DnsSettings(), emptyList())
    assertFalse(samRes.ok)
    assertEquals(DomainEnforcementState.UNSUPPORTED, samRes.status.state)
  }

  @Test
  fun `5 HostDeviceMonitor reads telemetry cleanly and defaults safely to Unknown when unavailable`() {
    val unknown = HostDeviceMonitor.fromTelemetry(stickyIntent = null, batteryManager = null, nowMs = 1000L)
    assertEquals("Unknown", unknown.batteryPercentLabel)
    assertEquals("Unknown", unknown.chargingState)
    assertEquals("Unknown", unknown.batteryTemperatureLabel)

    val batteryIntent =
      Intent(Intent.ACTION_BATTERY_CHANGED).apply {
        putExtra(BatteryManager.EXTRA_LEVEL, 84)
        putExtra(BatteryManager.EXTRA_SCALE, 100)
        putExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_CHARGING)
        putExtra(BatteryManager.EXTRA_PLUGGED, BatteryManager.BATTERY_PLUGGED_USB)
        putExtra(BatteryManager.EXTRA_TEMPERATURE, 315)
      }
    val valid = HostDeviceMonitor.fromTelemetry(stickyIntent = batteryIntent, batteryManager = null, nowMs = 2000L)
    assertEquals("84%", valid.batteryPercentLabel)
    assertEquals("Charging (USB)", valid.chargingState)
    assertEquals("31.5 °C", valid.batteryTemperatureLabel)
  }

  @Test
  fun `6 REST API v1 DNS Domain and HostDevice endpoints enforce auth CSRF validation and caps`() = runBlocking {
    val harness = buildHarness()

    // Unauthenticated request blocked with 401
    assertEquals(401, callRouter(harness.router, "GET", "/api/v1/dns/config").statusCode)

    // Authenticated GET host-device, presets, capabilities
    val hostRes = callRouter(harness.router, "GET", "/api/v1/server/host-device", token = harness.token)
    assertEquals(200, hostRes.statusCode)
    assertTrue(JSONObject(hostRes.jsonBody).getJSONObject("host_device").has("battery_temperature_label"))

    val presetsRes = callRouter(harness.router, "GET", "/api/v1/dns/config", token = harness.token)
    assertEquals(200, presetsRes.statusCode)
    assertEquals(6, JSONObject(presetsRes.jsonBody).getJSONArray("presets").length())

    // Invalid custom DNS rejected cleanly with 400 (no silent Google fallback)
    val badDns =
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/dns/config",
        token = harness.token,
        body = JSONObject().put("preset", "CUSTOM").put("custom_primary_ipv4", "bad.host").toString(),
      )
    assertEquals(400, badDns.statusCode)

    // Valid Cloudflare preset saved & reflected via GET /api/v1/dns/config and /api/v1/dns/status
    val okDns =
      callRouter(
        harness.router,
        "PUT",
        "/api/v1/dns/config",
        token = harness.token,
        body = JSONObject().put("preset", "CLOUDFLARE").toString(),
      )
    assertEquals(200, okDns.statusCode)
    val getDns = callRouter(harness.router, "GET", "/api/v1/dns/config", token = harness.token)
    assertEquals("CLOUDFLARE", JSONObject(getDns.jsonBody).getJSONObject("dns").getString("preset"))
    val getDnsStatus = callRouter(harness.router, "GET", "/api/v1/dns/status", token = harness.token)
    assertEquals(200, getDnsStatus.statusCode)

    // Browser session cookie without X-CSRF-Token rejected with 403
    val issued = harness.sessionManager.issueDirectSession("192.168.131.50", "Firefox", "Desktop")
    val cookie = "ghm_session=${issued.rawCookieToken}"
    val csrfFail =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/domains/rules",
        cookieHeader = cookie,
        body = JSONObject().put("domain", "example.com").toString(),
      )
    assertEquals(403, csrfFail.statusCode)

    // Valid CSRF cookie mutation succeeds
    val addRule =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/domains/rules",
        cookieHeader = cookie,
        csrfHeader = issued.csrfToken,
        body = JSONObject().put("domain", "example.com").put("match_mode", "INCLUDE_SUBDOMAINS").toString(),
      )
    assertEquals(201, addRule.statusCode)
    val rules = JSONObject(addRule.jsonBody).getJSONArray("rules")
    assertEquals(1, rules.length())
    val ruleId = rules.getJSONObject(0).getString("id")

    // Test TUN enforcement without opt_in_confirmed rejected
    val tunDenied =
      callRouter(
        harness.router,
        "POST",
        "/api/v1/domains/enforcement/start",
        token = harness.token,
        body = JSONObject().put("mode", "TEST_TUN_SHIZZY_PORT").put("opt_in_confirmed", false).toString(),
      )
    assertEquals(409, tunDenied.statusCode)
    assertEquals("OPT_IN_REQUIRED", JSONObject(tunDenied.jsonBody).getJSONObject("error").getString("code"))

    // Restore DNS & delete rule
    assertEquals(200, callRouter(harness.router, "POST", "/api/v1/dns/restore", token = harness.token).statusCode)
    assertEquals(200, callRouter(harness.router, "DELETE", "/api/v1/domains/rules/$ruleId", token = harness.token).statusCode)
  }

  @Test
  fun `7 Compose UI verifies 5-tab v012 hierarchy moved About Shizuku HostDevice contextual Pause and DnsDomainScreen`() {
    var hostRefreshed = false
    var savedDnsPreset: DnsPreset? = null
    var savedCustomIp = ""
    var addedDomain = ""

    val activeClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:01",
        label = "Active Phone",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.ACTIVE,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        operationalStatus = ClientOperationalStatus.ACTIVE,
        enforcementVerdict = EnforcementVerdict.VERIFIED_ACTIVE,
        telemetrySource = "Unavailable",
        lastSeenAtMs = 1000L,
        policyRecord = ClientPolicyRecord(mac = "aa:bb:cc:dd:ee:01", policyQuotaMb = null),
      )
    val pausedClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:02",
        label = "Paused Tablet",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.PAUSED,
        pauseState = PauseObservedState.PAUSED_VERIFIED,
        operationalStatus = ClientOperationalStatus.PAUSE_APPLIED_VERIFIED,
        enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
        telemetrySource = "SemWifiManager.getWifiApClientDetails",
        totalBytes = 1024L * 1024L,
        lastSeenAtMs = 1000L,
        policyRecord = ClientPolicyRecord(mac = "aa:bb:cc:dd:ee:02", policyQuotaMb = 10L),
      )
    val inFlightClient =
      TestClient(
        associationMac = "aa:bb:cc:dd:ee:03",
        label = "Pending Watch",
        discoverySource = "WifiManager.SoftApCallback",
        isCurrentlyAssociated = true,
        desiredSharing = SharingAuthState.PAUSED,
        pauseState = PauseObservedState.SHARING_ACTIVE,
        operationalStatus = ClientOperationalStatus.PAUSE_REQUESTED,
        lastSeenAtMs = 1000L,
      )

    val uiState =
      HotspotUiState(
        shizukuStatus = ShizukuStatus.AUTHORIZED_CONNECTED,
        shizukuDiagnostics =
          ShizukuDiagnostics(
            providerRegistered = true,
            binderAlive = true,
            permissionGranted = true,
            userServiceState = UserServiceState.BOUND,
            userServiceUid = 2000,
          ),
        hotspotState = HotspotRuntimeState.RUNNING,
        clients = listOf(activeClient, pausedClient, inFlightClient),
        pauseInvestigation =
          NativePauseInvestigationState(
            verdict = PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED,
            canInvokePauseResume = true,
          ),
        restServer = RestServerUiState(),
        hostDevice =
          HostDeviceDiagnostics(
            batteryPercent = 77,
            batteryPercentLabel = "77%",
            chargingState = "Charging (AC)",
            batteryTemperatureCelsius = 33.2,
            batteryTemperatureLabel = "33.2 °C",
          ),
        dnsDomain =
          DnsDomainUiState(
            rules =
              listOf(
                DomainRule(
                  id = "r1",
                  normalizedDomain = "example.com",
                  displayDomain = "example.com",
                  matchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
                  scope = DomainRuleScope.GLOBAL,
                  enabled = true,
                )
              ),
          ),
      )

    composeTestRule.setContent {
      HotspotPocTheme {
        HotspotScreen(
          state = uiState,
          wifiPermissionGranted = true,
          onRequestWifiPermission = {},
          onRefreshProbe = {},
          onRequestShizukuPermission = {},
          onRestoreOriginalConfig = {},
          onUpdateClientLabel = { _, _ -> },
          onCopyReport = { "" },
          onConfirmPending = {},
          onDismissPending = {},
          onRefreshHostDevice = { hostRefreshed = true },
          onSaveDnsConfig = { preset, p4, _, _, _ ->
            savedDnsPreset = preset
            savedCustomIp = p4
          },
          onAddDomainRule = { dom, _, _, _ -> addedDomain = dom },
        )
      }
    }
    composeTestRule.waitForIdle()

    // Home has NO full Shizuku summary card (moved to Server)
    composeTestRule.onNodeWithTag("home_shizuku_summary_card").assertDoesNotExist()

    // Clients tab contextual buttons & Unlimited / Unavailable copy
    composeTestRule.onNodeWithTag("nav_clients").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("clients_tab_list").performScrollToNode(hasTestTag("pause_client_aa:bb:cc:dd:ee:01"))
    composeTestRule.onNodeWithTag("resume_client_aa:bb:cc:dd:ee:01").assertDoesNotExist()
    composeTestRule
      .onNode(hasTestTag("client_consumed_text_aa:bb:cc:dd:ee:01") and hasText("Unavailable", substring = true))
      .assertExists()
    composeTestRule
      .onNode(hasTestTag("client_allowance_text_aa:bb:cc:dd:ee:01") and hasText("Unlimited", substring = true))
      .assertExists()

    composeTestRule.onNodeWithTag("clients_tab_list").performScrollToNode(hasTestTag("resume_client_aa:bb:cc:dd:ee:02"))
    composeTestRule.onNodeWithTag("pause_client_aa:bb:cc:dd:ee:02").assertDoesNotExist()

    composeTestRule.onNodeWithTag("clients_tab_list").performScrollToNode(hasTestTag("pause_client_aa:bb:cc:dd:ee:03"))
    composeTestRule.onNodeWithTag("pause_client_aa:bb:cc:dd:ee:03").assertIsNotEnabled()

    // Server tab now contains Host Device, Shizuku Execution Summary, and About card
    composeTestRule.onNodeWithTag("nav_server").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("host_device_card"))
    composeTestRule.onNodeWithTag("host_battery_percent_row").performScrollTo().assertIsDisplayed()
    composeTestRule
      .onNode(hasTestTag("host_battery_temp_row") and hasAnyDescendant(hasText("33.2 °C")))
      .assertExists()
    composeTestRule.onNodeWithTag("refresh_host_device_button").performScrollTo().performClick()
    assertTrue(hostRefreshed)

    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("server_shizuku_card"))
    composeTestRule.onNodeWithTag("server_shizuku_card").assertIsDisplayed()
    composeTestRule.onNodeWithTag("server_tab_list").performScrollToNode(hasTestTag("about_card"))
    composeTestRule.onNodeWithTag("about_card").assertIsDisplayed()

    // Settings tab -> DNS & Domain Blocking screen
    composeTestRule.onNodeWithTag("nav_settings").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("settings_tab_list").performScrollToNode(hasTestTag("open_dns_domain_button"))
    composeTestRule.onNodeWithTag("open_dns_domain_button").performClick()
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("dns_domain_list").assertIsDisplayed()
    composeTestRule.onNodeWithTag("dns_domain_list").performScrollToNode(hasTestTag("dns_preset_CUSTOM"))
    composeTestRule.onNodeWithTag("dns_preset_CUSTOM").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("dns_custom_ipv4_primary").performScrollTo().performTextInput("9.9.9.9")
    composeTestRule.onNodeWithTag("save_dns_config_button").performScrollTo().performClick()
    assertEquals(DnsPreset.CUSTOM, savedDnsPreset)
    assertEquals("9.9.9.9", savedCustomIp)

    composeTestRule.onNodeWithTag("dns_domain_list").performScrollToNode(hasTestTag("new_domain_rule_input"))
    composeTestRule.onNodeWithTag("new_domain_rule_input").performScrollTo().performTextInput("tracker.example.org")
    composeTestRule.onNodeWithTag("add_domain_rule_button").performScrollTo().performClick()
    assertEquals("tracker.example.org", addedDomain)

    composeTestRule.onNodeWithTag("dns_domain_back_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("settings_tab_list").assertIsDisplayed()
  }

  private fun buildIpv4UdpDnsPacket(domain: String, txId: Int): ByteArray {
    val qname = encodeDnsQName(domain)
    val dnsLen = 12 + qname.size + 4
    val udpLen = 8 + dnsLen
    val totalLen = 20 + udpLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
    pkt[3] = (totalLen and 0xFF).toByte()
    pkt[8] = 64
    pkt[9] = 17
    // Src 192.168.43.20 -> Dst 8.8.8.8
    pkt[12] = 192.toByte(); pkt[13] = 168.toByte(); pkt[14] = 43; pkt[15] = 20
    pkt[16] = 8; pkt[17] = 8; pkt[18] = 8; pkt[19] = 8
    // UDP src=51234 dst=53
    pkt[20] = (51234 ushr 8).toByte(); pkt[21] = (51234 and 0xFF).toByte()
    pkt[22] = 0; pkt[23] = 53
    pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = (udpLen and 0xFF).toByte()
    // DNS header
    pkt[28] = (txId ushr 8).toByte(); pkt[29] = (txId and 0xFF).toByte()
    pkt[30] = 0x01; pkt[31] = 0x00 // RD=1
    pkt[32] = 0x00; pkt[33] = 0x01 // QDCOUNT=1
    System.arraycopy(qname, 0, pkt, 40, qname.size)
    val qOff = 40 + qname.size
    pkt[qOff + 1] = 1 // QTYPE=A
    pkt[qOff + 3] = 1 // QCLASS=IN
    return pkt
  }

  private fun buildIpv6UdpDnsPacket(domain: String, txId: Int): ByteArray {
    val qname = encodeDnsQName(domain)
    val dnsLen = 12 + qname.size + 4
    val udpLen = 8 + dnsLen
    val pkt = ByteArray(40 + udpLen)
    pkt[0] = 0x60
    pkt[4] = (udpLen ushr 8).toByte(); pkt[5] = (udpLen and 0xFF).toByte()
    pkt[6] = 17 // UDP
    pkt[7] = 64
    pkt[8] = 0xFD.toByte(); pkt[23] = 2
    pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 1
    pkt[40] = (53001 ushr 8).toByte(); pkt[41] = (53001 and 0xFF).toByte()
    pkt[42] = 0; pkt[43] = 53
    pkt[44] = (udpLen ushr 8).toByte(); pkt[45] = (udpLen and 0xFF).toByte()
    pkt[48] = (txId ushr 8).toByte(); pkt[49] = (txId and 0xFF).toByte()
    pkt[50] = 0x01; pkt[53] = 0x01
    System.arraycopy(qname, 0, pkt, 60, qname.size)
    val qOff = 60 + qname.size
    pkt[qOff + 1] = 28 // AAAA
    pkt[qOff + 3] = 1
    return pkt
  }

  private fun buildIpv4Tcp53DnsPacket(domain: String): ByteArray {
    val qname = encodeDnsQName(domain)
    val dnsLen = 12 + qname.size + 4
    val totalLen = 20 + 20 + 2 + dnsLen
    val pkt = ByteArray(totalLen)
    pkt[0] = 0x45
    pkt[2] = (totalLen ushr 8).toByte(); pkt[3] = (totalLen and 0xFF).toByte()
    pkt[9] = 6
    pkt[20] = (49111 ushr 8).toByte(); pkt[21] = (49111 and 0xFF).toByte()
    pkt[22] = 0; pkt[23] = 53
    pkt[32] = 0x50 // TCP data offset = 20 bytes
    pkt[40] = (dnsLen ushr 8).toByte(); pkt[41] = (dnsLen and 0xFF).toByte()
    pkt[42] = 0x11; pkt[43] = 0x22
    pkt[44] = 0x01; pkt[47] = 0x01
    System.arraycopy(qname, 0, pkt, 54, qname.size)
    val qOff = 54 + qname.size
    pkt[qOff + 1] = 1; pkt[qOff + 3] = 1
    return pkt
  }

  private fun encodeDnsQName(domain: String): ByteArray {
    val bos = ByteArrayOutputStream()
    domain.split('.').forEach { label ->
      val bytes = label.toByteArray(StandardCharsets.US_ASCII)
      bos.write(bytes.size)
      bos.write(bytes)
    }
    bos.write(0)
    return bos.toByteArray()
  }

  private fun buildTlsClientHello(sniHost: String): ByteArray {
    val hostBytes = sniHost.toByteArray(StandardCharsets.US_ASCII)
    val sniExtBodyLen = 2 + 1 + 2 + hostBytes.size
    val extsLen = 4 + sniExtBodyLen
    val helloBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
    val recLen = 4 + helloBodyLen
    val out = ByteArray(5 + recLen)
    out[0] = 0x16; out[1] = 0x03; out[2] = 0x01
    out[3] = (recLen ushr 8).toByte(); out[4] = (recLen and 0xFF).toByte()
    out[5] = 0x01 // ClientHello
    out[7] = (helloBodyLen ushr 8).toByte(); out[8] = (helloBodyLen and 0xFF).toByte()
    var pos = 9
    out[pos] = 0x03; out[pos + 1] = 0x03; pos += 34 // version + random
    out[pos] = 0; pos += 1 // sessionIdLen = 0
    out[pos] = 0; out[pos + 1] = 2; out[pos + 2] = 0x13; out[pos + 3] = 0x01; pos += 4 // cipherSuites
    out[pos] = 1; out[pos + 1] = 0; pos += 2 // compression
    out[pos] = (extsLen ushr 8).toByte(); out[pos + 1] = (extsLen and 0xFF).toByte(); pos += 2
    out[pos] = 0; out[pos + 1] = 0 // extension server_name (0)
    out[pos + 2] = (sniExtBodyLen ushr 8).toByte(); out[pos + 3] = (sniExtBodyLen and 0xFF).toByte()
    pos += 4
    val listLen = 1 + 2 + hostBytes.size
    out[pos] = (listLen ushr 8).toByte(); out[pos + 1] = (listLen and 0xFF).toByte(); pos += 2
    out[pos] = 0; pos += 1 // host_name (0)
    out[pos] = (hostBytes.size ushr 8).toByte(); out[pos + 1] = (hostBytes.size and 0xFF).toByte(); pos += 2
    System.arraycopy(hostBytes, 0, out, pos, hostBytes.size)
    return out
  }
}
