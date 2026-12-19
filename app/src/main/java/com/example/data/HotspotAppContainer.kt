package com.example.data

import android.app.ForegroundServiceStartNotAllowedException
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.ContextCompat
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.RestBindMode
import com.example.reporting.UsageReportRepository
import com.example.schedule.AccessScheduleManager
import com.example.schedule.ScheduleStore
import com.example.security.MasterPasswordManager
import com.example.security.RateLimiter
import com.example.security.ServerTokenManager
import com.example.server.CorsOriginValidator
import com.example.server.EmbeddedRestServer
import com.example.server.HotspotControlService
import com.example.server.RestApiRouter
import com.example.server.ServerPreferencesStore
import com.example.verification.VerificationMonitor

/**
 * Single process-wide dependency graph shared between UI, Foreground Service, and REST API v1.
 */
class HotspotAppContainer(context: Context) {

  private val appContext = context.applicationContext

  val logger = StructuredDiagnosticLogger()
  val backupStore = ConfigBackupStore(appContext)
  val policyStore = ClientPolicyStore(appContext)
  val scheduleStore = ScheduleStore(appContext)
  val accessScheduleManager = AccessScheduleManager(appContext)
  val tokenManager = ServerTokenManager(appContext)
  val browserSessionManager = com.example.security.BrowserSessionManager(appContext)
  val masterPasswordManager = MasterPasswordManager(appContext)
  val usageReportRepository by lazy { UsageReportRepository.getOrCreate(appContext) }
  val serverPrefs = ServerPreferencesStore(appContext)
  val rateLimiter = RateLimiter(maxRequestsPerWindow = 60, windowMs = 60_000L)
  val verificationMonitor = VerificationMonitor()

  val repository: HotspotRepository by lazy {
    HotspotRepository(
      context = appContext,
      backupStore = backupStore,
      policyStore = policyStore,
      logger = logger,
      verificationMonitor = verificationMonitor,
      tokenManager = tokenManager,
      browserSessionManager = browserSessionManager,
      serverPrefs = serverPrefs,
      onRequestStartForegroundServer = ::startRestServerWithForegroundService,
      onRequestStopForegroundServer = ::stopRestServerWithForegroundService,
      usageReportRepository = usageReportRepository,
      masterPasswordManager = masterPasswordManager,
      scheduleStore = scheduleStore,
      accessScheduleManager = accessScheduleManager,
    )
  }

  val router: RestApiRouter by lazy {
    RestApiRouter(
      backend = repository,
      tokenManager = tokenManager,
      rateLimiter = rateLimiter,
      logger = logger,
      browserSessionManager = browserSessionManager,
      webAssetProvider = RestApiRouter.assetWebProvider(appContext),
      dashboardHtmlProvider = RestApiRouter.assetDashboardProvider(appContext),
      allowedCorsOriginsProvider = {
        restServer.state.value.allowedCorsOrigins
          .mapNotNull(CorsOriginValidator::normalizeOrigin)
          .toSet()
      },
      masterPasswordManager = masterPasswordManager,
      usageReportRepository = usageReportRepository,
    )
  }

  val restServer: EmbeddedRestServer by lazy {
    EmbeddedRestServer(
      router = router,
      logger = logger,
      networkSnapshotDiscoverer = {
        com.example.server.LocalNetworkResolver.discoverNetworkSnapshot(appContext)
      },
    )
  }

  init {
    repository.attachRestServer(restServer)
  }

  private suspend fun startRestServerWithForegroundService(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    customBindIp: String?,
    selectedInterfaceAddresses: List<String>,
  ): Boolean {
    tokenManager.ensureTokenInitialized()
    restServer.updateTokenMetadata(tokenManager.getMetadata())

    // Bind socket first so failures (port in use, hotspot disabled, invalid IP) report immediately without flashing FGS
    val started =
      restServer.start(port, bindMode, selectedInterfaceName, customBindIp, selectedInterfaceAddresses)
    if (!started) {
      return false
    }

    val intent =
      Intent(appContext, HotspotControlService::class.java).apply {
        action = HotspotControlService.ACTION_START_OR_RESTART
        putExtra(HotspotControlService.EXTRA_PORT, port)
        putExtra(HotspotControlService.EXTRA_BIND_MODE, bindMode.name)
        putExtra(HotspotControlService.EXTRA_SELECTED_IFACE, selectedInterfaceName)
        putStringArrayListExtra(
          HotspotControlService.EXTRA_SELECTED_IFACE_ADDRS,
          ArrayList(selectedInterfaceAddresses),
        )
        putExtra(HotspotControlService.EXTRA_CUSTOM_BIND_IP, customBindIp)
      }

    try {
      ContextCompat.startForegroundService(appContext, intent)
      restServer.updateForegroundFlag(active = true, missingNotifPerm = false)
    } catch (t: Throwable) {
      val fgsError =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && t is ForegroundServiceStartNotAllowedException) {
          "Foreground service launch denied by system (${t.message}); running in-process while app is open."
        } else {
          "Foreground service unavailable (${t.javaClass.simpleName}: ${t.message}); running in-process."
        }
      logger.logInfo("REST_SERVER_WARN", fgsError)
      restServer.updateForegroundFlag(active = false, missingNotifPerm = false)
    }
    return true
  }

  private suspend fun stopRestServerWithForegroundService() {
    restServer.stop()
    runCatching {
      appContext.stopService(Intent(appContext, HotspotControlService::class.java))
    }
    restServer.updateForegroundFlag(active = false)
  }
}
