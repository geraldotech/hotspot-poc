package com.example.data

import android.content.Context
import com.example.device.HostDeviceDiagnostics
import com.example.device.HostDeviceMonitor
import com.example.dns.DnsDomainController
import com.example.dns.DnsDomainMutationResult
import com.example.dns.DnsDomainPolicyStore
import com.example.dns.DnsDomainUiState
import com.example.dns.DnsPreset
import com.example.dns.DnsTestResult
import com.example.dns.DnsTestTarget
import com.example.dns.DomainCapabilityProbeResult
import com.example.dns.DomainEnforcementMode
import com.example.dns.DomainMatchMode
import com.example.dns.DomainRuleScope
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.AppAboutInfo
import com.example.model.AppAboutInfoProvider
import com.example.model.AssociationState
import com.example.model.CapabilityName
import com.example.model.CapabilityStatus
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.ConnectivityVerificationStatus
import com.example.model.DefaultPolicySettings
import com.example.model.DeviceEnvironment
import com.example.model.EffectiveEnforcementPath
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LastPolicyVerificationSummary
import com.example.model.LimitEnforcementMode
import com.example.model.LimitEnforcementResolution
import com.example.model.NativeApiCallStatus
import com.example.model.NativeEnforcementState
import com.example.model.ObservedAccess
import com.example.model.OperationStatus
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseLatencyMetrics
import com.example.model.PauseMethodCandidate
import com.example.model.PauseObservedState
import com.example.model.PauseReason
import com.example.model.PendingConfirmation
import com.example.model.PolicyStageStatus
import com.example.model.RestBindMode
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.SoftApConfigSummary
import com.example.model.TestClient
import com.example.model.UpstreamMode
import com.example.model.UserServiceState
import com.example.model.defaultUnknownCapabilities
import com.example.model.resolveEffectiveAccessDecision
import com.example.policy.ClientAccessInput
import com.example.policy.ClientAccessReducer
import com.example.policy.HotspotPolicyBackend
import com.example.policy.LimitEnforcementEvaluator
import com.example.policy.OperationIdempotencyCache
import com.example.policy.PendingActionDeliveryState
import com.example.policy.PolicyMutationResult
import com.example.policy.PolicyReconcileLogic
import com.example.policy.ReconcileDecision
import com.example.policy.ReconcileRetryTracker
import com.example.policy.ReleaseOutcomeCode
import com.example.policy.ScheduleMutationResult
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport
import com.example.schedule.AccessScheduleManager
import com.example.schedule.ClientScheduleSummary
import com.example.schedule.ScheduleEvaluator
import com.example.schedule.ScheduleExecutionRecord
import com.example.schedule.SchedulePrecisionMode
import com.example.schedule.ScheduleStore
import com.example.schedule.ScheduleWindow
import com.example.security.BrowserSessionManager
import com.example.security.MasterPasswordManager
import com.example.security.ServerTokenManager
import com.example.server.EmbeddedRestServer
import com.example.server.ServerPreferencesStore
import com.example.shizuku.ISoftApPrivilegedService
import com.example.shizuku.ShizukuBridgeManager
import com.example.verification.ObservationSnapshot
import com.example.verification.PauseStateDiffEngine
import com.example.verification.VerificationMonitor
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

class HotspotRepository(
  context: Context,
  private val backupStore: ConfigBackupStore = ConfigBackupStore(context),
  private val policyStore: ClientPolicyStore = ClientPolicyStore(context),
  private val logger: StructuredDiagnosticLogger = StructuredDiagnosticLogger(),
  private val verificationMonitor: VerificationMonitor = VerificationMonitor(),
  private val tokenManager: ServerTokenManager = ServerTokenManager(context),
  private val browserSessionManager: BrowserSessionManager = BrowserSessionManager(context),
  private val serverPrefs: ServerPreferencesStore = ServerPreferencesStore(context),
  private val onRequestStartForegroundServer: suspend (Int, RestBindMode, String?, String?, List<String>) -> Boolean = { _, _, _, _, _ -> false },
  private val onRequestStopForegroundServer: suspend () -> Unit = {},
  private val testPrivilegedService: ISoftApPrivilegedService? = null,
  private val usageReportRepository: UsageReportRepository? = UsageReportRepository.getOrCreate(context),
  private val masterPasswordManager: MasterPasswordManager = MasterPasswordManager(context),
  private val hostDeviceMonitor: HostDeviceMonitor = HostDeviceMonitor(context),
  private val dnsDomainPolicyStore: DnsDomainPolicyStore = DnsDomainPolicyStore(context),
  private val scheduleStore: ScheduleStore = ScheduleStore(context),
  private val accessScheduleManager: AccessScheduleManager = AccessScheduleManager(context),
) : HotspotPolicyBackend {

  companion object {
    const val PAUSE_VERIFY_TIMEOUT_MS = 15_000L
    const val HOST_DEVICE_REFRESH_INTERVAL_MS = 15_000L
  }

  private val appContext = context.applicationContext
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
  private val shizukuBridge = ShizukuBridgeManager(appContext)

  private val _uiState = MutableStateFlow(HotspotUiState())
  val uiState: StateFlow<HotspotUiState> = _uiState.asStateFlow()

  private var pollingJob: Job? = null
  private var restServerRef: EmbeddedRestServer? = null
  private var started = false

  private val policyMutex = Mutex()
  private val perMacMutexes = ConcurrentHashMap<String, Mutex>()
  private val idempotencyCache = OperationIdempotencyCache()

  private val inFlightMacOps = ConcurrentHashMap.newKeySet<String>()
  private val pendingPauseDeadlineByMac = ConcurrentHashMap<String, Pair<Boolean, Long>>()
  private val reconcileRetryByMac = mutableMapOf<String, ReconcileRetryTracker>()
  private val autoPauseOutcomeByMac = ConcurrentHashMap<String, Pair<OperationStatus, String>>()
  private val nativeApiStatusByMac = ConcurrentHashMap<String, NativeApiCallStatus>()
  private val latencyMetricsByMac = ConcurrentHashMap<String, PauseLatencyMetrics>()
  private val prevRawBytesSampleByMac = ConcurrentHashMap<String, Long>()
  private val lastClientPolicyEpochByMac = ConcurrentHashMap<String, String>()
  private val verificationTimestampByMac = ConcurrentHashMap<String, Long>()
  private val verificationProvenanceByMac = ConcurrentHashMap<String, String>()
  private val macOperationGeneration = ConcurrentHashMap<String, Long>()

  private fun nextOpGeneration(mac: String): Long =
    macOperationGeneration.compute(mac) { _, v -> (v ?: 0L) + 1L } ?: 1L

  private fun currentOpGeneration(mac: String): Long =
    macOperationGeneration[mac] ?: 0L

  private val dnsDomainController: DnsDomainController =
    DnsDomainController(
      context = appContext,
      store = dnsDomainPolicyStore,
      logger = logger,
      activeServiceProvider = { activePrivilegedService() },
      upstreamModeProvider = { _uiState.value.upstreamMode.name },
      hasConnectedClientsProvider = { _uiState.value.clients.any { it.isCurrentlyAssociated } },
      onUiStateChanged = { nextDnsState ->
        _uiState.update { it.copy(dnsDomain = nextDnsState) }
      },
    )

  private var epochSeq: Int = 1
  private var activeUsageEpochId: String = "epoch_1"
  private var currentEpochWasRestarted: Boolean = false
  @Volatile private var configuredEnforcementMode: LimitEnforcementMode = LimitEnforcementMode.AUTO
  @Volatile private var lastHostDeviceRefreshMs: Long = 0L
  private val hostDeviceRefreshLock = Any()
  private val hotspotUptimeTracker = com.example.device.HotspotUptimeTracker()
  private val liveTrafficRateTracker = com.example.device.LiveTrafficRateTracker()
  @Volatile private var lastObservedUpstreamMode: UpstreamMode? = null
  @Volatile private var lastUpstreamChangeFrom: String? = null
  @Volatile private var lastUpstreamChangeTo: String? = null
  @Volatile private var lastUpstreamChangeAtMs: Long? = null

  private var lastLoggedHotspotState: HotspotRuntimeState? = null
  private var lastLoggedClientMacs: Set<String> = emptySet()
  private var lastLoggedForceDisconnectCap: Boolean? = null
  private var lastLoggedShizukuDiagSignature: String? = null
  private val lastObservedPausedByMac = ConcurrentHashMap<String, Boolean>()

  init {
    scope.launch {
      logger.entries.collect { entries ->
        _uiState.update { it.copy(logs = entries) }
      }
    }
    scope.launch {
      shizukuBridge.status.collect { status ->
        _uiState.update { s ->
          s.copy(
            shizukuStatus = status,
            shizukuVersion = shizukuBridge.shizukuVersion.value,
            shizukuModeLabel = shizukuBridge.shizukuModeLabel.value,
            aboutInfo = AppAboutInfoProvider.snapshot(status, s.shizukuDiagnostics),
          )
        }
      }
    }
    scope.launch {
      shizukuBridge.diagnostics.collect { diag ->
        _uiState.update { s ->
          s.copy(
            shizukuDiagnostics = diag,
            aboutInfo = AppAboutInfoProvider.snapshot(s.shizukuStatus, diag),
          )
        }
        val sig =
          "${diag.providerRegistered}|${diag.binderAlive}|${diag.permissionGranted}|${diag.userServiceState}|${diag.userServiceUid}|${diag.attributionPackage}|${diag.shizukuVersion}"
        if (sig != lastLoggedShizukuDiagSignature) {
          lastLoggedShizukuDiagSignature = sig
          logger.logShizukuDiagnostics(diag)
        }
      }
    }
    scope.launch {
      browserSessionManager.uiSnapshot.collect { sessSnap ->
        restServerRef?.updateBrowserSessionsSnapshot(
          pendingPairings = sessSnap.pendingPairings,
          activeSessions = sessSnap.activeSessions,
          sessionPersistenceMode = sessSnap.sessionPersistenceMode,
        )
        _uiState.update { s ->
          s.copy(
            restServer = s.restServer.copy(
              pendingPairings = sessSnap.pendingPairings,
              activeBrowserSessions = sessSnap.activeSessions,
              sessionPersistenceMode = sessSnap.sessionPersistenceMode,
            )
          )
        }
      }
    }
  }

  fun attachRestServer(server: EmbeddedRestServer) {
    restServerRef = server
    scope.launch {
      server.state.collect { srvState ->
        val mpStatus = masterPasswordManager.getStatus()
        _uiState.update {
          it.copy(
            restServer = srvState.copy(
              masterPasswordConfigured = mpStatus.configured,
              masterPasswordLockoutActive = mpStatus.lockoutActive,
              masterPasswordRetryAfterSeconds = mpStatus.retryAfterSeconds,
            )
          )
        }
      }
    }
  }

  fun start() {
    if (started) return
    started = true
    scope.launch {
      val cfg = serverPrefs.getServerConfig()
      val defPolicy = serverPrefs.getDefaultPolicySettings()
      val enfMode = serverPrefs.getLimitEnforcementMode()
      configuredEnforcementMode = enfMode
      val tokMeta = tokenManager.ensureTokenInitialized()
      val sessSnap = browserSessionManager.ensureLoaded()
      val mpStatus = masterPasswordManager.getStatus()
      restServerRef?.updateConfigPreview(
        port = cfg.port,
        bindMode = cfg.bindMode,
        selectedInterfaceName = cfg.selectedInterfaceName,
        allowedCorsOrigins = cfg.allowedCorsOrigins,
        customBindIp = cfg.customBindIp,
        selectedInterfaceAddresses = cfg.selectedInterfaceAddresses,
      )
      restServerRef?.updateTokenMetadata(tokMeta)
      restServerRef?.updateBrowserSessionsSnapshot(
        pendingPairings = sessSnap.pendingPairings,
        activeSessions = sessSnap.activeSessions,
        sessionPersistenceMode = sessSnap.sessionPersistenceMode,
      )
      restServerRef?.refreshNetworkSnapshot()
      val initialEnforcement = computeLimitEnforcementResolution()
      val initialHostDevice = getHostDeviceDiagnostics(forceRefresh = true)
      dnsDomainController.initialize()
      val initialSchedules = scheduleStore.getAllSchedules()
      val (initialPrecision, _) = accessScheduleManager.scheduleNextGlobalTransition(initialSchedules)
      val exactGranted = accessScheduleManager.canScheduleExactAlarms()
      _uiState.update { s ->
        s.copy(
          defaultSettings = defPolicy,
          limitEnforcement = initialEnforcement,
          hostDevice = initialHostDevice,
          dnsDomain = dnsDomainController.currentState(),
          schedulesByMac = initialSchedules,
          schedulePrecisionMode = initialPrecision,
          exactAlarmPermissionGranted = exactGranted,
          restServer = s.restServer.copy(
            port = cfg.port,
            bindMode = cfg.bindMode,
            selectedInterfaceName = cfg.selectedInterfaceName,
            selectedInterfaceAddresses = cfg.selectedInterfaceAddresses,
            customBindIp = cfg.customBindIp,
            allowedCorsOrigins = cfg.allowedCorsOrigins,
            tokenMetadata = tokMeta,
            pendingPairings = sessSnap.pendingPairings,
            activeBrowserSessions = sessSnap.activeSessions,
            sessionPersistenceMode = sessSnap.sessionPersistenceMode,
            masterPasswordConfigured = mpStatus.configured,
            masterPasswordLockoutActive = mpStatus.lockoutActive,
            masterPasswordRetryAfterSeconds = mpStatus.retryAfterSeconds,
          ),
        )
      }
      evaluateSchedulesAndCatchUp(trigger = "startup")
    }
    shizukuBridge.start {
      reconcileRetryByMac.clear()
      scope.launch {
        runFullProbeAndSnapshot()
        dnsDomainController.probeCapabilities()
        evaluateSchedulesAndCatchUp(trigger = "shizuku_bound")
      }
    }
    scope.launch {
      runFullProbeAndSnapshot()
      startLivePolling()
    }
  }

  fun stop() {
    started = false
    pollingJob?.cancel()
    shizukuBridge.stop()
  }

  override fun currentSnapshot(): HotspotUiState = _uiState.value

  override suspend fun findKnownClient(mac: String): TestClient? {
    val norm = mac.trim().lowercase(Locale.US)
    return _uiState.value.clients.firstOrNull { it.associationMac == norm }
  }

  override suspend fun getPolicyRecord(mac: String): ClientPolicyRecord? =
    policyMutex.withLock { policyStore.getPolicy(mac.trim().lowercase(Locale.US)) }

  private fun perMacMutex(mac: String): Mutex =
    perMacMutexes.getOrPut(mac.lowercase(Locale.US)) { Mutex() }

  private fun activePrivilegedService(): ISoftApPrivilegedService? =
    testPrivilegedService ?: shizukuBridge.service?.takeIf { it.asBinder().isBinderAlive }

  // -------------------------------------------------------------------------
  // Shared Policy Engine Mutations (used by UI, REST API v1, and Auto-Expiry)
  // -------------------------------------------------------------------------

  override suspend fun pauseClientByMac(
    mac: String,
    caller: String,
    reason: String,
    operationId: String?,
  ): PolicyMutationResult =
    executePauseOrResumeMutation(
      mac = mac,
      pause = true,
      caller = caller,
      reason = reason,
      operationId = operationId,
    )

  override suspend fun resumeClientByMac(
    mac: String,
    caller: String,
    reason: String,
    operationId: String?,
  ): PolicyMutationResult =
    executePauseOrResumeMutation(
      mac = mac,
      pause = false,
      caller = caller,
      reason = reason,
      operationId = operationId,
    )

  private suspend fun executePauseOrResumeMutation(
    mac: String,
    pause: Boolean,
    caller: String,
    reason: String,
    operationId: String?,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val opKind = if (pause) "PAUSE" else "RESUME"
    val cacheKey = operationId?.takeIf { it.isNotBlank() }?.let { "$opKind:$targetMac:$it" }
    cacheKey?.let { key -> idempotencyCache.get(key)?.let { return it } }

    val result =
      perMacMutex(targetMac).withLock {
        cacheKey?.let { key -> idempotencyCache.get(key)?.let { return@withLock it } }
        val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
        val nowMs = System.currentTimeMillis()
        val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
        val isAssociated = liveClient?.isCurrentlyAssociated == true
        val existingBefore = policyMutex.withLock { policyStore.getPolicy(targetMac) }

        // Idempotent repeat PAUSE check: if manual pause is already saved and verified paused online,
        // return 200 OK cleanly instead of raising a duplicate conflict or incrementing failure counters.
        if (pause &&
          existingBefore != null &&
          PauseReason.MANUAL_PAUSE in existingBefore.effectivePauseReasons &&
          liveClient?.pauseState == PauseObservedState.PAUSED_VERIFIED &&
          isAssociated
        ) {
          val decision = resolveEffectiveAccessDecision(existingBefore)
          val idempotentRes =
            PolicyMutationResult(
              ok = true,
              httpStatus = 200,
              operationId = opId,
              clientMac = targetMac,
              policyVersion = existingBefore.policyVersion,
              desiredState = decision.desiredSharing,
              pauseReasons = decision.pauseReasons,
              policySaved = PolicyStageStatus.VERIFIED,
              nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
              observedNativeState = PauseObservedState.PAUSED_VERIFIED,
              connectivityVerified = liveClient.connectivityStatus,
              enforcementVerdict = EnforcementVerdict.VERIFIED_PAUSED,
              latencyMetrics = liveClient.latencyMetrics,
              reasonNote = "Already paused and verified on Samsung hotspot.",
              nativeVerification = PauseObservedState.PAUSED_VERIFIED.wireName,
              verificationTimestampMs = liveClient.nativeVerificationTimestampMs ?: nowMs,
              client = liveClient,
              policy = existingBefore,
            )
          cacheKey?.let { idempotencyCache.put(it, idempotentRes) }
          return@withLock idempotentRes
        }

        val opGen = nextOpGeneration(targetMac)
        val persistedRecord =
          policyMutex.withLock {
            val existing = policyStore.getPolicy(targetMac)
            if (liveClient == null && existing == null) {
              return@withLock null
            }
            val next =
              ClientPolicyStore.applyManualSharingIntent(
                existing = existing,
                mac = targetMac,
                label = liveClient?.label ?: existing?.label ?: defaultLabel(targetMac),
                pause = pause,
                reason = reason.ifBlank { if (pause) "manual_pause" else "manual_resume" },
                nowMs = nowMs,
                pendingOfflineVerification = !pause && !isAssociated,
              )
            policyStore.upsertPolicy(next)
            reconcileRetryByMac.remove(targetMac)
            autoPauseOutcomeByMac.remove(targetMac)
            next
          }
            ?: return@withLock PolicyMutationResult(
              ok = false,
              httpStatus = 404,
              errorCode = "CLIENT_NOT_FOUND",
              errorMessage = "Client $targetMac not found.",
              operationId = opId,
              clientMac = targetMac,
            )

        val decision = resolveEffectiveAccessDecision(persistedRecord)
        logger.logInfo(
          "POLICY_INTENT",
          "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} opId=$opId gen=$opGen action=${if (pause) "PAUSE_SHARING" else "RESUME_SHARING"} mac=$targetMac associated=$isAssociated desired=${decision.desiredSharing.name} reasons=${decision.pauseReasons.joinToString(",") { it.wireName }} v=${persistedRecord.policyVersion}",
        )

        if (!pause && decision.isPaused) {
          // Manual pause flag cleared, but active quota/time/schedule/admin hold remains blocking -> HTTP 409; DO NOT resume!
          refreshKnownClientSnapshotAfterPolicyChange()
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          val reasonListText = decision.pauseReasons.joinToString(", ") { it.label }
          val msg =
            "Manual pause cleared, but client remains paused due to active restriction(s): $reasonListText."
          val blockedResult =
            PolicyMutationResult(
              ok = false,
              httpStatus = 409,
              errorCode = "POLICY_LIMIT_STILL_ACTIVE",
              errorMessage = msg,
              operationId = opId,
              clientMac = targetMac,
              policyVersion = persistedRecord.policyVersion,
              desiredState = decision.desiredSharing,
              pauseReasons = decision.pauseReasons,
              policySaved = PolicyStageStatus.VERIFIED,
              nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
              observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
              connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
              enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
              latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
              reasonNote = msg,
              nativeVerification = (refreshed?.nativeEnforcementState ?: NativeEnforcementState.UNVERIFIED).wireName,
              verificationTimestampMs = refreshed?.nativeVerificationTimestampMs,
              client = refreshed,
              policy = persistedRecord,
            )
          usageReportRepository?.recordLifecycleEvent(
            mac = targetMac,
            eventType = "RESUME_BLOCKED_BY_LIMIT",
            upstreamMode = _uiState.value.upstreamMode,
            note = "caller=$caller blockingReasons=${decision.pauseReasons.joinToString(",") { it.wireName }}",
            timestampMs = nowMs,
          )
          cacheKey?.let { idempotencyCache.put(it, blockedResult) }
          return@withLock blockedResult
        }

        val mutated =
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = pause,
            persistedRecord = persistedRecord,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
            opGen = opGen,
          )
        cacheKey?.let { idempotencyCache.put(it, mutated) }
        mutated
      }
    return result
  }

  override suspend fun grantClientCreditsByMac(
    mac: String,
    addDataMb: Long?,
    addTimeMinutes: Int?,
    caller: String,
    operationId: String?,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val cacheKey = operationId?.takeIf { it.isNotBlank() }?.let { "CREDITS:$targetMac:$it" }
    cacheKey?.let { key -> idempotencyCache.get(key)?.let { return it } }

    return perMacMutex(targetMac).withLock {
      cacheKey?.let { key -> idempotencyCache.get(key)?.let { return@withLock it } }
      val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val nowMs = System.currentTimeMillis()

      var wasPausedOrExpired = false
      val renewed =
        policyMutex.withLock {
          val existing = policyStore.getPolicy(targetMac)
          if (liveClient == null && existing == null) {
            return@withLock null
          }
          wasPausedOrExpired =
            existing?.desiredSharing == SharingAuthState.PAUSED ||
              existing?.isExpired == true ||
              liveClient?.pauseState == PauseObservedState.PAUSED_VERIFIED ||
              liveClient?.pauseState == PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED

          val r =
            ClientPolicyStore.grantCredits(
              existing = existing,
              mac = targetMac,
              label = liveClient?.label ?: existing?.label ?: defaultLabel(targetMac),
              addDataMb = addDataMb,
              addTimeMinutes = addTimeMinutes,
              currentTotalBytes = liveClient?.totalBytes,
              reason = "credits_${StructuredDiagnosticLogger.sanitizeField(caller)}",
              nowMs = nowMs,
            )
          policyStore.upsertPolicy(r)
          reconcileRetryByMac.remove(targetMac)
          autoPauseOutcomeByMac.remove(targetMac)
          r
        }
          ?: return@withLock PolicyMutationResult(
            ok = false,
            httpStatus = 404,
            errorCode = "CLIENT_NOT_FOUND",
            errorMessage = "Client $targetMac not found.",
            operationId = opId,
            clientMac = targetMac,
          )

      val decision = resolveEffectiveAccessDecision(renewed)
      logger.logInfo(
        "CREDITS_GRANTED",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} opId=$opId mac=$targetMac v=${renewed.policyVersion} addMin=${addTimeMinutes ?: 0} addMb=${addDataMb ?: 0} bonusMin=${renewed.bonusCreditMinutes} bonusMb=${renewed.bonusCreditMb} effectiveMb=${renewed.dataQuotaMb ?: "none"} remainingReasons=${decision.pauseReasons.joinToString(",") { it.wireName }}",
      )
      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType = "CREDITS_ADDED",
        deltaBytes = addDataMb?.let { it * 1024L * 1024L },
        upstreamMode = _uiState.value.upstreamMode,
        note = "caller=$caller +${addDataMb ?: 0}MB +${addTimeMinutes ?: 0}min",
        timestampMs = nowMs,
      )

      val shouldResumeAfterCredits = wasPausedOrExpired && !decision.isPaused
      val recordForDispatch =
        if (shouldResumeAfterCredits) {
          policyMutex.withLock {
            val queued =
              ClientPolicyStore.queuePendingNativeAction(
                record = renewed,
                action = "RESUME",
                reason = "credits_granted",
                opId = opId,
                markOfflineResumePending = true,
              )
            policyStore.upsertPolicy(queued)
            queued
          }
        } else {
          renewed
        }

      val outcome =
        if (shouldResumeAfterCredits && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = recordForDispatch,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          rebuildClientsStateFromStores(nowMs)
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = if (shouldResumeAfterCredits) 202 else 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = recordForDispatch.policyVersion,
            desiredState = decision.desiredSharing,
            pauseReasons = decision.pauseReasons,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            reasonNote = if (shouldResumeAfterCredits) "Credits saved; native release pending." else null,
            client = refreshed,
            policy = recordForDispatch,
          )
        }
      cacheKey?.let { idempotencyCache.put(it, outcome) }
      outcome
    }
  }

  override suspend fun putClientPolicyByMac(
    mac: String,
    quotaMb: Long?,
    timeMinutes: Int?,
    enabled: Boolean,
    caller: String,
    operationId: String?,
    enabledExplicitlySet: Boolean,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val cacheKey = operationId?.takeIf { it.isNotBlank() }?.let { "POLICY:$targetMac:$it" }
    cacheKey?.let { key -> idempotencyCache.get(key)?.let { return it } }

    return perMacMutex(targetMac).withLock {
      cacheKey?.let { key -> idempotencyCache.get(key)?.let { return@withLock it } }
      val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val nowMs = System.currentTimeMillis()

      var wasPaused = false
      var wasAlreadyExpired = false
      val updated =
        policyMutex.withLock {
          val existing = policyStore.getPolicy(targetMac)
          if (liveClient == null && existing == null) {
            return@withLock null
          }
          wasPaused =
            existing?.desiredSharing == SharingAuthState.PAUSED ||
              liveClient?.pauseState == PauseObservedState.PAUSED_VERIFIED ||
              liveClient?.pauseState == PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED
          wasAlreadyExpired = existing?.isExpired == true

          val next =
            ClientPolicyStore.applyPutPolicy(
              existing = existing,
              mac = targetMac,
              label = liveClient?.label ?: existing?.label ?: defaultLabel(targetMac),
              quotaMb = quotaMb,
              timeMinutes = timeMinutes,
              enabled = enabled,
              currentTotalBytes = liveClient?.totalBytes,
              reason = "policy_${StructuredDiagnosticLogger.sanitizeField(caller)}",
              nowMs = nowMs,
              enabledExplicitlySet = enabledExplicitlySet,
            ).let { applied ->
              if (liveClient?.detectedName != null && applied.detectedName.isNullOrBlank()) {
                applied.copy(detectedName = liveClient.detectedName)
              } else {
                applied
              }
            }
          policyStore.upsertPolicy(next)
          reconcileRetryByMac.remove(targetMac)
          autoPauseOutcomeByMac.remove(targetMac)
          next
        }
          ?: return@withLock PolicyMutationResult(
            ok = false,
            httpStatus = 404,
            errorCode = "CLIENT_NOT_FOUND",
            errorMessage = "Client $targetMac not found.",
            operationId = opId,
            clientMac = targetMac,
          )

      val newlyExpired = updated.isExpired && !wasAlreadyExpired
      if (newlyExpired) {
        latencyMetricsByMac[targetMac] =
          (latencyMetricsByMac[targetMac] ?: PauseLatencyMetrics()).copy(
            quotaExhaustedAtMs = nowMs,
            note = updated.expiredReason ?: "expired",
          )
        usageReportRepository?.recordLifecycleEvent(
          mac = targetMac,
          eventType = if (updated.desiredReason == "time_expired") "TIME_EXPIRED" else "QUOTA_EXHAUSTED",
          upstreamMode = _uiState.value.upstreamMode,
          note = updated.expiredReason ?: updated.desiredReason,
          timestampMs = nowMs,
        )
      } else {
        usageReportRepository?.recordLifecycleEvent(
          mac = targetMac,
          eventType = "POLICY_UPDATED",
          upstreamMode = _uiState.value.upstreamMode,
          note = "caller=$caller quotaMb=${updated.policyQuotaMb ?: "unlimited"} timeMin=${updated.policyTimeMinutes ?: "unlimited"}",
          timestampMs = nowMs,
        )
      }

      logger.logInfo(
        "POLICY_PUT",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} opId=$opId mac=$targetMac v=${updated.policyVersion} enabled=$enabled policyMb=${updated.policyQuotaMb ?: "unlimited"} bonusMb=${updated.bonusCreditMb} effectiveMb=${updated.dataQuotaMb ?: "unlimited"} policyMin=${updated.policyTimeMinutes ?: "unlimited"} expired=${updated.isExpired}",
      )

      val decision = resolveEffectiveAccessDecision(updated)
      val enforcementRes = computeLimitEnforcementResolution()
      val shizukuSvc = activePrivilegedService()
      if (shizukuSvc != null && _uiState.value.hotspotState == HotspotRuntimeState.RUNNING) {
        if (enforcementRes.effectiveDataMode == EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT && updated.dataQuotaMb != null) {
          val nativeRaw =
            withContext(Dispatchers.IO) {
              runCatching { shizukuSvc.probePerClientNativeLimit(targetMac, "MOBILE_DATA", updated.dataQuotaMb ?: 0L) }
                .getOrNull()
            }
          if (nativeRaw != null) {
            logger.logInfo("SCOPE_B_APPLY", "mac=$targetMac type=MOBILE_DATA res=$nativeRaw")
          }
        }
        if (enforcementRes.effectiveTimeMode == EffectiveEnforcementPath.SAMSUNG_NATIVE_LIMIT && updated.timeLimitMinutes != null) {
          val nativeRaw =
            withContext(Dispatchers.IO) {
              runCatching { shizukuSvc.probePerClientNativeLimit(targetMac, "TIME", updated.timeLimitMinutes?.toLong() ?: 0L) }
                .getOrNull()
            }
          if (nativeRaw != null) {
            logger.logInfo("SCOPE_B_APPLY", "mac=$targetMac type=TIME res=$nativeRaw")
          }
        }
      }

      val shouldBePaused = decision.isPaused
      val needPause = shouldBePaused && (!wasPaused || newlyExpired)
      val needResume = !shouldBePaused && wasPaused
      val recordForDispatch =
        if (needPause || needResume) {
          policyMutex.withLock {
            val queued =
              ClientPolicyStore.queuePendingNativeAction(
                record = updated,
                action = if (needPause) "PAUSE" else "RESUME",
                reason = if (needPause) "policy_put_pause" else "policy_put_resume",
                opId = opId,
                markOfflineResumePending = needResume,
              )
            policyStore.upsertPolicy(queued)
            queued
          }
        } else {
          updated
        }
      val outcome =
        if ((needPause || needResume) && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = needPause,
            persistedRecord = recordForDispatch,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = if (newlyExpired) nowMs else null,
          )
        } else {
          rebuildClientsStateFromStores(nowMs)
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = if (needPause || needResume) 202 else 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = recordForDispatch.policyVersion,
            desiredState = decision.desiredSharing,
            pauseReasons = decision.pauseReasons,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            reasonNote = if (needPause || needResume) "Policy saved; native action pending." else null,
            client = refreshed,
            policy = recordForDispatch,
          )
        }
      cacheKey?.let { idempotencyCache.put(it, outcome) }
      outcome
    }
  }

  override suspend fun renameClientByMac(
    mac: String,
    customName: String,
    caller: String,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val opId = UUID.randomUUID().toString()
    val cleanCustom =
      customName
        .replace(Regex("[\\r\\n\\t]+"), " ")
        .trim()
        .take(64)

    return perMacMutex(targetMac).withLock {
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val existingPolicy = policyMutex.withLock { policyStore.getPolicy(targetMac) }
      if (liveClient == null && existingPolicy == null) {
        return@withLock PolicyMutationResult(
          ok = false,
          httpStatus = 404,
          errorCode = "CLIENT_NOT_FOUND",
          errorMessage = "Client $targetMac not found.",
          operationId = opId,
          clientMac = targetMac,
        )
      }

      backupStore.saveClientLabel(targetMac, cleanCustom)
      val detectedName = liveClient?.detectedName ?: existingPolicy?.detectedName
      val displayName =
        cleanCustom.ifBlank { detectedName.orEmpty() }.ifBlank { defaultLabel(targetMac) }

      val updatedPolicy =
        policyMutex.withLock {
          val latest = policyStore.getPolicy(targetMac)
          if (latest != null) {
            val next = latest.copy(label = displayName, updatedAtMs = System.currentTimeMillis())
            policyStore.upsertPolicy(next)
            next
          } else null
        }

      _uiState.update { state ->
        state.copy(
          lastOperation = "Renamed client $targetMac -> $displayName",
          clients =
            state.clients.map { c ->
              if (c.associationMac == targetMac) {
                c.copy(
                  label = displayName,
                  customName = cleanCustom.takeIf { it.isNotBlank() },
                  policyRecord = updatedPolicy ?: c.policyRecord,
                )
              } else c
            },
        )
      }
      logger.logInfo(
        "CLIENT_RENAMED",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} mac=$targetMac custom=${cleanCustom.ifBlank { "<cleared>" }} display=$displayName",
      )
      val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      PolicyMutationResult(
        ok = true,
        httpStatus = 200,
        operationId = opId,
        clientMac = targetMac,
        policyVersion = updatedPolicy?.policyVersion ?: 1L,
        desiredState = updatedClient?.desiredSharing ?: SharingAuthState.ACTIVE,
        pauseReasons = updatedPolicy?.effectivePauseReasons ?: emptySet(),
        policySaved = if (updatedPolicy != null) PolicyStageStatus.VERIFIED else PolicyStageStatus.NONE,
        nativeApiCallStatus = updatedClient?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
        observedNativeState = updatedClient?.pauseState ?: PauseObservedState.UNKNOWN,
        connectivityVerified = updatedClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
        enforcementVerdict = updatedClient?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
        latencyMetrics = updatedClient?.latencyMetrics ?: PauseLatencyMetrics(),
        client = updatedClient,
        policy = updatedPolicy,
      )
    }
  }

  override suspend fun resetClientUsageBaselineByMac(
    mac: String,
    caller: String,
    operationId: String?,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val cacheKey = operationId?.takeIf { it.isNotBlank() }?.let { "RESET_BASE:$targetMac:$it" }
    cacheKey?.let { key -> idempotencyCache.get(key)?.let { return it } }

    return perMacMutex(targetMac).withLock {
      cacheKey?.let { key -> idempotencyCache.get(key)?.let { return@withLock it } }
      val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val nowMs = System.currentTimeMillis()
      var wasPausedOrExpired = false
      val updated =
        policyMutex.withLock {
          val existing = policyStore.getPolicy(targetMac)
          if (liveClient == null && existing == null) return@withLock null
          wasPausedOrExpired =
            existing?.desiredSharing == SharingAuthState.PAUSED ||
              existing?.isExpired == true ||
              liveClient?.pauseState == PauseObservedState.PAUSED_VERIFIED
          val next =
            ClientPolicyStore.applyResetUsageBaseline(
              existing = existing,
              mac = targetMac,
              label = liveClient?.label ?: existing?.label ?: defaultLabel(targetMac),
              currentTotalBytes = liveClient?.totalBytes,
              nowMs = nowMs,
            )
          policyStore.upsertPolicy(next)
          reconcileRetryByMac.remove(targetMac)
          autoPauseOutcomeByMac.remove(targetMac)
          next
        }
          ?: return@withLock PolicyMutationResult(
            ok = false,
            httpStatus = 404,
            errorCode = "CLIENT_NOT_FOUND",
            errorMessage = "Client $targetMac not found.",
            operationId = opId,
            clientMac = targetMac,
          )

      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType = "BASELINE_RESET",
        upstreamMode = _uiState.value.upstreamMode,
        note = "caller=$caller baseline=${updated.quotaStartBytes ?: 0L}",
        timestampMs = nowMs,
      )
      logger.logInfo(
        "BASELINE_RESET",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} mac=$targetMac baselineBytes=${updated.quotaStartBytes ?: 0L} desired=${updated.desiredSharing.name}",
      )

      val decision = resolveEffectiveAccessDecision(updated)
      val shouldResumeAfterReset = wasPausedOrExpired && !decision.isPaused
      val recordForDispatch =
        if (shouldResumeAfterReset) {
          policyMutex.withLock {
            val queued =
              ClientPolicyStore.queuePendingNativeAction(
                record = updated,
                action = "RESUME",
                reason = "baseline_reset",
                opId = opId,
                markOfflineResumePending = true,
              )
            policyStore.upsertPolicy(queued)
            queued
          }
        } else {
          updated
        }
      val outcome =
        if (shouldResumeAfterReset && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = recordForDispatch,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          rebuildClientsStateFromStores(nowMs)
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = if (shouldResumeAfterReset) 202 else 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = recordForDispatch.policyVersion,
            desiredState = decision.desiredSharing,
            pauseReasons = decision.pauseReasons,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            reasonNote = if (shouldResumeAfterReset) "Baseline reset; native release pending." else null,
            client = refreshed,
            policy = recordForDispatch,
          )
        }
      cacheKey?.let { idempotencyCache.put(it, outcome) }
      outcome
    }
  }

  override suspend fun resetClientPolicyByMac(
    mac: String,
    caller: String,
    operationId: String?,
  ): PolicyMutationResult {
    val targetMac = mac.trim().lowercase(Locale.US)
    val cacheKey = operationId?.takeIf { it.isNotBlank() }?.let { "RESET_POL:$targetMac:$it" }
    cacheKey?.let { key -> idempotencyCache.get(key)?.let { return it } }

    return perMacMutex(targetMac).withLock {
      cacheKey?.let { key -> idempotencyCache.get(key)?.let { return@withLock it } }
      val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val nowMs = System.currentTimeMillis()
      var wasPausedOrExpired = false
      val updated =
        policyMutex.withLock {
          val existing = policyStore.getPolicy(targetMac)
          if (liveClient == null && existing == null) return@withLock null
          wasPausedOrExpired =
            existing?.desiredSharing == SharingAuthState.PAUSED ||
              existing?.isExpired == true ||
              liveClient?.pauseState == PauseObservedState.PAUSED_VERIFIED
          val next =
            ClientPolicyStore.applyResetPolicy(
              existing = existing,
              mac = targetMac,
              label = liveClient?.label ?: existing?.label ?: defaultLabel(targetMac),
              currentTotalBytes = liveClient?.totalBytes,
              nowMs = nowMs,
            )
          policyStore.upsertPolicy(next)
          reconcileRetryByMac.remove(targetMac)
          autoPauseOutcomeByMac.remove(targetMac)
          next
        }
          ?: return@withLock PolicyMutationResult(
            ok = false,
            httpStatus = 404,
            errorCode = "CLIENT_NOT_FOUND",
            errorMessage = "Client $targetMac not found.",
            operationId = opId,
            clientMac = targetMac,
          )

      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType = "POLICY_RESET",
        upstreamMode = _uiState.value.upstreamMode,
        note = "caller=$caller",
        timestampMs = nowMs,
      )
      logger.logInfo(
        "POLICY_RESET",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} mac=$targetMac v=${updated.policyVersion} desired=${updated.desiredSharing.name}",
      )

      val decision = resolveEffectiveAccessDecision(updated)
      val shouldResumeAfterPolicyReset = wasPausedOrExpired && !decision.isPaused
      val recordForDispatch =
        if (shouldResumeAfterPolicyReset) {
          policyMutex.withLock {
            val queued =
              ClientPolicyStore.queuePendingNativeAction(
                record = updated,
                action = "RESUME",
                reason = "policy_reset",
                opId = opId,
                markOfflineResumePending = true,
              )
            policyStore.upsertPolicy(queued)
            queued
          }
        } else {
          updated
        }
      val outcome =
        if (shouldResumeAfterPolicyReset && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = recordForDispatch,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          rebuildClientsStateFromStores(nowMs)
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = if (shouldResumeAfterPolicyReset) 202 else 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = recordForDispatch.policyVersion,
            desiredState = decision.desiredSharing,
            pauseReasons = decision.pauseReasons,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            reasonNote = if (shouldResumeAfterPolicyReset) "Policy reset; native release pending." else null,
            client = refreshed,
            policy = recordForDispatch,
          )
        }
      cacheKey?.let { idempotencyCache.put(it, outcome) }
      outcome
    }
  }

  override suspend fun getClientUsageReport(
    mac: String,
    days: Int?,
    fromDate: String?,
    toDate: String?,
  ): ClientUsageReport? {
    val repo = usageReportRepository ?: return null
    val norm = mac.trim().lowercase(Locale.US)
    val labels = backupStore.getClientLabels()
    val client = _uiState.value.clients.firstOrNull { it.associationMac == norm }
    val policy = policyMutex.withLock { policyStore.getPolicy(norm) }
    val name =
      labels[norm]?.takeIf { it.isNotBlank() }
        ?: client?.label
        ?: policy?.label?.takeIf { it.isNotBlank() }
        ?: policy?.detectedName?.takeIf { it.isNotBlank() }
        ?: defaultLabel(norm)
    return withContext(Dispatchers.IO) {
      repo.getClientReport(mac = norm, deviceName = name, days = days, fromDate = fromDate, toDate = toDate)
    }
  }

  override suspend fun getUsageSummaryReport(
    days: Int?,
    fromDate: String?,
    toDate: String?,
  ): UsageSummaryReport {
    val repo = usageReportRepository
      ?: error("UsageReportRepository unavailable")
    val labels = backupStore.getClientLabels()
    val liveByMac = _uiState.value.clients.associateBy { it.associationMac }
    val policies = policyMutex.withLock { policyStore.getAllPolicies() }
    return withContext(Dispatchers.IO) {
      repo.getSummaryReport(
        days = days,
        fromDate = fromDate,
        toDate = toDate,
        nameResolver = { mac ->
          val norm = mac.lowercase(Locale.US)
          labels[norm]?.takeIf { it.isNotBlank() }
            ?: liveByMac[norm]?.label
            ?: policies[norm]?.label?.takeIf { it.isNotBlank() }
            ?: policies[norm]?.detectedName?.takeIf { it.isNotBlank() }
            ?: defaultLabel(norm)
        },
      )
    }
  }

  override suspend fun setLimitEnforcementMode(
    mode: LimitEnforcementMode,
    caller: String,
  ): LimitEnforcementResolution {
    configuredEnforcementMode = mode
    serverPrefs.saveLimitEnforcementMode(mode)
    val resolved = computeLimitEnforcementResolution()
    _uiState.update {
      it.copy(
        limitEnforcement = resolved,
        lastOperation = "Limit enforcement mode set to ${mode.label}",
      )
    }
    logger.logInfo(
      "ENFORCEMENT_MODE",
      "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} configured=${mode.wireName} data=${resolved.effectiveDataMode.wireName} time=${resolved.effectiveTimeMode.wireName} reason=${resolved.modeSelectionReason}",
    )
    return resolved
  }

  fun updateLimitEnforcementMode(mode: LimitEnforcementMode) {
    scope.launch {
      setLimitEnforcementMode(mode = mode, caller = "UI")
    }
  }

  private fun computeLimitEnforcementResolution(
    upstreamMode: UpstreamMode = _uiState.value.upstreamMode,
    clients: List<TestClient> = _uiState.value.clients,
    pauseInvestigation: com.example.model.NativePauseInvestigationState = _uiState.value.pauseInvestigation,
  ): LimitEnforcementResolution =
    LimitEnforcementEvaluator.evaluate(
      configuredMode = configuredEnforcementMode,
      upstreamMode = upstreamMode,
      pauseInvestigation = pauseInvestigation,
      clients = clients,
    )

  override fun getAboutInfo(): AppAboutInfo =
    AppAboutInfoProvider.snapshot(
      shizukuStatus = _uiState.value.shizukuStatus,
      shizukuDiagnostics = _uiState.value.shizukuDiagnostics,
    )

  private fun canInvokeNativePause(): Boolean =
    _uiState.value.canInvokePauseSharing ||
      (testPrivilegedService != null && _uiState.value.pauseInvestigation.canInvokePauseResume)

  private suspend fun invokeNativeSharingAndVerifyLocked(
    targetMac: String,
    pause: Boolean,
    persistedRecord: ClientPolicyRecord,
    liveClient: TestClient?,
    caller: String,
    operationId: String,
    quotaExhaustedAtMs: Long?,
    opGen: Long = currentOpGeneration(targetMac),
  ): PolicyMutationResult {
    val actionName = if (pause) "PAUSE_SHARING" else "RESUME_SHARING"
    val state = _uiState.value
    val shizukuSvc = activePrivilegedService()
    val nowAtInvoke = System.currentTimeMillis()

    if (shizukuSvc == null || !canInvokeNativePause()) {
      val unsupported = state.pauseInvestigation.verdict == PauseCapabilityVerdict.NO_USABLE_API_FOUND
      val apiStatus = NativeApiCallStatus.UNAVAILABLE
      val opStatus = if (unsupported) OperationStatus.UNSUPPORTED else OperationStatus.FAILED
      val verdict = if (unsupported) EnforcementVerdict.UNSUPPORTED else EnforcementVerdict.FAILED
      val msg =
        if (shizukuSvc == null) {
          "Policy saved (${persistedRecord.desiredSharing.name}), waiting for Shizuku UserService."
        } else {
          "Policy saved (${persistedRecord.desiredSharing.name}), but native Pause Sharing API is unavailable/unauthorized."
        }
      nativeApiStatusByMac[targetMac] = apiStatus
      autoPauseOutcomeByMac[targetMac] = opStatus to msg
      verificationTimestampByMac[targetMac] = nowAtInvoke
      verificationProvenanceByMac[targetMac] = "Native bridge unavailable"
      logger.logInfo("PAUSE_NATIVE", "$actionName caller=$caller opId=$operationId aborted: $msg")
      val updatedPolicyRecord =
        policyMutex.withLock {
          val latest = policyStore.getPolicy(targetMac) ?: persistedRecord
          val nextRec =
            if (unsupported) {
              ClientPolicyStore.recordPendingActionAttempt(
                record = latest,
                attemptMs = nowAtInvoke,
                nextRetryAtMs = null,
                halted = true,
                opId = operationId,
              )
            } else if (latest.pendingNativeAction == null) {
              ClientPolicyStore.queuePendingNativeAction(
                record = latest,
                action = if (pause) "PAUSE" else "RESUME",
                reason = "bridge_unavailable",
                opId = operationId,
                markOfflineResumePending = !pause,
              )
            } else {
              latest.copy(pendingActionOpId = operationId)
            }
          policyStore.upsertPolicy(nextRec)
          nextRec
        }
      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType =
          when {
            unsupported && pause -> "PAUSE_FAILED"
            unsupported && !pause -> "RESUME_FAILED"
            pause -> "PAUSE_PENDING"
            else -> "RESUME_PENDING"
          },
        upstreamMode = state.upstreamMode,
        note = "opId=$operationId caller=$caller $msg",
        timestampMs = nowAtInvoke,
      )

      rebuildClientsStateFromStores(nowAtInvoke)
      val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      _uiState.update { s ->
        s.copy(
          lastOperation = "$actionName ${opStatus.label}",
          lastException = msg,
        )
      }
      return PolicyMutationResult(
        ok = false,
        httpStatus = 503,
        errorCode = "NATIVE_API_UNAVAILABLE",
        errorMessage = msg,
        operationId = operationId,
        clientMac = targetMac,
        policyVersion = updatedPolicyRecord.policyVersion,
        desiredState = updatedPolicyRecord.desiredSharing,
        pauseReasons = updatedPolicyRecord.effectivePauseReasons,
        policySaved = PolicyStageStatus.VERIFIED,
        nativeApiCallStatus = apiStatus,
        observedNativeState = updatedClient?.pauseState ?: PauseObservedState.UNKNOWN,
        connectivityVerified = updatedClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
        enforcementVerdict = verdict,
        latencyMetrics = updatedClient?.latencyMetrics ?: PauseLatencyMetrics(),
        reasonNote = msg,
        nativeVerification = if (unsupported) NativeEnforcementState.UNSUPPORTED.wireName else NativeEnforcementState.UNVERIFIED.wireName,
        verificationTimestampMs = nowAtInvoke,
        client = updatedClient,
        policy = updatedPolicyRecord,
      )
    }

    inFlightMacOps.add(targetMac)
    usageReportRepository?.recordLifecycleEvent(
      mac = targetMac,
      eventType = if (pause) "PAUSE_REQUESTED" else "RESUME_REQUESTED",
      upstreamMode = state.upstreamMode,
      note = "opId=$operationId caller=$caller",
      timestampMs = nowAtInvoke,
    )
    try {
      _uiState.update { s ->
        s.copy(
          clients =
            s.clients.map { c ->
              if (c.associationMac == targetMac) {
                c.copy(
                  desiredSharing = persistedRecord.desiredSharing,
                  policySavedStatus = PolicyStageStatus.VERIFIED,
                  pauseOperationStatus = OperationStatus.REQUESTED,
                  policyRecord = persistedRecord,
                )
              } else c
            }
        )
      }

      val overrideJson =
        state.pauseInvestigation.selectedCandidate?.let { cand ->
          JSONObject()
            .put("owner", cand.owner)
            .put("methodName", cand.methodNameOnly)
            .toString()
        } ?: ""

      val invokeAtMs = System.currentTimeMillis()
      val resultJson =
        withContext(Dispatchers.IO) {
          runCatching { shizukuSvc.invokeNativePauseSharing(targetMac, pause, overrideJson) }
            .getOrElse { t ->
              JSONObject()
                .put("ok", false)
                .put("methodInvoked", "IPC error")
                .put("error", "${t.javaClass.simpleName}: ${t.message}")
                .put("stackTrace", android.util.Log.getStackTraceString(t))
                .toString()
            }
        }
      val returnAtMs = System.currentTimeMillis()

      if (opGen != currentOpGeneration(targetMac)) {
        val currentPol = policyMutex.withLock { policyStore.getPolicy(targetMac) } ?: persistedRecord
        val decision = resolveEffectiveAccessDecision(currentPol)
        val curClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
        logger.logInfo(
          "PAUSE_NATIVE",
          "Superseded completion discarded for mac=$targetMac opId=$operationId gen=$opGen curGen=${currentOpGeneration(targetMac)}",
        )
        return PolicyMutationResult(
          ok = true,
          httpStatus = 202,
          operationId = operationId,
          clientMac = targetMac,
          policyVersion = currentPol.policyVersion,
          desiredState = decision.desiredSharing,
          pauseReasons = decision.pauseReasons,
          policySaved = PolicyStageStatus.VERIFIED,
          nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          observedNativeState = curClient?.pauseState ?: PauseObservedState.UNKNOWN,
          connectivityVerified = curClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
          enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
          reasonNote = "Superseded by newer policy operation v${currentPol.policyVersion}.",
          nativeVerification = NativeEnforcementState.UNVERIFIED.wireName,
          verificationTimestampMs = returnAtMs,
          client = curClient,
          policy = currentPol,
        )
      }

      val resObj = runCatching { JSONObject(resultJson) }.getOrElse { JSONObject() }
      val ok = resObj.optBoolean("ok", false)
      val methodInvoked = resObj.optString("methodInvoked", "none")
      val macPassed = resObj.optString("macPassed", targetMac)
      val returnVal = resObj.optString("returnValue", "")
      val prePaused =
        if (resObj.has("preCallPaused") && !resObj.isNull("preCallPaused")) resObj.optBoolean("preCallPaused")
        else null
      val postPaused =
        if (resObj.has("postCallPaused") && !resObj.isNull("postCallPaused")) resObj.optBoolean("postCallPaused")
        else null
      val err = resObj.optString("error", "").takeIf { it.isNotBlank() && it != "null" }
      val trace = resObj.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }

      logger.logInfo(
        "PAUSE_NATIVE",
        "caller=$caller opId=$operationId $actionName method=$methodInvoked macPassed=$macPassed ok=$ok ret=$returnVal pre=$prePaused post=$postPaused apiMs=${returnAtMs - invokeAtMs} err=${err ?: "none"}",
      )

      if (!ok) {
        val denied = err?.contains("SecurityException", ignoreCase = true) == true
        val unsupported = err?.contains("No callable", ignoreCase = true) == true
        val apiStatus =
          when {
            denied -> NativeApiCallStatus.PERMISSION_DENIED
            unsupported -> NativeApiCallStatus.UNAVAILABLE
            else -> NativeApiCallStatus.CALL_FAILED
          }
        val nextPauseState =
          if (denied) PauseObservedState.PERMISSION_DENIED else PauseObservedState.FAILED
        val nextOpStatus = if (unsupported) OperationStatus.UNSUPPORTED else OperationStatus.FAILED
        val nextVerdict = if (unsupported) EnforcementVerdict.UNSUPPORTED else EnforcementVerdict.FAILED
        val detailMsg = "$actionName via $methodInvoked($macPassed) failed: ${err ?: "unknown error"}"
        nativeApiStatusByMac[targetMac] = apiStatus
        autoPauseOutcomeByMac[targetMac] = nextOpStatus to detailMsg
        verificationTimestampByMac[targetMac] = returnAtMs
        verificationProvenanceByMac[targetMac] = "Native call error ($methodInvoked)"
        val failedPol =
          policyMutex.withLock {
            val latest = policyStore.getPolicy(targetMac) ?: persistedRecord
            val nextRec =
              ClientPolicyStore.recordPendingActionAttempt(
                record = latest,
                attemptMs = returnAtMs,
                nextRetryAtMs = if (denied || unsupported) null else returnAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                halted = denied || unsupported,
                opId = operationId,
              )
            policyStore.upsertPolicy(nextRec)
            nextRec
          }
        usageReportRepository?.recordLifecycleEvent(
          mac = targetMac,
          eventType = if (pause) "PAUSE_FAILED" else "RESUME_FAILED",
          upstreamMode = _uiState.value.upstreamMode,
          note = "opId=$operationId caller=$caller err=${err ?: "unknown"}",
          timestampMs = returnAtMs,
        )
        val metrics =
          PauseLatencyMetrics(
            quotaExhaustedAtMs = quotaExhaustedAtMs ?: latencyMetricsByMac[targetMac]?.quotaExhaustedAtMs,
            pauseApiInvokedAtMs = invokeAtMs,
            pauseApiReturnedAtMs = returnAtMs,
            note = detailMsg,
          )
        latencyMetricsByMac[targetMac] = metrics

        _uiState.update { s ->
          s.copy(
            lastOperation = "$actionName ${nextOpStatus.label}",
            lastException = if (trace != null) "$detailMsg\n$trace" else detailMsg,
            pauseInvestigation =
              s.pauseInvestigation.copy(
                lastInvokeDetail = detailMsg,
                lastInvokeStackTrace = trace,
              ),
          )
        }
        // Clear in-flight state BEFORE publishing the final client snapshot for this failure.
        inFlightMacOps.remove(targetMac)
        rebuildClientsStateFromStores(returnAtMs)
        val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
        return PolicyMutationResult(
          ok = false,
          httpStatus = if (denied) 403 else if (unsupported) 503 else 502,
          errorCode = if (denied) "PERMISSION_DENIED" else if (unsupported) "NATIVE_API_UNAVAILABLE" else "NATIVE_CALL_FAILED",
          errorMessage = detailMsg,
          operationId = operationId,
          clientMac = targetMac,
          policyVersion = failedPol.policyVersion,
          desiredState = failedPol.desiredSharing,
          pauseReasons = failedPol.effectivePauseReasons,
          policySaved = PolicyStageStatus.VERIFIED,
          nativeApiCallStatus = apiStatus,
          nativeMethodInvoked = methodInvoked,
          nativeReturnValue = returnVal,
          nativeError = err,
          observedNativeState = nextPauseState,
          connectivityVerified = updatedClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
          enforcementVerdict = nextVerdict,
          latencyMetrics = metrics,
          reasonNote = detailMsg,
          nativeVerification =
            if (unsupported) NativeEnforcementState.UNSUPPORTED.wireName
            else NativeEnforcementState.CALL_FAILED.wireName,
          verificationTimestampMs = returnAtMs,
          client = updatedClient,
          policy = failedPol,
        )
      }

      nativeApiStatusByMac[targetMac] = NativeApiCallStatus.CALL_SUCCEEDED

      val otherClients =
        _uiState.value.clients
          .filter { it.associationMac != targetMac && it.isCurrentlyAssociated }
          .map { it.associationMac }
          .toSet()

      val outcome =
        verificationMonitor.verifyPauseSharing(
          targetMac = targetMac,
          pause = pause,
          otherPreviouslyAssociatedMacs = otherClients,
        ) {
          pollVerificationSnapshot(shizukuSvc, System.currentTimeMillis())
        }

      // If policy changed or a newer op ran while polling verification window, discard stale completion.
      if (opGen != currentOpGeneration(targetMac)) {
        val currentPol = policyMutex.withLock { policyStore.getPolicy(targetMac) } ?: persistedRecord
        val curClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
        return PolicyMutationResult(
          ok = true,
          httpStatus = 202,
          operationId = operationId,
          clientMac = targetMac,
          policyVersion = currentPol.policyVersion,
          desiredState = currentPol.desiredSharing,
          pauseReasons = currentPol.effectivePauseReasons,
          policySaved = PolicyStageStatus.VERIFIED,
          nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
          observedNativeState = curClient?.pauseState ?: PauseObservedState.UNKNOWN,
          connectivityVerified = curClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
          enforcementVerdict = EnforcementVerdict.APPLIED_UNVERIFIED,
          reasonNote = "Superseded by newer policy operation v${currentPol.policyVersion}.",
          nativeVerification = NativeEnforcementState.UNVERIFIED.wireName,
          verificationTimestampMs = outcome.observedAtMs,
          client = curClient,
          policy = currentPol,
        )
      }

      // Update durable pending native action accurately from observed verification outcome
      val isOnlineReleaseUnverified =
        !pause &&
          outcome.operationStatus != OperationStatus.VERIFIED &&
          outcome.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED &&
          outcome.wifiStayedConnected &&
          outcome.platformConfirmedPaused != true

      val finalPersistedRecord =
        policyMutex.withLock {
          val latest = policyStore.getPolicy(targetMac) ?: persistedRecord
          if (latest.policyVersion == persistedRecord.policyVersion) {
            val confirmed = outcome.operationStatus == OperationStatus.VERIFIED
            val updated =
              when {
                confirmed ->
                  ClientPolicyStore.clearPendingNativeAction(
                    record = latest,
                    confirmedAction = if (pause) "PAUSE" else "RESUME",
                    attemptMs = outcome.observedAtMs,
                    opId = operationId,
                  )
                isOnlineReleaseUnverified ->
                  // Online + successful invocation + unknown readback after bounded checks:
                  // stop write intent/offline/retry metadata, retain durable unverified outcome evidence.
                  ClientPolicyStore.markOnlineResumeAppliedUnverified(
                    record = latest,
                    attemptMs = outcome.observedAtMs,
                    opId = operationId,
                  )
                !pause && !outcome.wifiStayedConnected ->
                  ClientPolicyStore.markOfflineResumeOutcome(
                    record = latest,
                    confirmedActive = false,
                    attemptMs = outcome.observedAtMs,
                  )
                !pause && outcome.platformConfirmedPaused == true ->
                  ClientPolicyStore.recordPendingActionAttempt(
                    record = latest,
                    attemptMs = outcome.observedAtMs,
                    nextRetryAtMs = null,
                    halted = true,
                    opId = operationId,
                    deliveryState = PendingActionDeliveryState.FAILED,
                  ).copy(
                    lastReleaseOutcome = ReleaseOutcomeCode.STILL_PAUSED,
                    lastReleaseOutcomeAtMs = outcome.observedAtMs,
                    lastReleaseOpId = operationId,
                    lastReleasePolicyVersion = latest.policyVersion,
                  )
                !pause ->
                  ClientPolicyStore.markOfflineResumeOutcome(
                    record = latest,
                    confirmedActive = false,
                    attemptMs = outcome.observedAtMs,
                  )
                else ->
                  ClientPolicyStore.recordPendingActionAttempt(
                    record = latest,
                    attemptMs = outcome.observedAtMs,
                    nextRetryAtMs = outcome.observedAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                    halted = false,
                    opId = operationId,
                  )
              }
            policyStore.upsertPolicy(updated)
            updated
          } else {
            latest
          }
        }

      val metrics =
        PauseLatencyMetrics(
          quotaExhaustedAtMs = quotaExhaustedAtMs ?: latencyMetricsByMac[targetMac]?.quotaExhaustedAtMs,
          pauseApiInvokedAtMs = invokeAtMs,
          pauseApiReturnedAtMs = returnAtMs,
          nativePausedObservedAtMs =
            outcome.nativePausedObservedAtMs
              ?: if (pause && postPaused == true) returnAtMs else null,
          trafficStallObservedAtMs = outcome.trafficStallObservedAtMs,
          note = outcome.summary,
        )
      latencyMetricsByMac[targetMac] = metrics
      verificationTimestampByMac[targetMac] = outcome.observedAtMs
      verificationProvenanceByMac[targetMac] =
        "$methodInvoked (${outcome.connectivityStatus.wireName})"

      val finalEventType =
        when {
          outcome.operationStatus == OperationStatus.VERIFIED && pause -> "PAUSE_CONFIRMED"
          outcome.operationStatus == OperationStatus.VERIFIED && !pause -> "RESUME_CONFIRMED"
          isOnlineReleaseUnverified -> "RESUME_APPLIED_UNVERIFIED"
          outcome.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED && pause -> "PAUSE_PENDING"
          outcome.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED && !pause -> "RESUME_PENDING"
          pause -> "PAUSE_FAILED"
          else -> "RESUME_FAILED"
        }
      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType = finalEventType,
        upstreamMode = _uiState.value.upstreamMode,
        note = "opId=$operationId caller=$caller postCall=$postPaused finalSample=${outcome.platformConfirmedPaused} verdict=${outcome.enforcementVerdict.wireName}",
        timestampMs = outcome.observedAtMs,
      )

      logger.logInfo(
        "PAUSE_VERIFY",
        "caller=$caller opId=$operationId action=$actionName mac=$targetMac wifi=${outcome.wifiStayedConnected} " +
          "postCall=$postPaused finalSample=${outcome.platformConfirmedPaused} samples=${outcome.samples.size} " +
          "connectivity=${outcome.connectivityStatus.wireName} verdict=${outcome.enforcementVerdict.wireName} " +
          "final=${outcome.finalState.wireName} nativeDelayMs=${metrics.nativePauseDelayMs ?: -1}",
      )

      val invokeSummary =
        if (isOnlineReleaseUnverified) {
          "Allowed by policy — $methodInvoked($macPassed) returned ok; native pause bit unavailable after bounded checks."
        } else {
          "$actionName via $methodInvoked($macPassed) ret=$returnVal [pre=$prePaused postCall=$postPaused finalSample=${outcome.platformConfirmedPaused}] -> ${outcome.summary}"
        }
      if (outcome.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED && pause) {
        pendingPauseDeadlineByMac[targetMac] = true to (System.currentTimeMillis() + PAUSE_VERIFY_TIMEOUT_MS)
      } else {
        pendingPauseDeadlineByMac.remove(targetMac)
      }
      autoPauseOutcomeByMac[targetMac] = outcome.operationStatus to invokeSummary

      _uiState.update { s ->
        s.copy(
          lastOperation =
            if (isOnlineReleaseUnverified) "Allowed by policy (native state unavailable)"
            else "$actionName -> ${outcome.enforcementVerdict.label}",
          lastException =
            if (outcome.enforcementVerdict == EnforcementVerdict.NOT_ENFORCED || outcome.operationStatus == OperationStatus.FAILED) {
              invokeSummary
            } else {
              null
            },
          pauseInvestigation =
            s.pauseInvestigation.copy(
              lastInvokeDetail = invokeSummary,
              lastInvokeStackTrace = null,
            ),
          lastPolicySummary =
            LastPolicyVerificationSummary(
              action = actionName,
              targetMac = targetMac,
              policySaved = PolicyStageStatus.VERIFIED,
              policyApplied = PolicyStageStatus.VERIFIED,
              enforcementStatus =
                when (outcome.operationStatus) {
                  OperationStatus.VERIFIED -> ObservedAccess.ALLOWED
                  OperationStatus.APPLIED -> ObservedAccess.CALL_SUCCEEDED_ENFORCEMENT_UNVERIFIED
                  else -> ObservedAccess.NOT_ENFORCED
                },
              operationStatus = outcome.operationStatus,
              enforcementVerdict = outcome.enforcementVerdict,
              latencyMs = metrics.nativePauseDelayMs ?: metrics.apiCallLatencyMs,
              forceDisconnectDetail = "N/A (Pause Sharing preserves Wi-Fi association)",
              unrelatedClientsIntact = outcome.unrelatedClientIntact,
              hotspotContinuedRunning = outcome.hotspotContinuedRunning,
              detail = invokeSummary,
            ),
        )
      }

      // Avoid nested refreshSnapshotOnly() while holding perMacMutex(targetMac)
      if (outcome.platformConfirmedPaused != null) {
        lastObservedPausedByMac[targetMac] = outcome.platformConfirmedPaused
      } else {
        lastObservedPausedByMac.remove(targetMac)
      }
      // Clear in-flight state BEFORE rebuilding the final client snapshot so UI/REST see operation_in_flight=false.
      inFlightMacOps.remove(targetMac)
      rebuildClientsStateFromStores(
        nowMs = outcome.observedAtMs,
        observedPausedOverrideByMac = lastObservedPausedByMac.toMap(),
      )
      val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }

      val isVerified = outcome.operationStatus == OperationStatus.VERIFIED
      val isAppliedUnverified = outcome.enforcementVerdict == EnforcementVerdict.APPLIED_UNVERIFIED
      val isContradiction = outcome.enforcementVerdict == EnforcementVerdict.NOT_ENFORCED
      val httpStatus =
        when {
          isVerified -> 200
          isAppliedUnverified -> 202
          isContradiction -> 409
          else -> 502
        }
      val overallOk = isVerified || isAppliedUnverified
      // Never advertise a fictitious retry timestamp for observation-only completed online writes.
      val nextRetryMs: Long? = null
      val nativeVerifWire =
        when {
          outcome.finalState == PauseObservedState.PAUSED_VERIFIED -> NativeEnforcementState.CONFIRMED_PAUSED.wireName
          outcome.finalState == PauseObservedState.SHARING_ACTIVE -> NativeEnforcementState.CONFIRMED_ACTIVE.wireName
          isContradiction -> outcome.finalState.wireName
          else -> NativeEnforcementState.UNVERIFIED.wireName
        }

      return PolicyMutationResult(
        ok = overallOk,
        httpStatus = httpStatus,
        errorCode =
          when {
            overallOk -> null
            isContradiction -> "ENFORCEMENT_CONTRADICTION"
            else -> "ENFORCEMENT_FAILED"
          },
        errorMessage = if (overallOk) null else invokeSummary,
        operationId = operationId,
        clientMac = targetMac,
        policyVersion = finalPersistedRecord.policyVersion,
        desiredState = finalPersistedRecord.desiredSharing,
        pauseReasons = finalPersistedRecord.effectivePauseReasons,
        policySaved = PolicyStageStatus.VERIFIED,
        nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
        nativeMethodInvoked = methodInvoked,
        nativeReturnValue = returnVal,
        observedNativeState = outcome.finalState,
        connectivityVerified = outcome.connectivityStatus,
        enforcementVerdict = outcome.enforcementVerdict,
        latencyMetrics = metrics,
        nextRetryAtMs = nextRetryMs,
        reasonNote = outcome.summary,
        nativeVerification = nativeVerifWire,
        verificationTimestampMs = outcome.observedAtMs,
        client = updatedClient,
        policy = finalPersistedRecord,
      )
    } finally {
      inFlightMacOps.remove(targetMac)
    }
  }

  // -------------------------------------------------------------------------
  // UI Actions & Server / Security Controls
  // -------------------------------------------------------------------------

  fun requestShizukuAuthorization() {
    shizukuBridge.requestShizukuPermission()
  }

  fun refreshNow() {
    scope.launch {
      restServerRef?.refreshNetworkSnapshot()
      shizukuBridge.refreshShizukuAvailability()
      runFullProbeAndSnapshot()
    }
  }

  fun setClientLabel(mac: String, label: String) {
    scope.launch {
      renameClientByMac(mac = mac, customName = label, caller = "UI")
    }
  }

  fun configureClientPolicy(mac: String, timeLimitMinutes: Int?, dataQuotaMb: Long?) {
    scope.launch {
      putClientPolicyByMac(
        mac = mac,
        quotaMb = dataQuotaMb,
        timeMinutes = timeLimitMinutes,
        enabled = true,
        caller = "UI",
        enabledExplicitlySet = false,
      )
    }
  }

  fun renewClientCredits(mac: String, addMinutes: Int?, addQuotaMb: Long?) {
    scope.launch {
      grantClientCreditsByMac(
        mac = mac,
        addDataMb = addQuotaMb,
        addTimeMinutes = addMinutes,
        caller = "UI",
      )
    }
  }

  fun resetClientUsageBaseline(mac: String) {
    scope.launch {
      resetClientUsageBaselineByMac(mac = mac, caller = "UI")
    }
  }

  fun clearClientPolicyLimits(mac: String) {
    scope.launch {
      resetClientPolicyByMac(mac = mac, caller = "UI")
    }
  }

  fun allowClientReconnect(mac: String) {
    scope.launch {
      allowOfflineReconnect(mac = mac, caller = "UI")
    }
  }

  fun saveClientScheduleWindows(mac: String, windows: List<ScheduleWindow>) {
    scope.launch {
      putClientSchedules(mac = mac, windows = windows, caller = "UI")
    }
  }

  fun deleteClientScheduleWindows(mac: String) {
    scope.launch {
      deleteClientSchedules(mac = mac, caller = "UI")
    }
  }

  fun overrideClientScheduleTemporary(mac: String, overrideMinutes: Int?, reason: String? = "Temporary UI override") {
    scope.launch {
      overrideClientSchedule(mac = mac, overrideMinutes = overrideMinutes, reason = reason, caller = "UI")
    }
  }

  fun refreshSchedulePermissionState() {
    scope.launch {
      evaluateSchedulesAndCatchUp("permission_refresh")
    }
  }

  fun setMasterPassword(password: String): Result<Unit> {
    val res = masterPasswordManager.setPassword(password)
    if (res.isSuccess) {
      logger.logInfo("REST_AUTH", "Configured/updated master password for browser login.")
      refreshMasterPasswordUiState()
    }
    return res
  }

  fun clearMasterPassword() {
    masterPasswordManager.clearPassword()
    logger.logInfo("REST_AUTH", "Cleared master password; browser pairing-only mode active.")
    refreshMasterPasswordUiState()
  }

  private fun refreshMasterPasswordUiState() {
    val st = masterPasswordManager.getStatus()
    _uiState.update { s ->
      s.copy(
        restServer = s.restServer.copy(
          masterPasswordConfigured = st.configured,
          masterPasswordLockoutActive = st.lockoutActive,
          masterPasswordRetryAfterSeconds = st.retryAfterSeconds,
        )
      )
    }
  }

  fun exportClientUsageCsv(report: ClientUsageReport): String =
    usageReportRepository?.exportClientReportCsv(report) ?: ""

  fun exportClientUsageJson(report: ClientUsageReport): String =
    usageReportRepository?.exportClientReportJson(report) ?: "{}"

  fun requestPauseClient(client: TestClient) {
    _uiState.update { it.copy(pendingConfirmation = PendingConfirmation.PauseClient(client)) }
  }

  fun requestResumeClient(client: TestClient) {
    _uiState.update { it.copy(pendingConfirmation = PendingConfirmation.ResumeClient(client)) }
  }

  fun requestTestNativeClientLimit(client: TestClient, limitType: String, rawValue: Long) {
    _uiState.update {
      it.copy(
        pendingConfirmation = PendingConfirmation.TestNativeClientLimit(client, limitType, rawValue)
      )
    }
  }

  fun requestTestGlobalQuota(rawLimitValue: Long) {
    scope.launch {
      val currentRaw = _uiState.value.globalQuota.dailyDataLimitRaw
      if (currentRaw != null) {
        backupStore.saveOriginalGlobalQuotaIfAbsent(currentRaw)
      }
      _uiState.update {
        it.copy(pendingConfirmation = PendingConfirmation.TestGlobalQuota(rawLimitValue))
      }
    }
  }

  fun requestRestoreGlobalQuota() {
    scope.launch {
      val backupRaw =
        backupStore.getOriginalGlobalQuotaRaw() ?: _uiState.value.globalQuota.originalBackupLimitRaw
      if (backupRaw == null) {
        _uiState.update {
          it.copy(
            lastOperation = "Global quota restore unavailable",
            lastException = "No original daily data limit backup has been recorded yet.",
          )
        }
        return@launch
      }
      _uiState.update {
        it.copy(pendingConfirmation = PendingConfirmation.RestoreGlobalQuota(backupRaw))
      }
    }
  }

  fun startRestServer() {
    scope.launch {
      val srv = _uiState.value.restServer
      serverPrefs.saveServerConfig(
        port = srv.port,
        bindMode = srv.bindMode,
        selectedInterfaceName = srv.selectedInterfaceName,
        allowedCorsOrigins = srv.allowedCorsOrigins,
        customBindIp = srv.customBindIp,
        selectedInterfaceAddresses = srv.selectedInterfaceAddresses,
      )
      onRequestStartForegroundServer(
        srv.port,
        srv.bindMode,
        srv.selectedInterfaceName,
        srv.customBindIp,
        srv.selectedInterfaceAddresses,
      )
    }
  }

  fun stopRestServer() {
    scope.launch { onRequestStopForegroundServer() }
  }

  fun restartRestServer() {
    scope.launch {
      onRequestStopForegroundServer()
      val srv = _uiState.value.restServer
      serverPrefs.saveServerConfig(
        port = srv.port,
        bindMode = srv.bindMode,
        selectedInterfaceName = srv.selectedInterfaceName,
        allowedCorsOrigins = srv.allowedCorsOrigins,
        customBindIp = srv.customBindIp,
        selectedInterfaceAddresses = srv.selectedInterfaceAddresses,
      )
      onRequestStartForegroundServer(
        srv.port,
        srv.bindMode,
        srv.selectedInterfaceName,
        srv.customBindIp,
        srv.selectedInterfaceAddresses,
      )
    }
  }

  fun updateServerConfig(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>? = null,
    customBindIp: String? = null,
    selectedInterfaceAddresses: List<String>? = null,
  ) {
    val cleanPort = port.coerceIn(1024, 65535)
    val cleanCustomIp = customBindIp?.trim()?.takeIf { it.isNotEmpty() }
    scope.launch {
      val cleanOrigins = allowedCorsOrigins ?: _uiState.value.restServer.allowedCorsOrigins
      val cleanAddrs = selectedInterfaceAddresses ?: _uiState.value.restServer.selectedInterfaceAddresses
      serverPrefs.saveServerConfig(
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        allowedCorsOrigins = cleanOrigins,
        customBindIp = cleanCustomIp,
        selectedInterfaceAddresses = cleanAddrs,
      )
      restServerRef?.updateConfigPreview(
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        allowedCorsOrigins = cleanOrigins,
        customBindIp = cleanCustomIp,
        selectedInterfaceAddresses = cleanAddrs,
      )
      restServerRef?.refreshNetworkSnapshot()
      logger.logInfo(
        "REST_CONFIG",
        "Saved config port=$cleanPort mode=${bindMode.name} iface=${selectedInterfaceName ?: "auto"} selectedAddrs=${cleanAddrs.size} customIp=${cleanCustomIp ?: "-"} corsOrigins=${cleanOrigins.size}",
      )
    }
  }

  fun markNotificationPermissionMissing(missing: Boolean) {
    restServerRef?.updateForegroundFlag(
      active = _uiState.value.restServer.foregroundServiceActive,
      missingNotifPerm = missing,
    )
  }

  fun rotateBearerToken() {
    scope.launch {
      val meta = tokenManager.rotateToken()
      restServerRef?.updateTokenMetadata(meta)
      logger.logInfo("REST_TOKEN", "Rotated API Bearer token sha256Prefix=${meta.sha256Prefix}")
    }
  }

  fun revokeBearerToken() {
    scope.launch {
      val meta = tokenManager.revokeToken()
      restServerRef?.updateTokenMetadata(meta)
      logger.logInfo("REST_TOKEN", "Revoked active API Bearer token")
    }
  }

  suspend fun getActiveBearerTokenForCopy(): String? = tokenManager.getActiveTokenOrNull()

  fun approveBrowserPairing(pairId: String) {
    scope.launch {
      val approved = browserSessionManager.approvePairing(pairId)
      if (approved != null) {
        logger.logInfo("REST_PAIR", "Approved browser pairing pairId=$pairId label=${approved.browserLabel} ip=${approved.remoteIp}")
      }
    }
  }

  fun denyBrowserPairing(pairId: String) {
    scope.launch {
      if (browserSessionManager.denyPairing(pairId)) {
        logger.logInfo("REST_PAIR", "Denied browser pairing pairId=$pairId")
      }
    }
  }

  fun revokeBrowserSession(sessionId: String) {
    scope.launch {
      if (browserSessionManager.revokeSession(sessionId)) {
        logger.logInfo("REST_PAIR", "Revoked browser session sessionId=$sessionId")
      }
    }
  }

  fun revokeAllBrowserSessions() {
    scope.launch {
      val count = browserSessionManager.revokeAllSessions()
      logger.logInfo("REST_PAIR", "Revoked all browser sessions/pairings (count=$count)")
    }
  }

  fun updateDefaultSettings(quotaMb: Long?, timeMinutes: Int?) {
    scope.launch {
      serverPrefs.saveDefaultPolicySettings(quotaMb, timeMinutes)
      val next = DefaultPolicySettings(quotaMb?.takeIf { it > 0L }, timeMinutes?.takeIf { it > 0 })
      _uiState.update { it.copy(defaultSettings = next, lastOperation = "Saved default client policy") }
      logger.logInfo("SETTINGS", "Updated default quotaMb=${next.defaultQuotaMb ?: "none"} timeMin=${next.defaultTimeMinutes ?: "none"}")
    }
  }

  fun refreshGlobalQuotaNow() {
    scope.launch {
      val svc = activePrivilegedService() ?: return@launch
      val raw =
        withContext(Dispatchers.IO) {
          runCatching { svc.probeGlobalHotspotQuota("READ", 0L) }
            .getOrElse { t -> JSONObject().put("ok", false).put("error", t.message).toString() }
        }
      val parsed = HotspotJsonParser.parseGlobalQuotaJson(runCatching { JSONObject(raw) }.getOrNull())
      val origRaw = backupStore.getOriginalGlobalQuotaRaw()
      if (origRaw == null && parsed.dailyDataLimitRaw != null) {
        backupStore.saveOriginalGlobalQuotaIfAbsent(parsed.dailyDataLimitRaw)
      }
      val effectiveOrig = backupStore.getOriginalGlobalQuotaRaw()
      _uiState.update { s ->
        s.copy(
          globalQuota = parsed.copy(
            originalBackupLimitRaw = effectiveOrig,
            lastProbeDetail = s.globalQuota.lastProbeDetail,
          ),
          lastOperation = "Refreshed Scope C global hotspot quota",
        )
      }
    }
  }

  fun selectPauseCandidate(candidate: PauseMethodCandidate?) {
    _uiState.update { state ->
      state.copy(
        pauseInvestigation =
          state.pauseInvestigation.copy(
            selectedCandidate =
              if (state.pauseInvestigation.selectedCandidate?.signature == candidate?.signature) null
              else candidate
          )
      )
    }
  }

  fun inspectNativePauseNow() {
    scope.launch {
      val svc = activePrivilegedService()
      if (svc != null) inspectNativePauseCapabilitiesInternal(svc)
    }
  }

  fun capturePauseBaseline() = capturePauseSnapshotInternal(isAfter = false)

  fun capturePauseAfterAndDiff() = capturePauseSnapshotInternal(isAfter = true)

  fun requestRestoreOriginalConfig() {
    _uiState.update { it.copy(pendingConfirmation = PendingConfirmation.RestoreOriginalConfig) }
  }

  fun dismissConfirmation() {
    _uiState.update { it.copy(pendingConfirmation = null) }
  }

  fun confirmPendingAction() {
    val pending = _uiState.value.pendingConfirmation ?: return
    _uiState.update { it.copy(pendingConfirmation = null) }
    when (pending) {
      is PendingConfirmation.PauseClient ->
        scope.launch {
          pauseClientByMac(pending.client.associationMac, caller = "UI", reason = "manual_pause")
        }
      is PendingConfirmation.ResumeClient ->
        scope.launch {
          resumeClientByMac(pending.client.associationMac, caller = "UI", reason = "manual_resume")
        }
      is PendingConfirmation.TestNativeClientLimit ->
        executeProbeNativeClientLimit(pending.client, pending.limitType, pending.rawValue)
      is PendingConfirmation.TestGlobalQuota ->
        executeProbeGlobalQuota(pending.rawLimitValue, isRestore = false)
      is PendingConfirmation.RestoreGlobalQuota ->
        executeProbeGlobalQuota(pending.originalRawValue, isRestore = true)
      is PendingConfirmation.RestoreOriginalConfig -> executeRestoreOriginalConfig()
    }
  }

  fun buildDiagnosticReport(): String {
    val state = _uiState.value
    return logger.buildExportReport(
      env = state.environment,
      shizukuDiag = state.shizukuDiagnostics,
      capabilities = state.capabilities,
      inventory = state.apiInventory,
      recommendation = state.phaseGateRecommendation,
      lastPolicySummary = state.lastPolicySummary,
      pauseInvestigation = state.pauseInvestigation,
      globalQuota = state.globalQuota,
      lastNativeLimitProbeDetail = state.lastNativeLimitProbeDetail,
      restServer = state.restServer,
      clients = state.clients,
    )
  }

  // -------------------------------------------------------------------------
  // Polling, Snapshot Reconciliation, Latency & Counter-Reset Tracking
  // -------------------------------------------------------------------------

  private fun startLivePolling() {
    pollingJob?.cancel()
    pollingJob =
      scope.launch {
        while (isActive) {
          delay(2_000L)
          restServerRef?.refreshNetworkSnapshot()
          refreshSnapshotOnly()
        }
      }
  }

  suspend fun runFullProbeAndSnapshot() {
    val shizukuSvc = activePrivilegedService()
    val diag = shizukuBridge.diagnostics.value
    val shizukuStatus = shizukuBridge.status.value

    if (shizukuSvc == null) {
      val localEnv =
        DeviceEnvironment(
          appUid = android.os.Process.myUid(),
          executionUid = android.os.Process.myUid(),
          executionPackage = appContext.packageName,
          executionPid = android.os.Process.myPid(),
        )
      val gate = computePhaseGateRecommendation(emptyList(), shizukuStatus, diag, _uiState.value.pauseInvestigation)
      val waitCapabilities =
        defaultUnknownCapabilities().map {
          it.copy(
            detail =
              when {
                !diag.providerRegistered ->
                  "ShizukuProvider missing in manifest; cannot connect to Shizuku."
                !diag.binderAlive ->
                  "Shizuku binder unavailable (pingBinder=false). Protected SoftAP probe skipped on app UID."
                !diag.permissionGranted ->
                  "Shizuku permission required. Protected SoftAP probe skipped on app UID."
                diag.userServiceState == UserServiceState.BINDING ->
                  "Binding Shizuku UserService... Protected SoftAP probe will run inside UserService."
                else ->
                  "UserService not bound (${diag.userServiceError ?: diag.userServiceState.label}). Protected SoftAP probe not executed on app UID."
              }
          )
        }
      _uiState.update { state ->
        state.copy(
          isProbing = diag.userServiceState == UserServiceState.BINDING,
          environment = localEnv,
          capabilities = waitCapabilities,
          apiInventory = emptyList(),
          hotspotState = HotspotRuntimeState.UNKNOWN,
          softApConfig = SoftApConfigSummary(),
          lastOperation = "Protected SoftAP calls gated on Shizuku UserService (${diag.userServiceState.label})",
          lastException = diag.userServiceError,
          phaseGateRecommendation = gate,
        )
      }
      return
    }

    _uiState.update { it.copy(isProbing = true) }

    val identityJson =
      withContext(Dispatchers.IO) {
        runCatching { shizukuSvc.getExecutionIdentity() }
          .getOrElse { t ->
            JSONObject()
              .put("ok", false)
              .put("error", "getExecutionIdentity IPC failed: ${t.javaClass.name}: ${t.message}")
              .put("stackTrace", android.util.Log.getStackTraceString(t))
              .toString()
          }
      }
    val idObj = runCatching { JSONObject(identityJson) }.getOrElse { JSONObject() }
    val identityOk = idObj.optBoolean("ok", false)
    if (!identityOk) {
      val idErr = idObj.optString("error", "getExecutionIdentity returned failure")
      val idTrace = idObj.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }
      val fullErr = if (idTrace != null) "$idErr\n$idTrace" else idErr
      shizukuBridge.markUserServiceFailure(idErr)
      logger.logInfo("SHIZUKU_ERR", "UserService identity check failed: $idErr")
      _uiState.update { state ->
        state.copy(
          isProbing = false,
          lastOperation = "UserService identity check failed",
          lastException = fullErr,
          phaseGateRecommendation =
            computePhaseGateRecommendation(
              emptyList(),
              shizukuBridge.status.value,
              shizukuBridge.diagnostics.value,
              state.pauseInvestigation,
            ),
        )
      }
      return
    }

    val verifiedUid = idObj.optInt("uid", -1).takeIf { it >= 0 }
    val verifiedPid = idObj.optInt("pid", -1).takeIf { it >= 0 }
    val rawPkg = idObj.optString("rawContextPackage", "unknown")
    val attrPkg = idObj.optString("attributionPackage", "unknown")
    val attrUid = if (idObj.isNull("attributionUid")) null else idObj.optInt("attributionUid")
    val wmOpPkg = idObj.optString("wifiManagerOpPackage", "unknown")
    val resNote = idObj.optString("resolutionNote", "")
    shizukuBridge.updateUserServiceIdentity(
      uid = verifiedUid,
      pid = verifiedPid,
      rawContextPackage = rawPkg,
      attributionPackage = attrPkg,
      attributionUid = attrUid,
      resolutionNote = "$resNote (wmOp=$wmOpPkg)",
    )

    val rawJson =
      withContext(Dispatchers.IO) {
        runCatching { shizukuSvc.probeEnvironmentAndCapabilities() }
          .getOrElse { t ->
            JSONObject()
              .put("ok", false)
              .put("error", "Remote UserService IPC failed: ${t.javaClass.name}: ${t.message}")
              .put("stackTrace", android.util.Log.getStackTraceString(t))
              .toString()
          }
      }

    val rawRoot = runCatching { JSONObject(rawJson) }.getOrElse { JSONObject() }
    if (rawRoot.has("ok") && !rawRoot.optBoolean("ok", true)) {
      val err = rawRoot.optString("error", "Unknown UserService probe error")
      val trace = rawRoot.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }
      val fullErr = if (trace != null) "$err\n$trace" else err
      shizukuBridge.recordRemoteProbeError(err, identityVerified = true)
      logger.logInfo("SHIZUKU_ERR", "SoftAP probe error inside bound UserService (uid=$verifiedUid): $err")
      _uiState.update { state ->
        state.copy(
          isProbing = false,
          environment =
            state.environment.copy(
              appUid = android.os.Process.myUid(),
              executionUid = verifiedUid ?: state.environment.executionUid,
              executionPackage = attrPkg,
              executionPid = verifiedPid ?: state.environment.executionPid,
            ),
          lastOperation = "UserService BOUND (uid=${verifiedUid ?: "?"}), probe threw exception",
          lastException = fullErr,
          phaseGateRecommendation =
            computePhaseGateRecommendation(
              emptyList(),
              shizukuBridge.status.value,
              shizukuBridge.diagnostics.value,
              state.pauseInvestigation,
            ),
        )
      }
      return
    }

    val parsed = HotspotJsonParser.parseProbeResponse(rawJson)
    val backup = backupStore.getBackup()
    val configSummary =
      parsed.configSummary.copy(
        hasBackup = backup != null,
        backupTimestampMs = backup?.savedAtMs,
      )
    if (backup == null && parsed.configSummary.ssidRedacted != "Unavailable") {
      withContext(Dispatchers.IO) {
        val exported = runCatching { shizukuSvc.exportRawSoftApConfigBackup() }.getOrNull()
        val expObj = exported?.let { runCatching { JSONObject(it) }.getOrNull() }
        if (expObj?.optBoolean("ok", false) == true) {
          backupStore.saveBackupIfAbsent(exported, expObj.optString("configHash", "unknown"))
        }
      }
    }
    parsed.globalQuota.dailyDataLimitRaw?.let { origLimit ->
      backupStore.saveOriginalGlobalQuotaIfAbsent(origLimit)
    }
    val origQuotaBackup = backupStore.getOriginalGlobalQuotaRaw()

    logger.logEnv(parsed.environment)
    parsed.capabilities.forEach { cap ->
      logger.logCapability(cap.name, cap.status, cap.exceptionSummary)
    }

    _uiState.update { state ->
      val gate =
        computePhaseGateRecommendation(
          parsed.capabilities,
          shizukuBridge.status.value,
          shizukuBridge.diagnostics.value,
          state.pauseInvestigation,
        )
      state.copy(
        isProbing = false,
        environment = parsed.environment,
        capabilities = parsed.capabilities,
        apiInventory = parsed.inventory,
        hotspotState = parsed.hotspotState,
        upstreamMode = parsed.upstreamMode,
        softApConfig = configSummary,
        globalQuota = parsed.globalQuota.copy(
          originalBackupLimitRaw = origQuotaBackup,
          lastProbeDetail = state.globalQuota.lastProbeDetail,
        ),
        lastOperation =
          "Probe completed via Shizuku UserService (uid=${parsed.environment.executionUid}, pkg=${parsed.environment.executionPackage})",
        lastException =
          parsed.capabilities.firstNotNullOfOrNull { cap ->
            cap.stackTrace?.let { "${cap.exceptionSummary ?: cap.apiSurface}\n$it" }
              ?: cap.exceptionSummary
          },
        phaseGateRecommendation = gate,
      )
    }
    inspectNativePauseCapabilitiesInternal(shizukuSvc)
    refreshSnapshotOnly()
  }

  suspend fun refreshSnapshotOnly() {
    val shizukuSvc = activePrivilegedService() ?: return
    val rawSnapshot =
      withContext(Dispatchers.IO) {
        runCatching { shizukuSvc.getHotspotSnapshot() }
          .getOrElse { t ->
            JSONObject()
              .put("ok", false)
              .put("error", "Snapshot IPC failed: ${t.javaClass.name}: ${t.message}")
              .put("stackTrace", android.util.Log.getStackTraceString(t))
              .toString()
          }
      }
    val snapRoot = runCatching { JSONObject(rawSnapshot) }.getOrElse { JSONObject() }
    if (snapRoot.has("ok") && !snapRoot.optBoolean("ok", true)) {
      val err = snapRoot.optString("error", "Snapshot error")
      val trace = snapRoot.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }
      val identityKnown = shizukuBridge.diagnostics.value.userServiceUid != null
      shizukuBridge.recordRemoteProbeError(err, identityVerified = identityKnown)
      _uiState.update { it.copy(lastException = if (trace != null) "$err\n$trace" else err) }
      return
    }

    val labels = backupStore.getClientLabels()
    val backup = backupStore.getBackup()
    val snapshot = HotspotJsonParser.parseSnapshotJson(rawSnapshot)
    snapshot.globalQuota.dailyDataLimitRaw?.let { origLimit ->
      backupStore.saveOriginalGlobalQuotaIfAbsent(origLimit)
    }
    val origQuotaBackup = backupStore.getOriginalGlobalQuotaRaw()
    val previousState = _uiState.value
    val nowMs = System.currentTimeMillis()
    val currentLiveMacs = snapshot.liveClients.map { it.mac.lowercase(Locale.US) }.toSet()
    val allSchedules = scheduleStore.getAllSchedules()
    val (schedulePrecision, _) = accessScheduleManager.scheduleNextGlobalTransition(allSchedules, nowMs)
    val exactGranted = accessScheduleManager.canScheduleExactAlarms()

    // Update monotonic per-client byte counters, apply default limits to new clients if set, and evaluate expirations & schedules
    val defaultCfg = previousState.defaultSettings
    if (lastLoggedHotspotState == HotspotRuntimeState.STOPPED && snapshot.hotspotState == HotspotRuntimeState.RUNNING) {
      epochSeq += 1
      activeUsageEpochId = "epoch_$epochSeq"
      currentEpochWasRestarted = true
    }
    val currentEpochId = activeUsageEpochId
    val currentEpochRestarted = currentEpochWasRestarted

    val scheduleTransitionsLogged = mutableListOf<Triple<String, Boolean, String>>()

    val storedPolicies =
      policyMutex.withLock {
        val currentMap = policyStore.getAllPolicies().toMutableMap()
        if (lastLoggedHotspotState == HotspotRuntimeState.STOPPED && snapshot.hotspotState == HotspotRuntimeState.RUNNING) {
          reconcileRetryByMac.clear()
        }
        val newlyJoined = currentLiveMacs - lastLoggedClientMacs
        newlyJoined.forEach { reconcileRetryByMac.remove(it) }

        val liveByMac = snapshot.liveClients.associateBy { it.mac.lowercase(Locale.US) }
        var policiesDirty = false

        liveByMac.forEach { (mac, liveRec) ->
          var existing = currentMap[mac]
          if (existing == null) {
            if (defaultCfg.defaultQuotaMb != null || defaultCfg.defaultTimeMinutes != null) {
              existing =
                ClientPolicyStore.applyPutPolicy(
                  existing = null,
                  mac = mac,
                  label = labels[mac] ?: liveRec.detectedName ?: defaultLabel(mac),
                  quotaMb = defaultCfg.defaultQuotaMb,
                  timeMinutes = defaultCfg.defaultTimeMinutes,
                  enabled = true,
                  currentTotalBytes = liveRec.totalBytes,
                  reason = "default_policy",
                  nowMs = nowMs,
                ).let { applied ->
                  val detected = liveRec.detectedName?.trim()?.takeIf { it.isNotEmpty() }
                  if (detected != null) applied.copy(detectedName = detected) else applied
                }
              currentMap[mac] = existing
              policiesDirty = true
              logger.logInfo("POLICY_DEFAULT", "Applied default policy to new client mac=$mac")
            } else {
              val detected = liveRec.detectedName?.trim()?.takeIf { it.isNotEmpty() }
              existing =
                ClientPolicyRecord(
                  mac = mac,
                  label = labels[mac] ?: detected ?: defaultLabel(mac),
                  detectedName = detected,
                  desiredSharing = SharingAuthState.ACTIVE,
                  policyVersion = 1L,
                  desiredReason = "default",
                  policyMode = ClientPolicyMode.DEFAULT,
                  quotaStartBytes = liveRec.totalBytes,
                  lastKnownTotalBytes = liveRec.totalBytes,
                  lastRawCounterBytes = liveRec.totalBytes,
                  lastCounterSource = liveRec.telemetrySource.takeIf { !it.equals("Unavailable", ignoreCase = true) },
                  updatedAtMs = nowMs,
                )
              currentMap[mac] = existing
              policiesDirty = true
            }
          }
          if (existing != null) {
            val isEpochRestartForMac =
              currentEpochRestarted && lastClientPolicyEpochByMac[mac] != currentEpochId
            lastClientPolicyEpochByMac[mac] = currentEpochId

            val withDetected =
              if (!liveRec.detectedName.isNullOrBlank() && liveRec.detectedName != existing.detectedName) {
                existing.copy(detectedName = liveRec.detectedName)
              } else {
                existing
              }
            val withBytes =
              ClientPolicyStore.recordRawBytesObservation(
                record = withDetected,
                observedRawBytes = liveRec.totalBytes,
                nowMs = nowMs,
                counterSource = liveRec.telemetrySource,
                confirmedReset = isEpochRestartForMac,
              )
            if (withBytes.counterResetCount > existing.counterResetCount) {
              logger.logInfo(
                "QUOTA_RESET",
                "Counter reset handled for mac=$mac resets=${withBytes.counterResetCount} carried=${withBytes.accumulatedBytesBeforeReset}B",
              )
            }
            if (withBytes.discontinuityCount > existing.discontinuityCount) {
              logger.logInfo(
                "QUOTA_DISCONTINUITY",
                "Counter discontinuity handled without fabricated bytes for mac=$mac count=${withBytes.discontinuityCount} src=${withBytes.lastCounterSource ?: "-"}",
              )
            }
            val evaluated = ClientPolicyStore.evaluateExpiration(withBytes, nowMs)
            if (!withBytes.isExpired && evaluated.isExpired) {
              reconcileRetryByMac.remove(mac)
              latencyMetricsByMac[mac] =
                (latencyMetricsByMac[mac] ?: PauseLatencyMetrics()).copy(
                  quotaExhaustedAtMs = nowMs,
                  note = evaluated.expiredReason ?: "expired",
                )
              usageReportRepository?.recordLifecycleEvent(
                mac = mac,
                eventType = if (evaluated.desiredReason == "time_expired") "TIME_EXPIRED" else "QUOTA_EXHAUSTED",
                upstreamMode = snapshot.upstreamMode,
                note = evaluated.expiredReason ?: "expired",
                timestampMs = nowMs,
              )
              logger.logInfo(
                "POLICY_EXPIRED",
                "mac=$mac v=${evaluated.policyVersion} reason=${evaluated.expiredReason ?: "expired"}",
              )
            }
            if (evaluated != existing) {
              currentMap[mac] = evaluated
              policiesDirty = true
            }
          }
        }

        currentMap.forEach { (mac, rec) ->
          if (!liveByMac.containsKey(mac)) {
            val evaluated = ClientPolicyStore.evaluateExpiration(rec, nowMs)
            if (!rec.isExpired && evaluated.isExpired) {
              reconcileRetryByMac.remove(mac)
              latencyMetricsByMac[mac] =
                (latencyMetricsByMac[mac] ?: PauseLatencyMetrics()).copy(
                  quotaExhaustedAtMs = nowMs,
                  note = evaluated.expiredReason ?: "expired",
                )
              usageReportRepository?.recordLifecycleEvent(
                mac = mac,
                eventType = if (evaluated.desiredReason == "time_expired") "TIME_EXPIRED" else "QUOTA_EXHAUSTED",
                upstreamMode = snapshot.upstreamMode,
                note = evaluated.expiredReason ?: "expired",
                timestampMs = nowMs,
              )
              logger.logInfo(
                "POLICY_EXPIRED",
                "mac=$mac (offline) v=${evaluated.policyVersion} reason=${evaluated.expiredReason ?: "expired"}",
              )
            }
            if (evaluated != rec) {
              currentMap[mac] = evaluated
              policiesDirty = true
            }
          }
        }

        // Synchronize Access Schedule pause reason across all policy & scheduled MACs
        val scheduleMacs = (currentMap.keys + allSchedules.keys).toSet()
        scheduleMacs.forEach { mac ->
          if (inFlightMacOps.contains(mac)) return@forEach
          val windows = allSchedules[mac].orEmpty()
          val existing = currentMap[mac]
          val wasSched = existing?.effectivePauseReasons?.contains(PauseReason.SCHEDULE) == true
          if (windows.isEmpty() && !wasSched) return@forEach

          val eval = ScheduleEvaluator.evaluate(windows, nowMs)
          val updated =
            ClientPolicyStore.applyScheduleEvaluation(
              existing = existing,
              mac = mac,
              label = labels[mac] ?: existing?.label ?: liveByMac[mac]?.detectedName ?: defaultLabel(mac),
              scheduleActive = eval.isSchedulePaused,
              activeScheduleIds = eval.activeWindowIds,
              isCurrentlyAssociated = liveByMac.containsKey(mac),
              nowMs = nowMs,
            )
          if (updated != existing) {
            currentMap[mac] = updated
            policiesDirty = true
            if (wasSched != eval.isSchedulePaused) {
              reconcileRetryByMac.remove(mac)
              val labelStr = eval.activeLabels.joinToString(", ").ifBlank { "Access Schedule" }
              val heldByOther = !eval.isSchedulePaused && resolveEffectiveAccessDecision(updated).isPaused
              val eventKind =
                when {
                  eval.isSchedulePaused -> "SCHEDULE_STARTED"
                  heldByOther -> "RESUME_HELD"
                  else -> "SCHEDULE_ENDED"
                }
              val detail =
                when {
                  eval.isSchedulePaused -> "Schedule started ($labelStr) — pause pending"
                  heldByOther ->
                    "Schedule ended ($labelStr) — held paused by ${resolveEffectiveAccessDecision(updated).pauseReasons.joinToString(", ") { it.label }}"
                  else -> "Schedule ended ($labelStr) — release pending"
                }
              scheduleTransitionsLogged.add(Triple(mac, eventKind == "SCHEDULE_STARTED", "$eventKind|$detail"))
            }
          }
        }

        if (policiesDirty) {
          policyStore.savePolicies(currentMap)
        }
        currentMap
      }

    for ((sMac, pausedNow, encodedDetail) in scheduleTransitionsLogged) {
      val sep = encodedDetail.indexOf('|')
      val eventKind = if (sep > 0) encodedDetail.substring(0, sep) else if (pausedNow) "SCHEDULE_STARTED" else "SCHEDULE_ENDED"
      val outcomeText = if (sep > 0) encodedDetail.substring(sep + 1) else encodedDetail
      scheduleStore.recordExecution(sMac, nowMs, outcomeText)
      usageReportRepository?.recordLifecycleEvent(
        mac = sMac,
        eventType = eventKind,
        upstreamMode = snapshot.upstreamMode,
        note = outcomeText,
        timestampMs = nowMs,
      )
      logger.logInfo("SCHEDULE_TRANSITION", "mac=$sMac event=$eventKind paused=$pausedNow detail=$outcomeText")
    }

    // Track passive traffic flow/stall transitions for connectivity stage
    val trafficFlowByMac = mutableMapOf<String, Boolean?>()
    snapshot.liveClients.forEach { liveRec ->
      val mac = liveRec.mac.lowercase(Locale.US)
      val curBytes = liveRec.totalBytes
      val prevBytes = prevRawBytesSampleByMac[mac]
      if (curBytes != null) {
        prevRawBytesSampleByMac[mac] = curBytes
        if (prevBytes != null) {
          val flowing = curBytes > prevBytes
          trafficFlowByMac[mac] = flowing
          if (!flowing) {
            val curLat = latencyMetricsByMac[mac]
            if (curLat != null && curLat.pauseApiReturnedAtMs != null && curLat.trafficStallObservedAtMs == null) {
              latencyMetricsByMac[mac] = curLat.copy(trafficStallObservedAtMs = nowMs)
            }
          }
        } else {
          trafficFlowByMac[mac] = null
        }
      } else {
        trafficFlowByMac[mac] = null
      }
      if (liveRec.isPaused != null) {
        lastObservedPausedByMac[mac] = liveRec.isPaused
      } else {
        lastObservedPausedByMac.remove(mac)
      }
      if (liveRec.isPaused == true) {
        val curLat = latencyMetricsByMac[mac]
        if (curLat != null && curLat.pauseApiInvokedAtMs != null && curLat.nativePausedObservedAtMs == null) {
          latencyMetricsByMac[mac] = curLat.copy(nativePausedObservedAtMs = nowMs)
        }
      }
    }

    val effectiveCanInvoke =
      previousState.canInvokePauseSharing || testPrivilegedService != null

    val reconciledPauseByMac = mutableMapOf<String, Boolean>()
    val recoveryNote =
      reconcileExpiredAndPausedPolicies(
        shizukuSvc = shizukuSvc,
        liveClients = snapshot.liveClients,
        policies = storedPolicies,
        hotspotState = snapshot.hotspotState,
        canInvokePause = effectiveCanInvoke,
        pauseVerdict = previousState.pauseInvestigation.verdict,
        nowMs = nowMs,
        reconciledLivePauseOut = reconciledPauseByMac,
      )

    val effectiveLiveClients =
      if (reconciledPauseByMac.isEmpty()) snapshot.liveClients
      else snapshot.liveClients.map { rec ->
        val patched = reconciledPauseByMac[rec.mac.lowercase(Locale.US)]
        if (patched != null) rec.copy(isPaused = patched) else rec
      }

    val latestPolicies = policyMutex.withLock { policyStore.getAllPolicies() }
    val execMetaByMac = scheduleStore.getExecutionMetadata()

    val mergedClients =
      reconcileClients(
        previous = previousState.clients,
        live = effectiveLiveClients,
        labels = labels,
        policies = latestPolicies,
        schedulesByMac = allSchedules,
        scheduleExecMetaByMac = execMetaByMac,
        precisionMode = schedulePrecision,
        hotspotState = snapshot.hotspotState,
        trafficFlowByMac = trafficFlowByMac,
        nowEvalMs = nowMs,
      )

    if (usageReportRepository != null && mergedClients.isNotEmpty()) {
      usageReportRepository.observeClientCounters(
        clients = mergedClients.filter { it.isCurrentlyAssociated },
        upstreamMode = snapshot.upstreamMode,
        nowMs = nowMs,
        epochId = currentEpochId,
        confirmedReset = currentEpochRestarted,
      )
    }

    snapshot.events.forEach { ev -> logger.logInfo(ev.category, ev.message) }

    if (lastLoggedHotspotState != snapshot.hotspotState || lastLoggedClientMacs != currentLiveMacs) {
      logger.logSoftAp(
        state = snapshot.hotspotState,
        clientCount = snapshot.liveClients.size,
        observedAtMs = nowMs,
        connectedMacs = currentLiveMacs.sorted(),
      )
      lastLoggedHotspotState = snapshot.hotspotState
      lastLoggedClientMacs = currentLiveMacs
    }

    val fdCap = snapshot.forceDisconnectSupported
    val updatedCaps =
      if (fdCap != null) {
        if (lastLoggedForceDisconnectCap != fdCap) {
          lastLoggedForceDisconnectCap = fdCap
          logger.logCapability(
            CapabilityName.FORCE_DISCONNECT,
            if (fdCap) CapabilityStatus.SUPPORTED_AND_AUTHORIZED else CapabilityStatus.UNSUPPORTED,
            if (fdCap) null else "SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=false",
          )
        }
        previousState.capabilities.map { cap ->
          if (cap.name == CapabilityName.FORCE_DISCONNECT) {
            cap.copy(
              status = if (fdCap) CapabilityStatus.SUPPORTED_AND_AUTHORIZED else CapabilityStatus.UNSUPPORTED,
              detail =
                if (fdCap) {
                  "Hardware/driver reports SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=true (max=${snapshot.maxSupportedClients ?: "?"})."
                } else {
                  "Hardware/driver reports SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=false (unused for Pause Sharing)."
                },
            )
          } else cap
        }
      } else {
        previousState.capabilities
      }

    val elapsedNowMs = runCatching { android.os.SystemClock.elapsedRealtime() }.getOrDefault(nowMs)
    val uptimeSnap = hotspotUptimeTracker.observe(snapshot.hotspotState, elapsedNowMs)
    val rateSnap =
      liveTrafficRateTracker.observe(
        samples =
          mergedClients.filter { it.isCurrentlyAssociated }.map { c ->
            com.example.device.LiveTrafficRateTracker.ClientCounterSample(
              mac = c.associationMac,
              rxBytes = c.rxBytes,
              txBytes = c.txBytes,
              totalBytes = c.totalBytes,
              source = c.telemetrySource,
            )
          },
        elapsedMs = elapsedNowMs,
      )
    val prevUp = lastObservedUpstreamMode
    if (prevUp != null && prevUp != snapshot.upstreamMode) {
      lastUpstreamChangeFrom = prevUp.label
      lastUpstreamChangeTo = snapshot.upstreamMode.label
      lastUpstreamChangeAtMs = nowMs
    }
    lastObservedUpstreamMode = snapshot.upstreamMode

    val hostSnapNow = _uiState.value.hostDevice
    val alertsNow =
      hostDeviceMonitor.evaluateAlerts(
        diag = hostSnapNow,
        nowMs = nowMs,
        hotspotSnapshotAgeMs = 0L,
        hotspotRunning = snapshot.hotspotState == HotspotRuntimeState.RUNNING,
        shizukuConnected = _uiState.value.shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED,
      )

    _uiState.update { state ->
      val updatedPauseInv =
        if (snapshot.trafficCallbackStatus.isNotBlank()) {
          state.pauseInvestigation.copy(trafficCallbackStatus = snapshot.trafficCallbackStatus)
        } else {
          state.pauseInvestigation
        }
      val resolvedEnforcement =
        computeLimitEnforcementResolution(
          upstreamMode = snapshot.upstreamMode,
          clients = mergedClients,
          pauseInvestigation = updatedPauseInv,
        )
      state.copy(
        hotspotState = snapshot.hotspotState,
        upstreamMode = snapshot.upstreamMode,
        lastCallbackAtMs = snapshot.lastCallbackAtMs.takeIf { it > 0L } ?: state.lastCallbackAtMs,
        capabilities = updatedCaps,
        hotspotUptimeMs = uptimeSnap.uptimeMs,
        hotspotUptimeProvenance = uptimeSnap.provenance,
        hotspotUptimeStale = uptimeSnap.stale,
        lastSnapshotAtMs = nowMs,
        lastUpstreamChangeFrom = lastUpstreamChangeFrom,
        lastUpstreamChangeTo = lastUpstreamChangeTo,
        lastUpstreamChangeAtMs = lastUpstreamChangeAtMs,
        liveTrafficRate = rateSnap,
        hostAlerts = alertsNow,
        softApConfig =
          snapshot.configSummary.copy(
            hasBackup = backup != null,
            backupTimestampMs = backup?.savedAtMs,
          ),
        globalQuota =
          snapshot.globalQuota.copy(
            originalBackupLimitRaw = origQuotaBackup,
            lastProbeDetail = state.globalQuota.lastProbeDetail,
          ),
        clients = mergedClients,
        schedulesByMac = allSchedules,
        schedulePrecisionMode = schedulePrecision,
        exactAlarmPermissionGranted = exactGranted,
        pauseInvestigation = updatedPauseInv,
        limitEnforcement = resolvedEnforcement,
        recoveryStatusNote = recoveryNote,
        hostDevice = getHostDeviceDiagnostics(forceRefresh = false),
        phaseGateRecommendation =
          computePhaseGateRecommendation(
            updatedCaps,
            shizukuBridge.status.value,
            shizukuBridge.diagnostics.value,
            updatedPauseInv,
          ),
      )
    }
  }

  private fun executeProbeNativeClientLimit(
    client: TestClient,
    limitType: String,
    rawValue: Long,
  ) {
    scope.launch {
      val shizukuSvc = activePrivilegedService()
      if (shizukuSvc == null) {
        _uiState.update {
          it.copy(
            lastOperation = "Scope B probe aborted",
            lastException = "Bind Shizuku UserService before testing native per-client limits.",
          )
        }
        return@launch
      }
      val raw =
        withContext(Dispatchers.IO) {
          runCatching { shizukuSvc.probePerClientNativeLimit(client.associationMac, limitType, rawValue) }
            .getOrElse { t ->
              JSONObject().put("ok", false).put("error", "${t.javaClass.name}: ${t.message}").toString()
            }
        }
      val obj = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
      val ok = obj.optBoolean("ok", false)
      val method = obj.optString("methodInvoked", "none")
      val ret = obj.optString("returnValue", "")
      val err = obj.optString("error", "").takeIf { it.isNotBlank() && it != "null" }
      val summary =
        if (ok) {
          "Scope B $method(${obj.optString("macPassed")}, $rawValue) -> ret=$ret | " +
            "dataLimit: ${obj.opt("preDataLimitRaw")}->${obj.opt("postDataLimitRaw")} | " +
            "timeLimit: ${obj.opt("preTimeLimitRaw")}->${obj.opt("postTimeLimitRaw")} | " +
            "remainTime: ${obj.opt("preRemainTimeRaw")}->${obj.opt("postRemainTimeRaw")} | " +
            "postPaused=${obj.opt("postPaused")} | postRaw=${obj.optString("postRawDump")}"
        } else {
          "Scope B $method($limitType=$rawValue) FAILED: $err"
        }
      logger.logInfo("SCOPE_B_PROBE", summary)
      _uiState.update {
        it.copy(
          lastNativeLimitProbeDetail = summary,
          lastOperation = if (ok) "Scope B native limit probed ($limitType)" else "Scope B probe failed",
          lastException = err,
        )
      }
      refreshSnapshotOnly()
    }
  }

  private fun executeProbeGlobalQuota(rawLimitValue: Long, isRestore: Boolean) {
    scope.launch {
      val shizukuSvc = activePrivilegedService()
      if (shizukuSvc == null) {
        _uiState.update {
          it.copy(
            lastOperation = "Scope C probe aborted",
            lastException = "Bind Shizuku UserService before modifying global daily quota.",
          )
        }
        return@launch
      }
      val raw =
        withContext(Dispatchers.IO) {
          runCatching { shizukuSvc.probeGlobalHotspotQuota("SET", rawLimitValue) }
            .getOrElse { t ->
              JSONObject().put("ok", false).put("error", "${t.javaClass.name}: ${t.message}").toString()
            }
        }
      val obj = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
      val ok = obj.optBoolean("ok", false)
      val method = obj.optString("methodInvoked", "none")
      val beforeLim = obj.opt("beforeLimitRaw")
      val afterLim = obj.opt("afterLimitRaw")
      val apBefore = obj.opt("apStateBefore")
      val apAfter = obj.opt("apStateAfter")
      val err = obj.optString("error", "").takeIf { it.isNotBlank() && it != "null" }
      val label = if (isRestore) "RESTORE" else "SET"
      val detail =
        if (ok) {
          "Scope C $label via $method($rawLimitValue): limit $beforeLim -> $afterLim | usageToday=${obj.opt("afterUsageRaw")} | apState $apBefore -> $apAfter"
        } else {
          "Scope C $label($rawLimitValue) FAILED via $method: $err"
        }
      logger.logInfo("SCOPE_C_QUOTA", detail)
      _uiState.update { s ->
        s.copy(
          globalQuota = s.globalQuota.copy(lastProbeDetail = detail),
          lastOperation =
            if (ok) (if (isRestore) "Restored global quota" else "Set global quota probe")
            else "Scope C global quota probe failed",
          lastException = err,
        )
      }
      refreshSnapshotOnly()
    }
  }

  private fun executeRestoreOriginalConfig() {
    scope.launch {
      val shizukuSvc = activePrivilegedService()
      val backup = backupStore.getBackup()
      if (shizukuSvc == null) {
        _uiState.update {
          it.copy(lastOperation = "Restore unavailable", lastException = "Shizuku service is not bound.")
        }
        return@launch
      }
      if (backup == null) {
        _uiState.update {
          it.copy(
            lastOperation = "No backup found",
            lastException = "Original SoftAP configuration backup has not been captured yet.",
          )
        }
        return@launch
      }

      logger.logPolicyRequest("RESTORE", "all", backup.configHash)
      val resJson =
        withContext(Dispatchers.IO) {
          runCatching { shizukuSvc.restoreSoftApConfig(backup.rawJson) }
            .getOrElse {
              JSONObject().put("ok", false).put("error", "${it.javaClass.simpleName}: ${it.message}").toString()
            }
        }
      val obj = runCatching { JSONObject(resJson) }.getOrElse { JSONObject() }
      val ok = obj.optBoolean("ok", false)
      val err = obj.optString("error", "").takeIf { it.isNotBlank() && it != "null" }
      logger.logPolicyApiResult("RESTORE", ok, err)

      _uiState.update {
        it.copy(
          lastOperation = if (ok) "Original SoftAP configuration restored" else "Restore failed",
          lastException = err,
        )
      }
      refreshSnapshotOnly()
    }
  }

  private suspend fun pollVerificationSnapshot(
    shizukuSvc: ISoftApPrivilegedService,
    sinceTimestampMs: Long,
  ): ObservationSnapshot {
    val raw = withContext(Dispatchers.IO) { shizukuSvc.getHotspotSnapshot() }
    val parsed = HotspotJsonParser.parseSnapshotJson(raw)
    val associated = parsed.liveClients.map { it.mac.lowercase(Locale.US) }.toSet()
    val pausedMap = parsed.liveClients.associate { it.mac.lowercase(Locale.US) to it.isPaused }
    val bytesMap = parsed.liveClients.associate { it.mac.lowercase(Locale.US) to it.totalBytes }
    val blockedRecent =
      parsed.blockedAttempts
        .filterValues { ts -> ts >= sinceTimestampMs }
        .keys
        .map { it.lowercase(Locale.US) }
        .toSet()
    return ObservationSnapshot(
      associatedMacs = associated,
      blockedAttemptMacsSinceAction = blockedRecent,
      observedAtMs = System.currentTimeMillis(),
      hotspotState = parsed.hotspotState,
      platformPausedByMac = pausedMap,
      totalBytesByMac = bytesMap,
    )
  }

  private suspend fun inspectNativePauseCapabilitiesInternal(
    shizukuSvc: ISoftApPrivilegedService,
  ) {
    val raw =
      withContext(Dispatchers.IO) {
        runCatching { shizukuSvc.inspectNativePauseCapabilities() }
          .getOrElse { t ->
            JSONObject()
              .put("verdict", "NO_USABLE_API_FOUND")
              .put("canInvokePauseResume", false)
              .put("summary", "IPC inspectNativePauseCapabilities failed: ${t.javaClass.name}: ${t.message}")
              .toString()
          }
      }
    val parsed = HotspotJsonParser.parsePauseInvestigation(raw)
    logger.logInfo(
      "PAUSE_DISCOVERY",
      "verdict=${parsed.verdict.name} callable=${parsed.canInvokePauseResume} " +
        "services=${parsed.binderServices.size} methods=${parsed.methodCandidates.size} shellProbes=${parsed.shellProbes.size}",
    )
    _uiState.update { s ->
      val updatedInv =
        parsed.copy(
          baselineSnapshot = s.pauseInvestigation.baselineSnapshot,
          afterPauseSnapshot = s.pauseInvestigation.afterPauseSnapshot,
          diffEntries = s.pauseInvestigation.diffEntries,
          selectedCandidate =
            s.pauseInvestigation.selectedCandidate?.let { prevSel ->
              parsed.methodCandidates.firstOrNull { it.signature == prevSel.signature }
            },
          lastInvokeDetail = s.pauseInvestigation.lastInvokeDetail,
          lastInvokeStackTrace = s.pauseInvestigation.lastInvokeStackTrace,
        )
      s.copy(
        pauseInvestigation = updatedInv,
        limitEnforcement =
          computeLimitEnforcementResolution(
            upstreamMode = s.upstreamMode,
            clients = s.clients,
            pauseInvestigation = updatedInv,
          ),
        phaseGateRecommendation =
          computePhaseGateRecommendation(
            s.capabilities,
            shizukuBridge.status.value,
            shizukuBridge.diagnostics.value,
            updatedInv,
          ),
      )
    }
  }

  private fun capturePauseSnapshotInternal(isAfter: Boolean) {
    scope.launch {
      val shizukuSvc = activePrivilegedService()
      if (shizukuSvc == null) {
        _uiState.update {
          it.copy(
            lastOperation = "State capture unavailable",
            lastException = "Bind Shizuku UserService before capturing hotspot state.",
          )
        }
        return@launch
      }
      _uiState.update {
        it.copy(pauseInvestigation = it.pauseInvestigation.copy(isCapturingState = true))
      }
      val tag = if (isAfter) "AFTER_MANUAL_PAUSE" else "BASELINE_BEFORE_PAUSE"
      val raw =
        withContext(Dispatchers.IO) {
          runCatching { shizukuSvc.capturePauseDiagnosticState(tag) }
            .getOrElse { t ->
              JSONObject()
                .put("ok", false)
                .put("error", "capturePauseDiagnosticState failed: ${t.javaClass.name}: ${t.message}")
                .toString()
            }
        }
      val currentMacs =
        _uiState.value.clients.filter { it.isCurrentlyAssociated }.map { it.associationMac }.toSet()
      val snapshot = PauseStateDiffEngine.parseSnapshot(raw, currentMacs)
      if (snapshot == null) {
        val err =
          runCatching { JSONObject(raw).optString("error", "Failed to parse state snapshot") }
            .getOrDefault("Failed to parse state snapshot")
        logger.logInfo("PAUSE_DIFF", "Capture $tag failed: $err")
        _uiState.update {
          it.copy(
            lastOperation = "Snapshot capture failed",
            lastException = err,
            pauseInvestigation = it.pauseInvestigation.copy(isCapturingState = false),
          )
        }
        return@launch
      }

      _uiState.update { state ->
        val prevInv = state.pauseInvestigation
        val nextBaseline = if (!isAfter) snapshot else prevInv.baselineSnapshot
        val nextAfter = if (isAfter) snapshot else null
        val diffs =
          if (nextBaseline != null && nextAfter != null) {
            PauseStateDiffEngine.computeDiff(nextBaseline, nextAfter)
          } else {
            emptyList()
          }
        logger.logInfo(
          "PAUSE_DIFF",
          "Captured $tag (uid=${snapshot.executionUid}, semGetters=${snapshot.semGetters.size}, " +
            "settings=${snapshot.settingsKeys.size}, diffs=${diffs.size})",
        )
        state.copy(
          lastOperation =
            if (!isAfter) "Captured Pause Sharing baseline state"
            else "Captured after-pause state (${diffs.size} differences found)",
          pauseInvestigation =
            prevInv.copy(
              isCapturingState = false,
              baselineSnapshot = nextBaseline,
              afterPauseSnapshot = nextAfter,
              diffEntries = diffs,
            ),
        )
      }
    }
  }

  private suspend fun refreshKnownClientSnapshotAfterPolicyChange() {
    if (activePrivilegedService() != null) {
      refreshSnapshotOnly()
    } else {
      rebuildClientsStateFromStores()
    }
  }

  private suspend fun rebuildClientsStateFromStores(
    nowMs: Long = System.currentTimeMillis(),
    observedPausedOverrideByMac: Map<String, Boolean?> = lastObservedPausedByMac.toMap(),
  ) {
    val labels = backupStore.getClientLabels()
    val policies = policyMutex.withLock { policyStore.getAllPolicies() }
    val schedules = scheduleStore.getAllSchedules()
    val execMeta = scheduleStore.getExecutionMetadata()
    val (precision, _) = accessScheduleManager.scheduleNextGlobalTransition(schedules, nowMs)
    val exactGranted = accessScheduleManager.canScheduleExactAlarms()
    _uiState.update { s ->
      val rebuilt =
        reconcileClients(
          previous = s.clients,
          live = emptyList(),
          labels = labels,
          policies = policies,
          schedulesByMac = schedules,
          scheduleExecMetaByMac = execMeta,
          precisionMode = precision,
          hotspotState = s.hotspotState,
          trafficFlowByMac = emptyMap(),
          preserveLiveAssociations = true,
          nowEvalMs = nowMs,
          observedPausedOverrideByMac = observedPausedOverrideByMac,
        )
      s.copy(
        clients = rebuilt,
        schedulesByMac = schedules,
        schedulePrecisionMode = precision,
        exactAlarmPermissionGranted = exactGranted,
      )
    }
  }

  suspend fun evaluateSchedulesAndCatchUp(
    trigger: String,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    val allSchedules = scheduleStore.getAllSchedules()
    val (precision, earliest) = accessScheduleManager.scheduleNextGlobalTransition(allSchedules, nowMs)
    val exactGranted = accessScheduleManager.canScheduleExactAlarms()
    val labels = backupStore.getClientLabels()
    val liveByMac = _uiState.value.clients.filter { it.isCurrentlyAssociated }.associateBy { it.associationMac }

    val macsToEvaluate =
      policyMutex.withLock {
        val allPolicies = policyStore.getAllPolicies()
        (allSchedules.keys + allPolicies.filterValues { PauseReason.SCHEDULE in it.effectivePauseReasons }.keys).toSet()
      }

    for (mac in macsToEvaluate) {
      perMacMutex(mac).withLock {
        val windows = allSchedules[mac].orEmpty()
        val eval = ScheduleEvaluator.evaluate(windows, nowMs)
        val isAssociated = liveByMac.containsKey(mac)
        val opGen = nextOpGeneration(mac)

        val transitionInfo =
          policyMutex.withLock {
            val existing = policyStore.getPolicy(mac)
            val hadSchedule = existing?.effectivePauseReasons?.contains(PauseReason.SCHEDULE) == true
            val wasPausedBefore = existing?.let { resolveEffectiveAccessDecision(it).isPaused } == true
            val nextRecord =
              ClientPolicyStore.applyScheduleEvaluation(
                existing = existing,
                mac = mac,
                label = labels[mac] ?: liveByMac[mac]?.label ?: existing?.label ?: defaultLabel(mac),
                scheduleActive = eval.isSchedulePaused,
                activeScheduleIds = eval.activeWindowIds,
                isCurrentlyAssociated = isAssociated,
                nowMs = nowMs,
              )
            val isDrainableDelivery =
              nextRecord.pendingActionDeliveryState != PendingActionDeliveryState.DISPATCHED_UNVERIFIED &&
                nextRecord.pendingActionDeliveryState != PendingActionDeliveryState.LEGACY_AMBIGUOUS &&
                nextRecord.lastReleaseOutcome != ReleaseOutcomeCode.APPLIED_UNVERIFIED
            val hasPendingToDrain =
              nextRecord.pendingNativeAction != null && !nextRecord.pendingActionHalted && isDrainableDelivery
            if (nextRecord == existing && !hasPendingToDrain) {
              return@withLock null
            }
            if (nextRecord != existing) {
              policyStore.upsertPolicy(nextRecord)
              reconcileRetryByMac.remove(mac)
              autoPauseOutcomeByMac.remove(mac)
            }
            Triple(nextRecord, hadSchedule, wasPausedBefore)
          } ?: continue

        val (updatedRecord, hadSchedule, wasPausedBefore) = transitionInfo
        val decision = resolveEffectiveAccessDecision(updatedRecord)
        val shouldBePausedNow = decision.isPaused
        val transitionedNow = hadSchedule != eval.isSchedulePaused
        if (transitionedNow) {
          val eventKind =
            when {
              !hadSchedule && eval.isSchedulePaused -> "SCHEDULE_STARTED"
              hadSchedule && !eval.isSchedulePaused && !shouldBePausedNow -> "SCHEDULE_ENDED"
              hadSchedule && !eval.isSchedulePaused && shouldBePausedNow -> "RESUME_HELD"
              else -> "SCHEDULE_UPDATED"
            }
          val execOutcomeMsg =
            when (eventKind) {
              "SCHEDULE_STARTED" ->
                "Schedule started ($trigger): ${eval.activeLabels.joinToString(", ").ifBlank { "Pause window" }} — pause pending"
              "SCHEDULE_ENDED" ->
                "Schedule ended ($trigger) — release pending"
              "RESUME_HELD" ->
                "Schedule ended ($trigger) — held paused by ${decision.pauseReasons.joinToString(", ") { it.label }}"
              else ->
                "Schedule updated ($trigger)"
            }
          scheduleStore.recordExecution(mac, nowMs, execOutcomeMsg)
          logger.logInfo(
            "SCHEDULE_CATCHUP",
            "trigger=$trigger mac=$mac event=$eventKind schedPaused=${eval.isSchedulePaused} effectivePaused=$shouldBePausedNow associated=$isAssociated detail=$execOutcomeMsg",
          )
          usageReportRepository?.recordLifecycleEvent(
            mac = mac,
            eventType = eventKind,
            upstreamMode = _uiState.value.upstreamMode,
            note = execOutcomeMsg,
            timestampMs = nowMs,
          )
        }

        val isResumeDrainable =
          updatedRecord.pendingActionDeliveryState != PendingActionDeliveryState.DISPATCHED_UNVERIFIED &&
            updatedRecord.pendingActionDeliveryState != PendingActionDeliveryState.LEGACY_AMBIGUOUS &&
            updatedRecord.lastReleaseOutcome != ReleaseOutcomeCode.APPLIED_UNVERIFIED
        val needPauseCall =
          (!wasPausedBefore && shouldBePausedNow) ||
            (shouldBePausedNow && updatedRecord.pendingNativeAction == "PAUSE" && !updatedRecord.pendingActionHalted)
        val needResumeCall =
          (wasPausedBefore && !shouldBePausedNow) ||
            (!shouldBePausedNow && updatedRecord.pendingNativeAction == "RESUME" && !updatedRecord.pendingActionHalted && isResumeDrainable)
        if ((needPauseCall || needResumeCall) &&
          _uiState.value.hotspotState == HotspotRuntimeState.RUNNING
        ) {
          val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == mac }
          invokeNativeSharingAndVerifyLocked(
            targetMac = mac,
            pause = needPauseCall,
            persistedRecord = updatedRecord,
            liveClient = liveClient,
            caller = "SCHEDULE:$trigger",
            operationId = updatedRecord.pendingActionOpId ?: UUID.randomUUID().toString(),
            quotaExhaustedAtMs = null,
            opGen = opGen,
          )
        }
      }
    }

    rebuildClientsStateFromStores(nowMs)
    _uiState.update { s ->
      s.copy(
        schedulesByMac = allSchedules,
        schedulePrecisionMode = precision,
        exactAlarmPermissionGranted = exactGranted,
      )
    }
    if (earliest != null) {
      logger.logInfo(
        "SCHEDULE_ALARM",
        "Next transition precision=${precision.wireName} action=${earliest.action} atMs=${earliest.atMs} tz=${earliest.timezoneId}",
      )
    }
  }

  private suspend fun buildScheduleSummaryForMac(
    mac: String,
    nowMs: Long = System.currentTimeMillis(),
  ): ClientScheduleSummary {
    val norm = mac.trim().lowercase(Locale.US)
    val windows = scheduleStore.getSchedulesForMac(norm)
    val eval = ScheduleEvaluator.evaluate(windows, nowMs)
    val exec = scheduleStore.getExecutionMetadata()[norm]
    return ClientScheduleSummary(
      mac = norm,
      totalCount = windows.size,
      enabledCount = windows.count { it.enabled },
      currentlyPausedBySchedule = eval.isSchedulePaused,
      activeWindowIds = eval.activeWindowIds,
      activeLabels = eval.activeLabels,
      overrideUntilMs = eval.activeOverrideUntilMs,
      nextTransition = eval.nextTransition,
      lastExecutionAtMs = exec?.lastExecutionAtMs,
      lastExecutionOutcome = exec?.lastExecutionOutcome,
      timezoneId = windows.firstOrNull { it.enabled }?.timezoneId ?: windows.firstOrNull()?.timezoneId ?: java.util.TimeZone.getDefault().id,
      precisionMode = accessScheduleManager.precisionMode(),
    )
  }

  override suspend fun getClientScheduleSummary(mac: String): ClientScheduleSummary =
    buildScheduleSummaryForMac(mac)

  override suspend fun getClientSchedules(mac: String): List<ScheduleWindow> =
    scheduleStore.getSchedulesForMac(mac.trim().lowercase(Locale.US))

  override suspend fun putClientSchedules(
    mac: String,
    windows: List<ScheduleWindow>,
    caller: String,
    operationId: String?,
  ): ScheduleMutationResult {
    val norm = mac.trim().lowercase(Locale.US)
    val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
    val nowMs = System.currentTimeMillis()
    val knownClient = _uiState.value.clients.firstOrNull { it.associationMac == norm }
    val existingPolicy = policyMutex.withLock { policyStore.getPolicy(norm) }
    val existingSchedules = scheduleStore.getSchedulesForMac(norm)
    if (knownClient == null && existingPolicy == null && existingSchedules.isEmpty()) {
      return ScheduleMutationResult(
        ok = false,
        httpStatus = 404,
        errorCode = "CLIENT_NOT_FOUND",
        errorMessage = "Client $norm not found.",
        operationId = opId,
        clientMac = norm,
        summary = ClientScheduleSummary(mac = norm, precisionMode = accessScheduleManager.precisionMode()),
      )
    }

    val normalized =
      windows.map { w ->
        val cleanId = w.id.trim().ifBlank { UUID.randomUUID().toString().take(8) }
        val cleanTz = ScheduleEvaluator.normalizeTimezoneId(w.timezoneId) ?: w.timezoneId.trim()
        w.copy(
          id = cleanId,
          mac = norm,
          label = w.label.trim().take(48),
          startTime = w.startTime.trim(),
          endTime = w.endTime.trim(),
          timezoneId = cleanTz,
          createdAtMs = if (w.createdAtMs > 0L) w.createdAtMs else nowMs,
          updatedAtMs = nowMs,
        )
      }

    ScheduleEvaluator.validateWindows(normalized)?.let { err ->
      return ScheduleMutationResult(
        ok = false,
        httpStatus = 422,
        errorCode = err.code,
        errorMessage = err.message,
        operationId = opId,
        clientMac = norm,
        summary = buildScheduleSummaryForMac(norm, nowMs),
      )
    }

    scheduleStore.setSchedulesForMac(norm, normalized)
    logger.logInfo("SCHEDULE_SAVE", "caller=$caller mac=$norm count=${normalized.size}")

    var policyResult: PolicyMutationResult? = null
    perMacMutex(norm).withLock {
      val opGen = nextOpGeneration(norm)
      val eval = ScheduleEvaluator.evaluate(normalized, nowMs)
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == norm }
      val isAssociated = liveClient?.isCurrentlyAssociated == true
      val labels = backupStore.getClientLabels()

      val (wasPausedBefore, updatedPolicy) =
        policyMutex.withLock {
          val cur = policyStore.getPolicy(norm)
          val wasP = cur?.let { resolveEffectiveAccessDecision(it).isPaused } == true
          val next =
            ClientPolicyStore.applyScheduleEvaluation(
              existing = cur,
              mac = norm,
              label = labels[norm] ?: liveClient?.label ?: cur?.label ?: defaultLabel(norm),
              scheduleActive = eval.isSchedulePaused,
              activeScheduleIds = eval.activeWindowIds,
              isCurrentlyAssociated = isAssociated,
              nowMs = nowMs,
            )
          policyStore.upsertPolicy(next)
          reconcileRetryByMac.remove(norm)
          autoPauseOutcomeByMac.remove(norm)
          wasP to next
        }

      val decision = resolveEffectiveAccessDecision(updatedPolicy)
      val needPause = !wasPausedBefore && decision.isPaused
      val needResume = wasPausedBefore && !decision.isPaused
      val transitionNeeded = needPause || needResume
      val execMsg =
        if (transitionNeeded && _uiState.value.hotspotState == HotspotRuntimeState.RUNNING) {
          policyResult =
            invokeNativeSharingAndVerifyLocked(
              targetMac = norm,
              pause = needPause,
              persistedRecord = updatedPolicy,
              liveClient = liveClient,
              caller = caller,
              operationId = opId,
              quotaExhaustedAtMs = null,
              opGen = opGen,
            )
          when {
            policyResult?.ok == true && policyResult?.httpStatus == 200 ->
              if (needPause) "Saved: schedule pause confirmed" else "Saved: schedule release confirmed"
            policyResult?.ok == true ->
              if (needPause) "Saved: schedule pause pending" else "Saved: schedule release pending"
            else ->
              "Saved, but native ${if (needPause) "pause" else "release"} failed (${policyResult?.errorCode ?: "ERROR"})"
          }
        } else {
          rebuildClientsStateFromStores(nowMs)
          when {
            transitionNeeded -> "Saved: native ${if (needPause) "pause" else "release"} pending hotspot/bridge"
            eval.isSchedulePaused -> "Saved: schedule pause active"
            else -> "Saved: waiting for next window"
          }
        }
      scheduleStore.recordExecution(norm, nowMs, execMsg)
    }

    val allSchedules = scheduleStore.getAllSchedules()
    val (precision, _) = accessScheduleManager.scheduleNextGlobalTransition(allSchedules, nowMs)
    _uiState.update {
      it.copy(
        schedulesByMac = allSchedules,
        schedulePrecisionMode = precision,
        exactAlarmPermissionGranted = accessScheduleManager.canScheduleExactAlarms(),
      )
    }
    rebuildClientsStateFromStores(nowMs)
    val summary = buildScheduleSummaryForMac(norm, nowMs)
    val polRes = policyResult
    val nestedFailed = polRes != null && !polRes.ok
    return ScheduleMutationResult(
      ok = !nestedFailed,
      httpStatus = polRes?.httpStatus ?: 200,
      errorCode = if (nestedFailed) polRes?.errorCode else null,
      errorMessage = if (nestedFailed) polRes?.errorMessage else null,
      operationId = opId,
      clientMac = norm,
      summary = summary,
      policyResult = polRes,
      scheduleSaved = true,
    )
  }

  override suspend fun deleteClientSchedules(
    mac: String,
    caller: String,
    operationId: String?,
  ): ScheduleMutationResult {
    val norm = mac.trim().lowercase(Locale.US)
    val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
    val nowMs = System.currentTimeMillis()
    val knownClient = _uiState.value.clients.firstOrNull { it.associationMac == norm }
    val existingPolicy = policyMutex.withLock { policyStore.getPolicy(norm) }
    val existingSchedules = scheduleStore.getSchedulesForMac(norm)
    if (knownClient == null && existingPolicy == null && existingSchedules.isEmpty()) {
      return ScheduleMutationResult(
        ok = false,
        httpStatus = 404,
        errorCode = "CLIENT_NOT_FOUND",
        errorMessage = "Client $norm not found.",
        operationId = opId,
        clientMac = norm,
        summary = ClientScheduleSummary(mac = norm, precisionMode = accessScheduleManager.precisionMode()),
      )
    }

    scheduleStore.deleteSchedulesForMac(norm)
    logger.logInfo("SCHEDULE_DELETE", "caller=$caller mac=$norm")

    var policyResult: PolicyMutationResult? = null
    perMacMutex(norm).withLock {
      val opGen = nextOpGeneration(norm)
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == norm }
      val isAssociated = liveClient?.isCurrentlyAssociated == true
      val labels = backupStore.getClientLabels()
      val (wasPausedBefore, updatedPolicy) =
        policyMutex.withLock {
          val cur = policyStore.getPolicy(norm)
          val wasP = cur?.let { resolveEffectiveAccessDecision(it).isPaused } == true
          val next =
            ClientPolicyStore.applyScheduleEvaluation(
              existing = cur,
              mac = norm,
              label = labels[norm] ?: liveClient?.label ?: cur?.label ?: defaultLabel(norm),
              scheduleActive = false,
              activeScheduleIds = emptyList(),
              isCurrentlyAssociated = isAssociated,
              nowMs = nowMs,
            )
          if (cur != null || next.policyVersion > 1L) {
            policyStore.upsertPolicy(next)
          }
          reconcileRetryByMac.remove(norm)
          autoPauseOutcomeByMac.remove(norm)
          wasP to next
        }
      val decision = resolveEffectiveAccessDecision(updatedPolicy)
      val needResume = wasPausedBefore && !decision.isPaused
      if (needResume && _uiState.value.hotspotState == HotspotRuntimeState.RUNNING) {
        policyResult =
          invokeNativeSharingAndVerifyLocked(
            targetMac = norm,
            pause = false,
            persistedRecord = updatedPolicy,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
            opGen = opGen,
          )
      } else {
        rebuildClientsStateFromStores(nowMs)
      }
      scheduleStore.recordExecution(
        norm,
        nowMs,
        when {
          policyResult != null && !policyResult!!.ok -> "Schedules cleared; native release failed (${policyResult?.errorCode ?: "ERROR"})"
          needResume && policyResult == null -> "Schedules cleared; native release pending"
          else -> "Schedules cleared"
        },
      )
    }

    val allSchedules = scheduleStore.getAllSchedules()
    val (precision, _) = accessScheduleManager.scheduleNextGlobalTransition(allSchedules, nowMs)
    _uiState.update {
      it.copy(
        schedulesByMac = allSchedules,
        schedulePrecisionMode = precision,
        exactAlarmPermissionGranted = accessScheduleManager.canScheduleExactAlarms(),
      )
    }
    rebuildClientsStateFromStores(nowMs)
    val polRes = policyResult
    val nestedFailed = polRes != null && !polRes.ok
    return ScheduleMutationResult(
      ok = !nestedFailed,
      httpStatus = polRes?.httpStatus ?: 200,
      errorCode = if (nestedFailed) polRes?.errorCode else null,
      errorMessage = if (nestedFailed) polRes?.errorMessage else null,
      operationId = opId,
      clientMac = norm,
      summary = buildScheduleSummaryForMac(norm, nowMs),
      policyResult = polRes,
      scheduleSaved = true,
    )
  }

  override suspend fun overrideClientSchedule(
    mac: String,
    overrideMinutes: Int?,
    reason: String?,
    caller: String,
    operationId: String?,
  ): ScheduleMutationResult {
    val norm = mac.trim().lowercase(Locale.US)
    val opId = operationId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
    val nowMs = System.currentTimeMillis()
    val currentWindows = scheduleStore.getSchedulesForMac(norm)
    if (currentWindows.isEmpty()) {
      return ScheduleMutationResult(
        ok = false,
        httpStatus = 404,
        errorCode = "NO_SCHEDULES",
        errorMessage = "No schedules configured for $norm.",
        operationId = opId,
        clientMac = norm,
        summary = buildScheduleSummaryForMac(norm, nowMs),
      )
    }

    val overrideUntil =
      overrideMinutes?.takeIf { it > 0 }?.let { mins -> nowMs + mins * 60_000L }
    scheduleStore.setOverrideForMac(norm, overrideUntil, reason)
    val updatedWindows = scheduleStore.getSchedulesForMac(norm)
    val eval = ScheduleEvaluator.evaluate(updatedWindows, nowMs)

    var policyResult: PolicyMutationResult? = null
    perMacMutex(norm).withLock {
      val opGen = nextOpGeneration(norm)
      val liveClient = _uiState.value.clients.firstOrNull { it.associationMac == norm }
      val isAssociated = liveClient?.isCurrentlyAssociated == true
      val labels = backupStore.getClientLabels()
      val (wasPausedBefore, updatedPolicy) =
        policyMutex.withLock {
          val cur = policyStore.getPolicy(norm)
          val wasP = cur?.let { resolveEffectiveAccessDecision(it).isPaused } == true
          val next =
            ClientPolicyStore.applyScheduleEvaluation(
              existing = cur,
              mac = norm,
              label = labels[norm] ?: liveClient?.label ?: cur?.label ?: defaultLabel(norm),
              scheduleActive = eval.isSchedulePaused,
              activeScheduleIds = eval.activeWindowIds,
              isCurrentlyAssociated = isAssociated,
              nowMs = nowMs,
            )
          policyStore.upsertPolicy(next)
          reconcileRetryByMac.remove(norm)
          autoPauseOutcomeByMac.remove(norm)
          wasP to next
        }
      val decision = resolveEffectiveAccessDecision(updatedPolicy)
      val needPause = !wasPausedBefore && decision.isPaused
      val needResume = wasPausedBefore && !decision.isPaused
      if ((needPause || needResume) && _uiState.value.hotspotState == HotspotRuntimeState.RUNNING) {
        policyResult =
          invokeNativeSharingAndVerifyLocked(
            targetMac = norm,
            pause = needPause,
            persistedRecord = updatedPolicy,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
            opGen = opGen,
          )
      } else {
        rebuildClientsStateFromStores(nowMs)
      }
      scheduleStore.recordExecution(
        norm,
        nowMs,
        when {
          policyResult != null && !policyResult!!.ok ->
            "Override saved; native ${if (needPause) "pause" else "release"} failed (${policyResult?.errorCode ?: "ERROR"})"
          overrideUntil != null -> "Schedule temporarily overridden for ${overrideMinutes}m"
          else -> "Schedule override cleared"
        },
      )
    }

    val allSchedules = scheduleStore.getAllSchedules()
    val (precision, _) = accessScheduleManager.scheduleNextGlobalTransition(allSchedules, nowMs)
    _uiState.update {
      it.copy(
        schedulesByMac = allSchedules,
        schedulePrecisionMode = precision,
        exactAlarmPermissionGranted = accessScheduleManager.canScheduleExactAlarms(),
      )
    }
    rebuildClientsStateFromStores(nowMs)
    val polRes = policyResult
    val nestedFailed = polRes != null && !polRes.ok
    return ScheduleMutationResult(
      ok = !nestedFailed,
      httpStatus = polRes?.httpStatus ?: 200,
      errorCode = if (nestedFailed) polRes?.errorCode else null,
      errorMessage = if (nestedFailed) polRes?.errorMessage else null,
      operationId = opId,
      clientMac = norm,
      summary = buildScheduleSummaryForMac(norm, nowMs),
      policyResult = polRes,
      scheduleSaved = true,
    )
  }

  private suspend fun reconcileExpiredAndPausedPolicies(
    shizukuSvc: ISoftApPrivilegedService,
    liveClients: List<LiveClientJson>,
    policies: Map<String, ClientPolicyRecord>,
    hotspotState: HotspotRuntimeState,
    canInvokePause: Boolean,
    pauseVerdict: PauseCapabilityVerdict,
    nowMs: Long,
    reconciledLivePauseOut: MutableMap<String, Boolean> = mutableMapOf(),
  ): String? {
    val activePausedPolicies =
      policies.values.filter { resolveEffectiveAccessDecision(it).isPaused }
    val pendingResumes =
      policies.values.filter {
        !resolveEffectiveAccessDecision(it).isPaused &&
          (it.offlineResumePending ||
            it.pendingNativeAction == "RESUME" ||
            it.pendingActionDeliveryState == PendingActionDeliveryState.LEGACY_AMBIGUOUS)
      }

    if (activePausedPolicies.isEmpty() && pendingResumes.isEmpty()) return null

    if (hotspotState != HotspotRuntimeState.RUNNING) {
      val totalWaiting = activePausedPolicies.size + pendingResumes.count {
        it.pendingActionDeliveryState != PendingActionDeliveryState.DISPATCHED_UNVERIFIED &&
          it.pendingActionDeliveryState != PendingActionDeliveryState.LEGACY_AMBIGUOUS
      }
      return if (totalWaiting > 0) "Stored $totalWaiting policy intent(s); waiting for hotspot to run." else null
    }

    val liveMap = liveClients.associateBy { it.mac.lowercase(Locale.US) }
    var enforcedOrAttempted = 0
    var waitingForApi = 0
    var haltedCount = 0

    // Evaluate paused policies AND app-owned pending resume intents (never blind auto-release default ALLOW)
    val candidates = (activePausedPolicies + pendingResumes).distinctBy { it.mac }
    for (pol in candidates) {
      val live = liveMap[pol.mac] ?: continue
      val macMutex = perMacMutex(pol.mac)
      if (!macMutex.tryLock()) continue
      try {
        val opGen = currentOpGeneration(pol.mac)

        // Clear matching pending/legacy resume flags immediately when fresh live telemetry confirms ACTIVE (even if halted)
        val initialDecision = resolveEffectiveAccessDecision(pol)
        if (!initialDecision.isPaused &&
          (pol.offlineResumePending ||
            pol.pendingNativeAction == "RESUME" ||
            pol.pendingActionDeliveryState == PendingActionDeliveryState.LEGACY_AMBIGUOUS) &&
          live.isPaused == false
        ) {
          policyMutex.withLock {
            val latest = policyStore.getPolicy(pol.mac)
            if (latest != null && !resolveEffectiveAccessDecision(latest).isPaused) {
              policyStore.upsertPolicy(ClientPolicyStore.clearPendingNativeAction(latest, confirmedAction = "RESUME", attemptMs = nowMs))
            }
          }
          autoPauseOutcomeByMac[pol.mac] =
            OperationStatus.VERIFIED to "Client confirmed sharing ACTIVE."
          verificationTimestampByMac[pol.mac] = nowMs
          verificationProvenanceByMac[pol.mac] = "Hotspot snapshot telemetry"
          usageReportRepository?.recordLifecycleEvent(
            mac = pol.mac,
            eventType = "RESUME_CONFIRMED",
            upstreamMode = _uiState.value.upstreamMode,
            note = "Confirmed active via snapshot telemetry",
            timestampMs = nowMs,
          )
          continue
        }

        val decision =
          policyMutex.withLock {
            val latest = policyStore.getPolicy(pol.mac) ?: pol
            PolicyReconcileLogic.evaluate(
              policy = latest,
              liveIsPaused = live.isPaused,
              isInFlight = inFlightMacOps.contains(pol.mac),
              tracker = reconcileRetryByMac[pol.mac],
              nowMs = nowMs,
              isCurrentlyAssociated = true,
            )
          }

        when (decision) {
          ReconcileDecision.Skip -> continue
          ReconcileDecision.AlreadyPausedVerified -> {
            if (pol.pendingNativeAction == "PAUSE") {
              policyMutex.withLock {
                val latest = policyStore.getPolicy(pol.mac)
                if (latest != null && latest.policyVersion == pol.policyVersion && latest.pendingNativeAction == "PAUSE") {
                  policyStore.upsertPolicy(ClientPolicyStore.clearPendingNativeAction(latest, confirmedAction = "PAUSE", attemptMs = nowMs))
                }
              }
            }
            autoPauseOutcomeByMac[pol.mac] =
              OperationStatus.VERIFIED to "Platform confirmed PAUSED (${pol.expiredReason ?: pol.desiredReason})"
            verificationTimestampByMac[pol.mac] = nowMs
            verificationProvenanceByMac[pol.mac] = "Hotspot snapshot telemetry"
            continue
          }
          is ReconcileDecision.CircuitBreakerHalted -> {
            haltedCount++
            policyMutex.withLock {
              reconcileRetryByMac[pol.mac] =
                ReconcileRetryTracker(
                  policyVersion = pol.policyVersion,
                  attempts = decision.attempts,
                  lastAttemptMs = nowMs,
                  halted = true,
                )
              policyStore.getPolicy(pol.mac)?.let { latest ->
                if (latest.policyVersion == pol.policyVersion) {
                  policyStore.upsertPolicy(latest.copy(pendingActionHalted = true, pendingActionNextRetryAtMs = null))
                }
              }
            }
            val desiredPause = resolveEffectiveAccessDecision(pol).isPaused
            val shouldRecordResumeFailed = !desiredPause && live.isPaused == true
            autoPauseOutcomeByMac[pol.mac] =
              if (desiredPause || shouldRecordResumeFailed) {
                OperationStatus.FAILED to
                  if (desiredPause) {
                    "Auto-pause halted after ${decision.attempts} attempts for v${pol.policyVersion}: platform telemetry still reports paused=false."
                  } else {
                    "Could not confirm native release after ${decision.attempts} attempts for v${pol.policyVersion}; platform telemetry still reports paused=true."
                  }
              } else {
                OperationStatus.APPLIED to
                  "Allowed by policy — no further automatic release retries (native pause bit unavailable)."
              }
            if (desiredPause || shouldRecordResumeFailed) {
              usageReportRepository?.recordLifecycleEvent(
                mac = pol.mac,
                eventType = if (desiredPause) "PAUSE_FAILED" else "RESUME_FAILED",
                upstreamMode = _uiState.value.upstreamMode,
                note = "circuit_breaker halted after ${decision.attempts} attempts v=${pol.policyVersion} livePaused=${live.isPaused}",
                timestampMs = nowMs,
              )
            }
            logger.logInfo(
              "POLICY_ENFORCE",
              "Reconcile CIRCUIT_BREAKER mac=${pol.mac} desiredPaused=$desiredPause v=${pol.policyVersion} halted after ${decision.attempts} attempts (platformPaused=${live.isPaused})",
            )
            continue
          }
          is ReconcileDecision.AttemptAutoPause -> {
            if (!canInvokePause) {
              waitingForApi++
              val status =
                if (pauseVerdict == PauseCapabilityVerdict.NO_USABLE_API_FOUND) OperationStatus.UNSUPPORTED
                else OperationStatus.FAILED
              nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.UNAVAILABLE
              autoPauseOutcomeByMac[pol.mac] =
                status to "Requires Pause (${pol.expiredReason ?: pol.desiredReason}), but native Pause API is not authorized/usable."
              continue
            }

            val stillAuthorizedToPause =
              policyMutex.withLock {
                val latest = policyStore.getPolicy(pol.mac)
                val valid =
                  latest != null &&
                    latest.policyVersion == pol.policyVersion &&
                    resolveEffectiveAccessDecision(latest).isPaused &&
                    !inFlightMacOps.contains(pol.mac) &&
                    currentOpGeneration(pol.mac) == opGen
                if (valid) {
                  reconcileRetryByMac[pol.mac] = decision.nextTracker
                }
                valid
              }
            if (!stillAuthorizedToPause) continue

            enforcedOrAttempted++
            val recOpId = pol.pendingActionOpId ?: UUID.randomUUID().toString()
            val invokeAtMs = System.currentTimeMillis()
            val resJson =
              withContext(Dispatchers.IO) {
                runCatching { shizukuSvc.invokeNativePauseSharing(pol.mac, true, "") }
                  .getOrElse {
                    JSONObject().put("ok", false).put("error", "${it.javaClass.simpleName}: ${it.message}").toString()
                  }
              }
            val returnAtMs = System.currentTimeMillis()

            val currentVersionAfter =
              policyMutex.withLock { policyStore.getPolicy(pol.mac)?.policyVersion }
            if (currentVersionAfter != pol.policyVersion || currentOpGeneration(pol.mac) != opGen) {
              logger.logInfo(
                "POLICY_ENFORCE",
                "Discarded stale auto-pause result for mac=${pol.mac} (expected v=${pol.policyVersion}, now v=$currentVersionAfter)",
              )
              continue
            }

            val resObj = runCatching { JSONObject(resJson) }.getOrElse { JSONObject() }
            val ok = resObj.optBoolean("ok", false)
            val method = resObj.optString("methodInvoked", "none")
            val macPassed = resObj.optString("macPassed", pol.mac)
            val postPaused =
              if (resObj.has("postCallPaused") && !resObj.isNull("postCallPaused")) resObj.optBoolean("postCallPaused")
              else null
            val err = resObj.optString("error", "")

            val prevLat = latencyMetricsByMac[pol.mac] ?: PauseLatencyMetrics()
            latencyMetricsByMac[pol.mac] =
              prevLat.copy(
                pauseApiInvokedAtMs = invokeAtMs,
                pauseApiReturnedAtMs = returnAtMs,
                nativePausedObservedAtMs = if (ok && postPaused == true) returnAtMs else prevLat.nativePausedObservedAtMs,
              )
            verificationTimestampByMac[pol.mac] = returnAtMs
            verificationProvenanceByMac[pol.mac] = "$method (reconcile pause)"

            when {
              ok && postPaused == true -> {
                reconciledLivePauseOut[pol.mac] = true
                nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      policyStore.upsertPolicy(ClientPolicyStore.clearPendingNativeAction(latest, confirmedAction = "PAUSE", attemptMs = returnAtMs))
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.VERIFIED to
                    "Auto-paused (${pol.expiredReason ?: pol.desiredReason}) via $method($macPassed) -> postCallPaused=true"
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = "PAUSE_CONFIRMED",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile postCallPaused=true",
                  timestampMs = returnAtMs,
                )
                logger.logInfo(
                  "POLICY_ENFORCE",
                  "Auto-paused VERIFIED opId=$recOpId mac=${pol.mac} v=${pol.policyVersion} method=$method($macPassed) apiMs=${returnAtMs - invokeAtMs}",
                )
              }
              ok -> {
                nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      policyStore.upsertPolicy(
                        ClientPolicyStore.recordPendingActionAttempt(
                          latest,
                          returnAtMs,
                          returnAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                          halted = false,
                          opId = recOpId,
                        )
                      )
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.APPLIED to
                    "Auto-pause attempt ${decision.nextTracker.attempts}/${PolicyReconcileLogic.MAX_AUTO_PAUSE_ATTEMPTS_PER_VERSION} via $method($macPassed) returned ok, postCallPaused=$postPaused"
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = "PAUSE_PENDING",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile postCallPaused=$postPaused",
                  timestampMs = returnAtMs,
                )
              }
              else -> {
                val denied = err.contains("SecurityException", ignoreCase = true)
                nativeApiStatusByMac[pol.mac] =
                  if (denied) NativeApiCallStatus.PERMISSION_DENIED
                  else NativeApiCallStatus.CALL_FAILED
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      policyStore.upsertPolicy(
                        ClientPolicyStore.recordPendingActionAttempt(
                          latest,
                          returnAtMs,
                          if (denied) null else returnAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                          halted = denied,
                          opId = recOpId,
                        )
                      )
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.FAILED to "Auto-pause failed via $method: $err"
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = "PAUSE_FAILED",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile err=$err",
                  timestampMs = returnAtMs,
                )
              }
            }
          }
          is ReconcileDecision.AttemptAutoResume -> {
            if (!canInvokePause) {
              waitingForApi++
              continue
            }
            val stillAuthorizedToResume =
              policyMutex.withLock {
                val latest = policyStore.getPolicy(pol.mac)
                val valid =
                  latest != null &&
                    latest.policyVersion == pol.policyVersion &&
                    !resolveEffectiveAccessDecision(latest).isPaused &&
                    !inFlightMacOps.contains(pol.mac) &&
                    currentOpGeneration(pol.mac) == opGen
                if (valid) {
                  reconcileRetryByMac[pol.mac] = decision.nextTracker
                }
                valid
              }
            if (!stillAuthorizedToResume) continue

            enforcedOrAttempted++
            val recOpId = pol.pendingActionOpId ?: UUID.randomUUID().toString()
            val invokeAtMs = System.currentTimeMillis()
            val resJson =
              withContext(Dispatchers.IO) {
                runCatching { shizukuSvc.invokeNativePauseSharing(pol.mac, false, "") }
                  .getOrElse {
                    JSONObject().put("ok", false).put("error", "${it.javaClass.simpleName}: ${it.message}").toString()
                  }
              }
            val returnAtMs = System.currentTimeMillis()

            val currentVersionAfter =
              policyMutex.withLock { policyStore.getPolicy(pol.mac)?.policyVersion }
            if (currentVersionAfter != pol.policyVersion || currentOpGeneration(pol.mac) != opGen) {
              continue
            }

            val resObj = runCatching { JSONObject(resJson) }.getOrElse { JSONObject() }
            val ok = resObj.optBoolean("ok", false)
            val method = resObj.optString("methodInvoked", "none")
            val macPassed = resObj.optString("macPassed", pol.mac)
            val postPaused =
              if (resObj.has("postCallPaused") && !resObj.isNull("postCallPaused")) resObj.optBoolean("postCallPaused")
              else null
            val err = resObj.optString("error", "")

            verificationTimestampByMac[pol.mac] = returnAtMs
            verificationProvenanceByMac[pol.mac] = "$method (reconcile resume)"

            when {
              ok && postPaused == false -> {
                reconciledLivePauseOut[pol.mac] = false
                nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      policyStore.upsertPolicy(ClientPolicyStore.clearPendingNativeAction(latest, confirmedAction = "RESUME", attemptMs = returnAtMs))
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.VERIFIED to "Auto-resumed via $method($macPassed) -> postCallPaused=false"
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = "RESUME_CONFIRMED",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile postCallPaused=false",
                  timestampMs = returnAtMs,
                )
                logger.logInfo("POLICY_ENFORCE", "Auto-resumed VERIFIED opId=$recOpId mac=${pol.mac} v=${pol.policyVersion}")
              }
              ok -> {
                nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
                val isContradictionPaused = postPaused == true
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      val updatedRec =
                        if (isContradictionPaused) {
                          ClientPolicyStore.recordPendingActionAttempt(
                            latest,
                            returnAtMs,
                            returnAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                            halted = false,
                            opId = recOpId,
                            deliveryState = PendingActionDeliveryState.FAILED,
                          )
                        } else {
                          // Online + call succeeded + null readback: stop write retries, preserve unverified evidence.
                          ClientPolicyStore.markOnlineResumeAppliedUnverified(
                            record = latest,
                            attemptMs = returnAtMs,
                            opId = recOpId,
                          )
                        }
                      policyStore.upsertPolicy(updatedRec)
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.APPLIED to
                    if (isContradictionPaused) {
                      "Still paused on Samsung after resume via $method($macPassed)."
                    } else {
                      "Allowed by policy — $method($macPassed) returned ok; native pause bit unavailable."
                    }
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = if (isContradictionPaused) "RESUME_FAILED" else "RESUME_APPLIED_UNVERIFIED",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile postCallPaused=$postPaused",
                  timestampMs = returnAtMs,
                )
              }
              else -> {
                val denied = err.contains("SecurityException", ignoreCase = true)
                nativeApiStatusByMac[pol.mac] =
                  if (denied) NativeApiCallStatus.PERMISSION_DENIED
                  else NativeApiCallStatus.CALL_FAILED
                policyMutex.withLock {
                  policyStore.getPolicy(pol.mac)?.let { latest ->
                    if (latest.policyVersion == pol.policyVersion) {
                      policyStore.upsertPolicy(
                        ClientPolicyStore.recordPendingActionAttempt(
                          latest,
                          returnAtMs,
                          if (denied) null else returnAtMs + PolicyReconcileLogic.RETRY_BACKOFF_1_MS,
                          halted = denied,
                          opId = recOpId,
                        )
                      )
                    }
                  }
                }
                autoPauseOutcomeByMac[pol.mac] =
                  OperationStatus.FAILED to "Resume failed via $method: $err"
                usageReportRepository?.recordLifecycleEvent(
                  mac = pol.mac,
                  eventType = "RESUME_FAILED",
                  upstreamMode = _uiState.value.upstreamMode,
                  note = "opId=$recOpId reconcile err=$err",
                  timestampMs = returnAtMs,
                )
              }
            }
          }
        }
      } finally {
        macMutex.unlock()
      }
    }

    return when {
      haltedCount > 0 ->
        "$haltedCount client(s) could not be natively confirmed by Samsung telemetry."
      waitingForApi > 0 ->
        "$waitingForApi policy intent(s) cannot be natively enforced under current UID."
      enforcedOrAttempted > 0 ->
        "Reconciled $enforcedOrAttempted policy intent(s) on active hotspot."
      else ->
        "Monitoring ${candidates.size} persisted policy intent(s)."
    }
  }

  private fun reconcileClients(
    previous: List<TestClient>,
    live: List<LiveClientJson>,
    labels: Map<String, String>,
    policies: Map<String, ClientPolicyRecord>,
    schedulesByMac: Map<String, List<ScheduleWindow>> = emptyMap(),
    scheduleExecMetaByMac: Map<String, ScheduleExecutionRecord> = emptyMap(),
    precisionMode: SchedulePrecisionMode = accessScheduleManager.precisionMode(),
    hotspotState: HotspotRuntimeState,
    trafficFlowByMac: Map<String, Boolean?>,
    preserveLiveAssociations: Boolean = false,
    nowEvalMs: Long = System.currentTimeMillis(),
    observedPausedOverrideByMac: Map<String, Boolean?> = emptyMap(),
  ): List<TestClient> {
    val prevMap = previous.associateBy { it.associationMac }
    val liveMap = live.associateBy { it.mac.lowercase(Locale.US) }
    val allMacs = LinkedHashSet<String>()
    liveMap.keys.forEach { allMacs.add(it) }
    prevMap.keys.forEach { allMacs.add(it) }
    policies.keys.forEach { allMacs.add(it) }
    schedulesByMac.keys.forEach { allMacs.add(it) }

    return allMacs.map { mac ->
      val liveRec = liveMap[mac]
      val prevRec = prevMap[mac]
      val polRec = policies[mac]
      val windows = schedulesByMac[mac].orEmpty()
      val schedEval = ScheduleEvaluator.evaluate(windows, nowEvalMs)
      val execMeta = scheduleExecMetaByMac[mac]

      val isAssociated =
        when {
          hotspotState == HotspotRuntimeState.STOPPED && live.isEmpty() -> false
          liveRec != null -> true
          preserveLiveAssociations && prevRec?.isCurrentlyAssociated == true -> true
          else -> false
        }
      val associationState =
        when {
          isAssociated -> AssociationState.ONLINE
          hotspotState == HotspotRuntimeState.UNKNOWN && prevRec == null -> AssociationState.UNKNOWN
          else -> AssociationState.OFFLINE
        }

      val decision = polRec?.let { resolveEffectiveAccessDecision(it) }
      val desiredSharing = decision?.desiredSharing ?: prevRec?.desiredSharing ?: SharingAuthState.ACTIVE
      val policySaved = if (polRec != null) PolicyStageStatus.VERIFIED else PolicyStageStatus.NONE

      val pendingDeadline = pendingPauseDeadlineByMac[mac]
      if (pendingDeadline != null) {
        val (expectedPaused, _) = pendingDeadline
        if (isAssociated && liveRec?.isPaused == expectedPaused) {
          pendingPauseDeadlineByMac.remove(mac)
        }
      }
      val activeDeadline = pendingPauseDeadlineByMac[mac]
      val deadlineExpired = activeDeadline != null && nowEvalMs > activeDeadline.second
      if (deadlineExpired) {
        val expectedPause = activeDeadline!!.first
        pendingPauseDeadlineByMac.remove(mac)
        autoPauseOutcomeByMac[mac] =
          OperationStatus.APPLIED to
            when {
              !isAssociated && expectedPause ->
                "Pause intent saved offline; awaiting client reconnection for native confirmation."
              !isAssociated ->
                "Release intent saved offline; awaiting client reconnection for native confirmation."
              expectedPause ->
                "Pause command sent, awaiting confirmation in Samsung Hotspot Pause Sharing UI."
              else ->
                "Allowed by policy — native pause bit unavailable after bounded checks."
            }
      }

      val apiStatus =
        nativeApiStatusByMac[mac]
          ?: prevRec?.nativeApiCallStatus
          ?: NativeApiCallStatus.NOT_REQUESTED

      val livePausedFlag =
        if (isAssociated) {
          liveRec?.isPaused ?: observedPausedOverrideByMac[mac]
        } else {
          null
        }
      val pauseState =
        when {
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED -> PauseObservedState.PERMISSION_DENIED
          livePausedFlag == true -> PauseObservedState.PAUSED_VERIFIED
          livePausedFlag == false && desiredSharing == SharingAuthState.PAUSED && apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            PauseObservedState.NATIVE_NOT_PAUSED
          livePausedFlag == false -> PauseObservedState.SHARING_ACTIVE
          !isAssociated && (desiredSharing == SharingAuthState.PAUSED || polRec?.offlineResumePending == true || apiStatus == NativeApiCallStatus.CALL_SUCCEEDED) ->
            PauseObservedState.UNVERIFIED_DISCONNECTED
          apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            PauseObservedState.CALL_SUCCEEDED_PAUSE_UNVERIFIED
          apiStatus == NativeApiCallStatus.CALL_FAILED ->
            PauseObservedState.FAILED
          else -> prevRec?.pauseState?.takeIf { isAssociated } ?: PauseObservedState.UNKNOWN
        }

      val nativeEnforcement =
        when {
          apiStatus == NativeApiCallStatus.UNAVAILABLE -> NativeEnforcementState.UNSUPPORTED
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED || apiStatus == NativeApiCallStatus.CALL_FAILED ->
            NativeEnforcementState.CALL_FAILED
          pauseState == PauseObservedState.PAUSED_VERIFIED -> NativeEnforcementState.CONFIRMED_PAUSED
          pauseState == PauseObservedState.SHARING_ACTIVE || pauseState == PauseObservedState.NATIVE_NOT_PAUSED ->
            NativeEnforcementState.CONFIRMED_ACTIVE
          else -> NativeEnforcementState.UNVERIFIED
        }

      val autoOutcome = autoPauseOutcomeByMac[mac]
      val pauseOpStatus =
        when {
          inFlightMacOps.contains(mac) -> OperationStatus.REQUESTED
          activeDeadline != null && !deadlineExpired && isAssociated -> OperationStatus.REQUESTED
          apiStatus == NativeApiCallStatus.UNAVAILABLE -> OperationStatus.UNSUPPORTED
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED || apiStatus == NativeApiCallStatus.CALL_FAILED -> OperationStatus.FAILED
          desiredSharing == SharingAuthState.PAUSED && pauseState == PauseObservedState.PAUSED_VERIFIED -> OperationStatus.VERIFIED
          desiredSharing == SharingAuthState.ACTIVE && pauseState == PauseObservedState.SHARING_ACTIVE -> OperationStatus.VERIFIED
          pauseState == PauseObservedState.NATIVE_NOT_PAUSED -> OperationStatus.FAILED
          apiStatus == NativeApiCallStatus.CALL_SUCCEEDED || deadlineExpired -> OperationStatus.APPLIED
          autoOutcome != null -> autoOutcome.first
          else -> OperationStatus.NOT_REQUESTED
        }

      val flowing = trafficFlowByMac[mac]
      val connectivity =
        when {
          !isAssociated -> ConnectivityVerificationStatus.WIFI_DISCONNECTED
          liveRec?.totalBytes == null -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_COUNTER_UNAVAILABLE
          flowing == true -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_FLOWING
          flowing == false -> ConnectivityVerificationStatus.WIFI_ASSOCIATED_TRAFFIC_IDLE
          else -> prevRec?.connectivityStatus ?: ConnectivityVerificationStatus.WIFI_ASSOCIATED_COUNTER_UNAVAILABLE
        }

      val verdict =
        when {
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED || apiStatus == NativeApiCallStatus.CALL_FAILED ->
            EnforcementVerdict.FAILED
          apiStatus == NativeApiCallStatus.UNAVAILABLE ->
            EnforcementVerdict.UNSUPPORTED
          pauseState == PauseObservedState.NATIVE_NOT_PAUSED ->
            EnforcementVerdict.NOT_ENFORCED
          desiredSharing == SharingAuthState.PAUSED && pauseState == PauseObservedState.PAUSED_VERIFIED ->
            EnforcementVerdict.VERIFIED_PAUSED
          desiredSharing == SharingAuthState.ACTIVE && pauseState == PauseObservedState.SHARING_ACTIVE ->
            EnforcementVerdict.VERIFIED_ACTIVE
          desiredSharing == SharingAuthState.ACTIVE && pauseState == PauseObservedState.PAUSED_VERIFIED ->
            EnforcementVerdict.NOT_ENFORCED
          desiredSharing == SharingAuthState.PAUSED && (apiStatus == NativeApiCallStatus.CALL_SUCCEEDED || polRec != null) ->
            EnforcementVerdict.APPLIED_UNVERIFIED
          desiredSharing == SharingAuthState.ACTIVE &&
            (apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ||
              polRec?.offlineResumePending == true ||
              polRec?.lastReleaseOutcome == ReleaseOutcomeCode.APPLIED_UNVERIFIED) ->
            EnforcementVerdict.APPLIED_UNVERIFIED
          else -> EnforcementVerdict.NOT_REQUESTED
        }

      val pauseNote =
        when {
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED || apiStatus == NativeApiCallStatus.CALL_FAILED || apiStatus == NativeApiCallStatus.UNAVAILABLE ->
            autoOutcome?.second ?: "Native Pause Sharing call failed or unavailable."
          pauseState == PauseObservedState.NATIVE_NOT_PAUSED ->
            autoOutcome?.second ?: "Platform telemetry still reports active while desired access is PAUSE."
          desiredSharing == SharingAuthState.ACTIVE && pauseState == PauseObservedState.PAUSED_VERIFIED ->
            "Desired ALLOW, but Samsung telemetry still reports PAUSED."
          !isAssociated && desiredSharing == SharingAuthState.ACTIVE && polRec?.offlineResumePending == true ->
            "Resume requested while offline; will confirm or retry automatically on reconnect."
          !isAssociated && desiredSharing == SharingAuthState.PAUSED ->
            "Pause intent saved while offline; native state unconfirmed until association."
          liveRec?.isPaused == true ->
            "Confirmed paused via Samsung Pause Sharing."
          liveRec?.isPaused == false ->
            "Confirmed active via Samsung Pause Sharing."
          else -> autoOutcome?.second ?: prevRec?.pauseNote ?: ""
        }

      val wifiNote =
        when {
          hotspotState == HotspotRuntimeState.STOPPED && !isAssociated -> "Hotspot stopped — client offline."
          isAssociated && liveRec != null -> "Wi-Fi Associated via ${liveRec.discoverySource}"
          isAssociated && prevRec != null -> prevRec.evidenceNote
          else -> "Offline — saved policy retained."
        }

      val customName = labels[mac]?.trim()?.takeIf { it.isNotEmpty() }
      val detectedName =
        liveRec?.detectedName?.trim()?.takeIf { it.isNotEmpty() }
          ?: polRec?.detectedName?.trim()?.takeIf { it.isNotEmpty() }
          ?: prevRec?.detectedName
      val displayLabel =
        customName
          ?: detectedName
          ?: polRec?.label?.takeIf { it.isNotBlank() }
          ?: prevRec?.label
          ?: defaultLabel(mac)

      val opInFlight = inFlightMacOps.contains(mac) || (activeDeadline != null && !deadlineExpired && isAssociated)
      val opInFlightPause = desiredSharing == SharingAuthState.PAUSED || activeDeadline?.first == true
      val accessPresentation =
        ClientAccessReducer.reduce(
          ClientAccessInput(
            isAssociated = isAssociated,
            desiredSharing = desiredSharing,
            pauseReasons = polRec?.effectivePauseReasons ?: emptySet(),
            operationInFlight = opInFlight,
            inFlightDirectionPause = opInFlightPause,
            apiStatus = apiStatus,
            pauseState = pauseState,
            enforcementVerdict = verdict,
            operationStatus = pauseOpStatus,
            offlineResumePending = polRec?.offlineResumePending ?: false,
            pendingNativeAction = polRec?.pendingNativeAction,
            pendingActionDeliveryState = polRec?.pendingActionDeliveryState,
            pendingActionHalted = polRec?.pendingActionHalted ?: false,
            pendingActionReason = polRec?.pendingActionReason,
            lastReleaseOutcome = polRec?.lastReleaseOutcome,
            canInvokePause = canInvokeNativePause(),
            customFailureNote = autoOutcome?.second?.takeIf { it.isNotBlank() },
          )
        )
      val operationalStatus = accessPresentation.operationalStatus

      val schedSummary =
        ClientScheduleSummary(
          mac = mac,
          totalCount = windows.size,
          enabledCount = windows.count { it.enabled },
          currentlyPausedBySchedule = schedEval.isSchedulePaused,
          activeWindowIds = schedEval.activeWindowIds,
          activeLabels = schedEval.activeLabels,
          overrideUntilMs = schedEval.activeOverrideUntilMs,
          nextTransition = schedEval.nextTransition,
          lastExecutionAtMs = execMeta?.lastExecutionAtMs,
          lastExecutionOutcome = execMeta?.lastExecutionOutcome,
          timezoneId = windows.firstOrNull { it.enabled }?.timezoneId ?: windows.firstOrNull()?.timezoneId ?: java.util.TimeZone.getDefault().id,
          precisionMode = precisionMode,
        )

      val verifTs =
        verificationTimestampByMac[mac]
          ?: if (livePausedFlag != null) nowEvalMs else prevRec?.nativeVerificationTimestampMs
      val verifProv =
        verificationProvenanceByMac[mac]
          ?: if (livePausedFlag != null) "Hotspot snapshot (${liveRec?.discoverySource ?: "SemWifi"})"
          else prevRec?.nativeVerificationProvenance

      TestClient(
        associationMac = mac,
        label = displayLabel,
        discoverySource = liveRec?.discoverySource ?: prevRec?.discoverySource ?: "Registry",
        apInstance = liveRec?.apInstance ?: prevRec?.apInstance,
        isCurrentlyAssociated = isAssociated,
        associationState = associationState,
        desiredSharing = desiredSharing,
        nativeEnforcementState = nativeEnforcement,
        nativeVerificationTimestampMs = verifTs,
        nativeVerificationProvenance = verifProv,
        policySavedStatus = policySaved,
        policyAppliedStatus =
          if (apiStatus == NativeApiCallStatus.CALL_SUCCEEDED) PolicyStageStatus.VERIFIED
          else PolicyStageStatus.NONE,
        pauseState = pauseState,
        pauseOperationStatus = pauseOpStatus,
        nativeApiCallStatus = apiStatus,
        connectivityStatus = connectivity,
        enforcementVerdict = verdict,
        latencyMetrics = latencyMetricsByMac[mac] ?: prevRec?.latencyMetrics ?: PauseLatencyMetrics(),
        pauseNote = pauseNote,
        matchedMacFormat = liveRec?.matchedMacFormat ?: prevRec?.matchedMacFormat,
        ipAddress = liveRec?.ipAddress ?: prevRec?.ipAddress,
        txBytes = liveRec?.txBytes ?: prevRec?.txBytes,
        rxBytes = liveRec?.rxBytes ?: prevRec?.rxBytes,
        totalBytes = liveRec?.totalBytes ?: prevRec?.totalBytes,
        nativeDataLimitRaw = liveRec?.dataLimitRaw ?: prevRec?.nativeDataLimitRaw,
        nativeTimeLimitRaw = liveRec?.timeLimitRaw ?: prevRec?.nativeTimeLimitRaw,
        nativeRemainTimeRaw = liveRec?.remainingTimeRaw ?: prevRec?.nativeRemainTimeRaw,
        telemetrySource = liveRec?.telemetrySource ?: prevRec?.telemetrySource ?: "Unavailable",
        rawDetailsDump = liveRec?.rawDetailsDump?.takeIf { it.isNotBlank() } ?: prevRec?.rawDetailsDump ?: "",
        policyRecord = polRec,
        lastSeenAtMs = liveRec?.lastSeenAtMs ?: prevRec?.lastSeenAtMs ?: nowEvalMs,
        evidenceNote = wifiNote,
        detectedName = detectedName,
        customName = customName,
        operationalStatus = operationalStatus,
        offlineResumePending = polRec?.offlineResumePending ?: false,
        scheduleSummary = schedSummary,
        nextScheduleTransition = schedEval.nextTransition,
        pendingNativeAction = polRec?.pendingNativeAction,
        pendingActionHalted = polRec?.pendingActionHalted ?: false,
        pendingActionAttempts = polRec?.pendingActionAttempts ?: 0,
        pendingActionReason = polRec?.pendingActionReason,
        pendingActionDeliveryState = polRec?.pendingActionDeliveryState,
        lastReleaseOutcome = polRec?.lastReleaseOutcome,
        lastReleaseOutcomeAtMs = polRec?.lastReleaseOutcomeAtMs,
        operationInFlight = opInFlight,
        accessPresentation = accessPresentation,
      )
    }
  }

  private fun defaultLabel(mac: String): String =
    "Client ${mac.takeLast(5).uppercase()}"

  private fun computePhaseGateRecommendation(
    capabilities: List<com.example.model.CapabilityProbeEntry>,
    shizukuStatus: ShizukuStatus,
    diag: ShizukuDiagnostics,
    pauseInvestigation: com.example.model.NativePauseInvestigationState,
  ): String {
    if (!diag.providerRegistered && testPrivilegedService == null) {
      return "BLOCKED_CONFIG: ShizukuProvider missing from package manifest."
    }
    if (!diag.binderAlive && testPrivilegedService == null) {
      return "PENDING_SHIZUKU_BINDER: Shizuku binder unavailable (pingBinder=false). Ensure Shizuku service is running."
    }
    if ((!diag.permissionGranted || shizukuStatus == ShizukuStatus.PERMISSION_REQUIRED) && testPrivilegedService == null) {
      return "PENDING_SHIZUKU_AUTH: Shizuku binder is alive, awaiting app permission grant."
    }
    if (diag.userServiceState == UserServiceState.BINDING && testPrivilegedService == null) {
      return "BINDING_USERSERVICE: Shizuku authorized; binding SoftApPrivilegedService..."
    }
    if (diag.userServiceState != UserServiceState.BOUND && testPrivilegedService == null) {
      return "USERSERVICE_UNBOUND: Shizuku authorized, but UserService is ${diag.userServiceState.label} (${diag.userServiceError ?: "no error"})."
    }

    val discovery = capabilities.firstOrNull { it.name == CapabilityName.CLIENT_DISCOVERY }?.status
    val uid = capabilities.firstOrNull()?.executionUid ?: diag.shizukuServerUid ?: -1

    return when {
      discovery == CapabilityStatus.SUPPORTED_AND_AUTHORIZED &&
        pauseInvestigation.verdict == PauseCapabilityVerdict.DISCOVERED_AND_AUTHORIZED ->
        "READY (uid=$uid): Scope A API=${pauseInvestigation.preferredMethodLabel} active; native Pause Sharing & REST v1 control ready."
      discovery == CapabilityStatus.SUPPORTED_AND_AUTHORIZED &&
        pauseInvestigation.verdict == PauseCapabilityVerdict.DISCOVERED_BUT_PERMISSION_DENIED ->
        "PAUSE PERMISSION BOUNDARY (uid=$uid): Client discovery works, but Scope A Pause API requires privileged permission."
      discovery == CapabilityStatus.SUPPORTED_AND_AUTHORIZED ->
        "INSPECTING PAUSE API (uid=$uid): Client discovery active; Pause verdict=${pauseInvestigation.verdict.label}."
      else ->
        "LIMITED SOFTAP ACCESS (uid=$uid): Client Discovery=$discovery. Verify hotspot state and Shizuku."
    }
  }

  // -------------------------------------------------------------------------
  // Host Device Diagnostics & DNS/Domain Shared Engine Delegates
  // -------------------------------------------------------------------------

  override fun getHostDeviceDiagnostics(forceRefresh: Boolean): HostDeviceDiagnostics {
    val nowMs = System.currentTimeMillis()
    val current = _uiState.value.hostDevice
    if (!forceRefresh && lastHostDeviceRefreshMs > 0L && (nowMs - lastHostDeviceRefreshMs) < HOST_DEVICE_REFRESH_INTERVAL_MS) {
      return current
    }
    return synchronized(hostDeviceRefreshLock) {
      val checkNowMs = System.currentTimeMillis()
      val latest = _uiState.value.hostDevice
      if (!forceRefresh && lastHostDeviceRefreshMs > 0L && (checkNowMs - lastHostDeviceRefreshMs) < HOST_DEVICE_REFRESH_INTERVAL_MS) {
        return@synchronized latest
      }
      lastHostDeviceRefreshMs = checkNowMs
      val snap = hostDeviceMonitor.snapshot(checkNowMs)
      val curState = _uiState.value
      val snapshotAgeMs = curState.lastSnapshotAtMs?.let { (checkNowMs - it).coerceAtLeast(0L) }
      val alerts =
        hostDeviceMonitor.evaluateAlerts(
          diag = snap,
          nowMs = checkNowMs,
          hotspotSnapshotAgeMs = snapshotAgeMs,
          hotspotRunning = curState.hotspotState == HotspotRuntimeState.RUNNING,
          shizukuConnected = curState.shizukuStatus == ShizukuStatus.AUTHORIZED_CONNECTED,
        )
      _uiState.update { it.copy(hostDevice = snap, hostAlerts = alerts) }
      snap
    }
  }

  override fun getHostDeviceHistoryJson(): org.json.JSONObject =
    hostDeviceMonitor.historyBuffer.toJson()

  override fun getDnsDomainState(): DnsDomainUiState = dnsDomainController.currentState()

  override suspend fun probeDnsDomainCapabilities(): DomainCapabilityProbeResult =
    dnsDomainController.probeCapabilities()

  override suspend fun updateDnsConfig(
    preset: DnsPreset,
    customPrimaryIpv4: String,
    customSecondaryIpv4: String,
    customPrimaryIpv6: String,
    customSecondaryIpv6: String,
    caller: String,
  ): DnsDomainMutationResult =
    dnsDomainController.updateDnsConfig(
      preset = preset,
      customPrimaryIpv4 = customPrimaryIpv4,
      customSecondaryIpv4 = customSecondaryIpv4,
      customPrimaryIpv6 = customPrimaryIpv6,
      customSecondaryIpv6 = customSecondaryIpv6,
      caller = caller,
    )

  override suspend fun restoreSystemDns(caller: String): DnsDomainMutationResult =
    dnsDomainController.restoreSystemDns(caller = caller)

  override suspend fun runDnsTest(
    target: DnsTestTarget,
    hostname: String,
  ): DnsTestResult = dnsDomainController.runDnsTest(target = target, hostnameRaw = hostname)

  override suspend fun setGlobalDomainBlocking(enabled: Boolean, caller: String): DnsDomainMutationResult =
    dnsDomainController.setGlobalBlockingEnabled(enabled = enabled, caller = caller)

  override suspend fun addDomainRule(
    rawDomain: String,
    matchMode: DomainMatchMode,
    scope: DomainRuleScope,
    clientMac: String?,
    enabled: Boolean,
    caller: String,
  ): DnsDomainMutationResult =
    dnsDomainController.addDomainRule(
      rawDomain = rawDomain,
      matchMode = matchMode,
      scope = scope,
      clientMac = clientMac,
      enabled = enabled,
      caller = caller,
    )

  override suspend fun updateDomainRule(
    ruleId: String,
    rawDomain: String?,
    matchMode: DomainMatchMode?,
    enabled: Boolean?,
    scope: DomainRuleScope?,
    clientMac: String?,
    caller: String,
  ): DnsDomainMutationResult =
    dnsDomainController.updateDomainRule(
      ruleId = ruleId,
      rawDomain = rawDomain,
      matchMode = matchMode,
      enabled = enabled,
      scope = scope,
      clientMac = clientMac,
      caller = caller,
    )

  override suspend fun deleteDomainRule(ruleId: String, caller: String): DnsDomainMutationResult =
    dnsDomainController.deleteDomainRule(ruleId = ruleId, caller = caller)

  override suspend fun importDomainRulesJson(rawJson: String, caller: String): DnsDomainMutationResult =
    dnsDomainController.importRulesJson(rawJson = rawJson, caller = caller)

  override fun exportDomainRulesJson(): String = dnsDomainController.filterEngine.exportRulesJson()

  override suspend fun startDomainEnforcement(
    mode: DomainEnforcementMode,
    optInConfirmed: Boolean,
    caller: String,
  ): DnsDomainMutationResult =
    dnsDomainController.startEnforcement(
      requestedMode = mode,
      optInConfirmed = optInConfirmed,
      caller = caller,
    )

  override suspend fun stopDomainEnforcement(caller: String): DnsDomainMutationResult =
    dnsDomainController.stopEnforcement(caller = caller)

  override suspend fun setDomainEventLoggingOptIn(optIn: Boolean): DnsDomainMutationResult =
    dnsDomainController.setEventLoggingOptIn(optIn = optIn)

  override suspend fun clearDomainEvents(): DnsDomainMutationResult = dnsDomainController.clearEvents()

  override fun exportDomainEventsJson(limit: Int): String =
    dnsDomainController.filterEngine.exportEventsJson(limit)
}
