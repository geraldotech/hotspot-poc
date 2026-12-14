package com.example.data

import android.content.Context
import com.example.logging.StructuredDiagnosticLogger
import com.example.model.AppAboutInfo
import com.example.model.AppAboutInfoProvider
import com.example.model.CapabilityName
import com.example.model.CapabilityStatus
import com.example.model.ClientOperationalStatus
import com.example.model.ClientPolicyMode
import com.example.model.ClientPolicyRecord
import com.example.model.ConnectivityVerificationStatus
import com.example.model.DefaultPolicySettings
import com.example.model.DeviceEnvironment
import com.example.model.EnforcementVerdict
import com.example.model.HotspotRuntimeState
import com.example.model.HotspotUiState
import com.example.model.LastPolicyVerificationSummary
import com.example.model.NativeApiCallStatus
import com.example.model.ObservedAccess
import com.example.model.OperationStatus
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseLatencyMetrics
import com.example.model.PauseMethodCandidate
import com.example.model.PauseObservedState
import com.example.model.PendingConfirmation
import com.example.model.PolicyStageStatus
import com.example.model.RestBindMode
import com.example.model.SharingAuthState
import com.example.model.ShizukuDiagnostics
import com.example.model.ShizukuStatus
import com.example.model.SoftApConfigSummary
import com.example.model.TestClient
import com.example.model.UserServiceState
import com.example.model.defaultUnknownCapabilities
import com.example.policy.HotspotPolicyBackend
import com.example.policy.OperationIdempotencyCache
import com.example.policy.PolicyMutationResult
import com.example.policy.PolicyReconcileLogic
import com.example.policy.ReconcileDecision
import com.example.policy.ReconcileRetryTracker
import com.example.reporting.ClientUsageReport
import com.example.reporting.UsageReportRepository
import com.example.reporting.UsageSummaryReport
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
  private val onRequestStartForegroundServer: suspend (Int, RestBindMode, String?, String?) -> Boolean = { _, _, _, _ -> false },
  private val onRequestStopForegroundServer: suspend () -> Unit = {},
  private val testPrivilegedService: ISoftApPrivilegedService? = null,
  private val usageReportRepository: UsageReportRepository? = UsageReportRepository.getOrCreate(context),
  private val masterPasswordManager: MasterPasswordManager = MasterPasswordManager(context),
) : HotspotPolicyBackend {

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
  private val reconcileRetryByMac = mutableMapOf<String, ReconcileRetryTracker>()
  private val autoPauseOutcomeByMac = ConcurrentHashMap<String, Pair<OperationStatus, String>>()
  private val nativeApiStatusByMac = ConcurrentHashMap<String, NativeApiCallStatus>()
  private val latencyMetricsByMac = ConcurrentHashMap<String, PauseLatencyMetrics>()
  private val prevRawBytesSampleByMac = ConcurrentHashMap<String, Long>()

  private var lastLoggedHotspotState: HotspotRuntimeState? = null
  private var lastLoggedClientMacs: Set<String> = emptySet()
  private var lastLoggedForceDisconnectCap: Boolean? = null
  private var lastLoggedShizukuDiagSignature: String? = null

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
        )
        _uiState.update { s ->
          s.copy(
            restServer = s.restServer.copy(
              pendingPairings = sessSnap.pendingPairings,
              activeBrowserSessions = sessSnap.activeSessions,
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
      val tokMeta = tokenManager.ensureTokenInitialized()
      val sessSnap = browserSessionManager.ensureLoaded()
      val mpStatus = masterPasswordManager.getStatus()
      restServerRef?.updateConfigPreview(
        port = cfg.port,
        bindMode = cfg.bindMode,
        selectedInterfaceName = cfg.selectedInterfaceName,
        allowedCorsOrigins = cfg.allowedCorsOrigins,
        customBindIp = cfg.customBindIp,
      )
      restServerRef?.updateTokenMetadata(tokMeta)
      restServerRef?.updateBrowserSessionsSnapshot(sessSnap.pendingPairings, sessSnap.activeSessions)
      restServerRef?.refreshNetworkSnapshot()
      _uiState.update { s ->
        s.copy(
          defaultSettings = defPolicy,
          restServer = s.restServer.copy(
            port = cfg.port,
            bindMode = cfg.bindMode,
            selectedInterfaceName = cfg.selectedInterfaceName,
            customBindIp = cfg.customBindIp,
            allowedCorsOrigins = cfg.allowedCorsOrigins,
            tokenMetadata = tokMeta,
            pendingPairings = sessSnap.pendingPairings,
            activeBrowserSessions = sessSnap.activeSessions,
            masterPasswordConfigured = mpStatus.configured,
            masterPasswordLockoutActive = mpStatus.lockoutActive,
            masterPasswordRetryAfterSeconds = mpStatus.retryAfterSeconds,
          ),
        )
      }
    }
    shizukuBridge.start {
      reconcileRetryByMac.clear()
      scope.launch { runFullProbeAndSnapshot() }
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

        logger.logInfo(
          "POLICY_INTENT",
          "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} opId=$opId action=${if (pause) "PAUSE_SHARING" else "RESUME_SHARING"} mac=$targetMac desired=${persistedRecord.desiredSharing.name} v=${persistedRecord.policyVersion}",
        )

        val mutated =
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = pause,
            persistedRecord = persistedRecord,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        usageReportRepository?.recordLifecycleEvent(
          mac = targetMac,
          eventType = if (pause) "PAUSED" else "RESUMED",
          upstreamMode = _uiState.value.upstreamMode,
          note = "caller=$caller reason=$reason ok=${mutated.ok}",
          timestampMs = nowMs,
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

      logger.logInfo(
        "CREDITS_GRANTED",
        "caller=${StructuredDiagnosticLogger.sanitizeField(caller)} opId=$opId mac=$targetMac v=${renewed.policyVersion} addMin=${addTimeMinutes ?: 0} addMb=${addDataMb ?: 0} bonusMin=${renewed.bonusCreditMinutes} bonusMb=${renewed.bonusCreditMb} effectiveMb=${renewed.dataQuotaMb ?: "none"}",
      )
      usageReportRepository?.recordLifecycleEvent(
        mac = targetMac,
        eventType = "CREDITS_ADDED",
        deltaBytes = addDataMb?.let { it * 1024L * 1024L },
        upstreamMode = _uiState.value.upstreamMode,
        note = "caller=$caller +${addDataMb ?: 0}MB +${addTimeMinutes ?: 0}min",
        timestampMs = nowMs,
      )

      val outcome =
        if (wasPausedOrExpired && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = renewed,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          refreshSnapshotOnly()
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = renewed.policyVersion,
            desiredState = renewed.desiredSharing,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            client = refreshed,
            policy = renewed,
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

      val shouldBePaused = !enabled || updated.isExpired || updated.desiredSharing == SharingAuthState.PAUSED
      val needPause = shouldBePaused && (!wasPaused || newlyExpired)
      val needResume = !shouldBePaused && wasPaused
      val outcome =
        if ((needPause || needResume) && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = needPause,
            persistedRecord = updated,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = if (newlyExpired) nowMs else null,
          )
        } else {
          refreshSnapshotOnly()
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = updated.policyVersion,
            desiredState = updated.desiredSharing,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            client = refreshed,
            policy = updated,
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

      val outcome =
        if (wasPausedOrExpired && updated.desiredSharing == SharingAuthState.ACTIVE && !updated.isExpired && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = updated,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          refreshSnapshotOnly()
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = updated.policyVersion,
            desiredState = updated.desiredSharing,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            client = refreshed,
            policy = updated,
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

      val outcome =
        if (wasPausedOrExpired && updated.desiredSharing == SharingAuthState.ACTIVE && canInvokeNativePause()) {
          invokeNativeSharingAndVerifyLocked(
            targetMac = targetMac,
            pause = false,
            persistedRecord = updated,
            liveClient = liveClient,
            caller = caller,
            operationId = opId,
            quotaExhaustedAtMs = null,
          )
        } else {
          refreshSnapshotOnly()
          val refreshed = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
          PolicyMutationResult(
            ok = true,
            httpStatus = 200,
            operationId = opId,
            clientMac = targetMac,
            policyVersion = updated.policyVersion,
            desiredState = updated.desiredSharing,
            policySaved = PolicyStageStatus.VERIFIED,
            nativeApiCallStatus = refreshed?.nativeApiCallStatus ?: NativeApiCallStatus.NOT_REQUESTED,
            observedNativeState = refreshed?.pauseState ?: PauseObservedState.UNKNOWN,
            connectivityVerified = refreshed?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
            enforcementVerdict = refreshed?.enforcementVerdict ?: EnforcementVerdict.NOT_REQUESTED,
            latencyMetrics = refreshed?.latencyMetrics ?: PauseLatencyMetrics(),
            client = refreshed,
            policy = updated,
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
  ): PolicyMutationResult {
    val actionName = if (pause) "PAUSE_SHARING" else "RESUME_SHARING"
    val state = _uiState.value
    val shizukuSvc = activePrivilegedService()

    if (shizukuSvc == null || !canInvokeNativePause()) {
      val unsupported = state.pauseInvestigation.verdict == PauseCapabilityVerdict.NO_USABLE_API_FOUND
      val apiStatus = NativeApiCallStatus.UNAVAILABLE
      val opStatus = if (unsupported) OperationStatus.UNSUPPORTED else OperationStatus.FAILED
      val verdict = if (unsupported) EnforcementVerdict.UNSUPPORTED else EnforcementVerdict.FAILED
      val msg =
        if (shizukuSvc == null) {
          "Policy saved (${persistedRecord.desiredSharing.name}), but Shizuku UserService is not bound."
        } else {
          "Policy saved (${persistedRecord.desiredSharing.name}), but native Pause Sharing API is unavailable/unauthorized."
        }
      nativeApiStatusByMac[targetMac] = apiStatus
      autoPauseOutcomeByMac[targetMac] = opStatus to msg
      logger.logInfo("PAUSE_NATIVE", "$actionName caller=$caller opId=$operationId aborted: $msg")

      _uiState.update { s ->
        s.copy(
          lastOperation = "$actionName ${opStatus.label}",
          lastException = msg,
          clients =
            s.clients.map { c ->
              if (c.associationMac == targetMac) {
                c.copy(
                  desiredSharing = persistedRecord.desiredSharing,
                  policySavedStatus = PolicyStageStatus.VERIFIED,
                  nativeApiCallStatus = apiStatus,
                  pauseOperationStatus = opStatus,
                  enforcementVerdict = verdict,
                  policyRecord = persistedRecord,
                  pauseNote = msg,
                )
              } else c
            },
        )
      }
      val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      return PolicyMutationResult(
        ok = false,
        httpStatus = 503,
        errorCode = "NATIVE_API_UNAVAILABLE",
        errorMessage = msg,
        operationId = operationId,
        clientMac = targetMac,
        policyVersion = persistedRecord.policyVersion,
        desiredState = persistedRecord.desiredSharing,
        policySaved = PolicyStageStatus.VERIFIED,
        nativeApiCallStatus = apiStatus,
        observedNativeState = updatedClient?.pauseState ?: PauseObservedState.UNKNOWN,
        connectivityVerified = updatedClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
        enforcementVerdict = verdict,
        latencyMetrics = updatedClient?.latencyMetrics ?: PauseLatencyMetrics(),
        client = updatedClient,
        policy = persistedRecord,
      )
    }

    inFlightMacOps.add(targetMac)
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
            clients =
              s.clients.map { c ->
                if (c.associationMac == targetMac) {
                  c.copy(
                    nativeApiCallStatus = apiStatus,
                    pauseState = nextPauseState,
                    pauseOperationStatus = nextOpStatus,
                    enforcementVerdict = nextVerdict,
                    latencyMetrics = metrics,
                    pauseNote = detailMsg,
                  )
                } else c
              },
          )
        }
        val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
        return PolicyMutationResult(
          ok = false,
          httpStatus = if (denied) 403 else if (unsupported) 503 else 502,
          errorCode = if (denied) "PERMISSION_DENIED" else if (unsupported) "NATIVE_API_UNAVAILABLE" else "NATIVE_CALL_FAILED",
          errorMessage = detailMsg,
          operationId = operationId,
          clientMac = targetMac,
          policyVersion = persistedRecord.policyVersion,
          desiredState = persistedRecord.desiredSharing,
          policySaved = PolicyStageStatus.VERIFIED,
          nativeApiCallStatus = apiStatus,
          nativeMethodInvoked = methodInvoked,
          nativeReturnValue = returnVal,
          nativeError = err,
          observedNativeState = nextPauseState,
          connectivityVerified = updatedClient?.connectivityStatus ?: ConnectivityVerificationStatus.UNKNOWN,
          enforcementVerdict = nextVerdict,
          latencyMetrics = metrics,
          client = updatedClient,
          policy = persistedRecord,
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

      logger.logInfo(
        "PAUSE_VERIFY",
        "caller=$caller opId=$operationId action=$actionName mac=$targetMac wifi=${outcome.wifiStayedConnected} " +
          "platformPaused=${outcome.platformConfirmedPaused} connectivity=${outcome.connectivityStatus.wireName} " +
          "verdict=${outcome.enforcementVerdict.wireName} nativeDelayMs=${metrics.nativePauseDelayMs ?: -1}",
      )

      val invokeSummary =
        "$actionName via $methodInvoked($macPassed) ret=$returnVal [pre=$prePaused -> post=${outcome.platformConfirmedPaused ?: postPaused}] -> ${outcome.summary}"
      autoPauseOutcomeByMac[targetMac] = outcome.operationStatus to invokeSummary

      _uiState.update { s ->
        s.copy(
          lastOperation = "$actionName -> ${outcome.enforcementVerdict.label}",
          lastException = if (outcome.operationStatus == OperationStatus.FAILED) invokeSummary else null,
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
                if (outcome.wifiStayedConnected) ObservedAccess.ALLOWED else ObservedAccess.NOT_ENFORCED,
              operationStatus = outcome.operationStatus,
              enforcementVerdict = outcome.enforcementVerdict,
              latencyMs = metrics.nativePauseDelayMs ?: metrics.apiCallLatencyMs,
              forceDisconnectDetail = "N/A (Pause Sharing preserves Wi-Fi association)",
              unrelatedClientsIntact = outcome.unrelatedClientIntact,
              hotspotContinuedRunning = outcome.hotspotContinuedRunning,
              detail = invokeSummary,
            ),
          clients =
            s.clients.map { c ->
              if (c.associationMac == targetMac) {
                c.copy(
                  nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
                  pauseState = outcome.finalState,
                  pauseOperationStatus = outcome.operationStatus,
                  connectivityStatus = outcome.connectivityStatus,
                  enforcementVerdict = outcome.enforcementVerdict,
                  latencyMetrics = metrics,
                  pauseNote = invokeSummary,
                )
              } else c
            },
        )
      }

      refreshSnapshotOnly()
      val updatedClient = _uiState.value.clients.firstOrNull { it.associationMac == targetMac }
      val overallOk = outcome.operationStatus != OperationStatus.FAILED
      return PolicyMutationResult(
        ok = overallOk,
        httpStatus = if (overallOk) 200 else 409,
        errorCode = if (overallOk) null else "ENFORCEMENT_FAILED",
        errorMessage = if (overallOk) null else invokeSummary,
        operationId = operationId,
        clientMac = targetMac,
        policyVersion = persistedRecord.policyVersion,
        desiredState = persistedRecord.desiredSharing,
        policySaved = PolicyStageStatus.VERIFIED,
        nativeApiCallStatus = NativeApiCallStatus.CALL_SUCCEEDED,
        nativeMethodInvoked = methodInvoked,
        nativeReturnValue = returnVal,
        observedNativeState = outcome.finalState,
        connectivityVerified = outcome.connectivityStatus,
        enforcementVerdict = outcome.enforcementVerdict,
        latencyMetrics = metrics,
        client = updatedClient,
        policy = persistedRecord,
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
      )
      onRequestStartForegroundServer(srv.port, srv.bindMode, srv.selectedInterfaceName, srv.customBindIp)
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
      )
      onRequestStartForegroundServer(srv.port, srv.bindMode, srv.selectedInterfaceName, srv.customBindIp)
    }
  }

  fun updateServerConfig(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>? = null,
    customBindIp: String? = null,
  ) {
    val cleanPort = port.coerceIn(1024, 65535)
    val cleanCustomIp = customBindIp?.trim()?.takeIf { it.isNotEmpty() }
    scope.launch {
      val cleanOrigins = allowedCorsOrigins ?: _uiState.value.restServer.allowedCorsOrigins
      serverPrefs.saveServerConfig(
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        allowedCorsOrigins = cleanOrigins,
        customBindIp = cleanCustomIp,
      )
      restServerRef?.updateConfigPreview(
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        allowedCorsOrigins = cleanOrigins,
        customBindIp = cleanCustomIp,
      )
      restServerRef?.refreshNetworkSnapshot()
      logger.logInfo(
        "REST_CONFIG",
        "Saved config port=$cleanPort mode=${bindMode.name} iface=${selectedInterfaceName ?: "auto"} customIp=${cleanCustomIp ?: "-"} corsOrigins=${cleanOrigins.size}",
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

    // Update monotonic per-client byte counters, apply default limits to new clients if set, and evaluate expirations
    val defaultCfg = previousState.defaultSettings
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
                  updatedAtMs = nowMs,
                )
              currentMap[mac] = existing
              policiesDirty = true
            }
          }
          if (existing != null) {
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
              )
            if (withBytes.counterResetCount > existing.counterResetCount) {
              logger.logInfo(
                "QUOTA_RESET",
                "Counter reset handled for mac=$mac resets=${withBytes.counterResetCount} carried=${withBytes.accumulatedBytesBeforeReset}B",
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

        if (policiesDirty) {
          policyStore.savePolicies(currentMap)
        }
        currentMap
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
      if (liveRec.isPaused == true) {
        val curLat = latencyMetricsByMac[mac]
        if (curLat != null && curLat.pauseApiInvokedAtMs != null && curLat.nativePausedObservedAtMs == null) {
          latencyMetricsByMac[mac] = curLat.copy(nativePausedObservedAtMs = nowMs)
        }
      }
    }

    val effectiveCanInvoke =
      previousState.canInvokePauseSharing || testPrivilegedService != null

    val recoveryNote =
      reconcileExpiredAndPausedPolicies(
        shizukuSvc = shizukuSvc,
        liveClients = snapshot.liveClients,
        policies = storedPolicies,
        hotspotState = snapshot.hotspotState,
        canInvokePause = effectiveCanInvoke,
        pauseVerdict = previousState.pauseInvestigation.verdict,
        nowMs = nowMs,
      )

    val latestPolicies = policyMutex.withLock { policyStore.getAllPolicies() }

    val mergedClients =
      reconcileClients(
        previous = previousState.clients,
        live = snapshot.liveClients,
        labels = labels,
        policies = latestPolicies,
        hotspotState = snapshot.hotspotState,
        trafficFlowByMac = trafficFlowByMac,
      )

    if (usageReportRepository != null && mergedClients.isNotEmpty()) {
      withContext(Dispatchers.IO) {
        usageReportRepository.observeClientCounters(
          clients = mergedClients.filter { it.isCurrentlyAssociated },
          upstreamMode = snapshot.upstreamMode,
          nowMs = nowMs,
        )
      }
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

    _uiState.update { state ->
      state.copy(
        hotspotState = snapshot.hotspotState,
        upstreamMode = snapshot.upstreamMode,
        lastCallbackAtMs = snapshot.lastCallbackAtMs.takeIf { it > 0L } ?: state.lastCallbackAtMs,
        capabilities = updatedCaps,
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
        pauseInvestigation =
          if (snapshot.trafficCallbackStatus.isNotBlank()) {
            state.pauseInvestigation.copy(trafficCallbackStatus = snapshot.trafficCallbackStatus)
          } else {
            state.pauseInvestigation
          },
        recoveryStatusNote = recoveryNote,
        phaseGateRecommendation =
          computePhaseGateRecommendation(
            updatedCaps,
            shizukuBridge.status.value,
            shizukuBridge.diagnostics.value,
            state.pauseInvestigation,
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

  private suspend fun reconcileExpiredAndPausedPolicies(
    shizukuSvc: ISoftApPrivilegedService,
    liveClients: List<LiveClientJson>,
    policies: Map<String, ClientPolicyRecord>,
    hotspotState: HotspotRuntimeState,
    canInvokePause: Boolean,
    pauseVerdict: PauseCapabilityVerdict,
    nowMs: Long,
  ): String? {
    val activePausedPolicies =
      policies.values.filter { it.desiredSharing == SharingAuthState.PAUSED || it.isExpired }
    if (activePausedPolicies.isEmpty()) return null

    if (hotspotState != HotspotRuntimeState.RUNNING) {
      return "Stored ${activePausedPolicies.size} paused policy record(s); waiting for hotspot to run."
    }

    val liveMap = liveClients.associateBy { it.mac.lowercase(Locale.US) }
    var enforcedOrAttempted = 0
    var waitingForApi = 0
    var haltedCount = 0

    for (pol in activePausedPolicies) {
      val live = liveMap[pol.mac] ?: continue
      val decision =
        policyMutex.withLock {
          val latest = policyStore.getPolicy(pol.mac) ?: pol
          PolicyReconcileLogic.evaluate(
            policy = latest,
            liveIsPaused = live.isPaused,
            isInFlight = inFlightMacOps.contains(pol.mac),
            tracker = reconcileRetryByMac[pol.mac],
            nowMs = nowMs,
          )
        }

      when (decision) {
        ReconcileDecision.Skip -> continue
        ReconcileDecision.AlreadyPausedVerified -> {
          autoPauseOutcomeByMac[pol.mac] =
            OperationStatus.VERIFIED to "Platform confirmed PAUSED (${pol.expiredReason ?: pol.desiredReason})"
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
          }
          autoPauseOutcomeByMac[pol.mac] =
            OperationStatus.FAILED to
              "Auto-pause halted after ${decision.attempts} attempts for v${pol.policyVersion}: platform telemetry still reports paused=false."
          logger.logInfo(
            "POLICY_ENFORCE",
            "Auto-pause CIRCUIT_BREAKER mac=${pol.mac} v=${pol.policyVersion} halted after ${decision.attempts} attempts (platformPaused=${live.isPaused})",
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
                  (latest.desiredSharing == SharingAuthState.PAUSED || latest.isExpired) &&
                  !inFlightMacOps.contains(pol.mac)
              if (valid) {
                reconcileRetryByMac[pol.mac] = decision.nextTracker
              }
              valid
            }
          if (!stillAuthorizedToPause) continue

          enforcedOrAttempted++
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
          if (currentVersionAfter != pol.policyVersion) {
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

          when {
            ok && postPaused == true -> {
              nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
              autoPauseOutcomeByMac[pol.mac] =
                OperationStatus.VERIFIED to
                  "Auto-paused (${pol.expiredReason ?: pol.desiredReason}) via $method($macPassed) -> postCallPaused=true"
              logger.logInfo(
                "POLICY_ENFORCE",
                "Auto-paused VERIFIED mac=${pol.mac} v=${pol.policyVersion} method=$method($macPassed) apiMs=${returnAtMs - invokeAtMs}",
              )
            }
            ok -> {
              nativeApiStatusByMac[pol.mac] = NativeApiCallStatus.CALL_SUCCEEDED
              autoPauseOutcomeByMac[pol.mac] =
                OperationStatus.APPLIED to
                  "Auto-pause attempt ${decision.nextTracker.attempts}/${PolicyReconcileLogic.MAX_AUTO_PAUSE_ATTEMPTS_PER_VERSION} via $method($macPassed) returned ok, postCallPaused=$postPaused"
              logger.logInfo(
                "POLICY_ENFORCE",
                "Auto-paused UNVERIFIED mac=${pol.mac} v=${pol.policyVersion} attempt=${decision.nextTracker.attempts} postPaused=$postPaused",
              )
            }
            else -> {
              nativeApiStatusByMac[pol.mac] =
                if (err.contains("SecurityException", ignoreCase = true)) NativeApiCallStatus.PERMISSION_DENIED
                else NativeApiCallStatus.CALL_FAILED
              autoPauseOutcomeByMac[pol.mac] =
                OperationStatus.FAILED to "Auto-pause failed via $method: $err"
              logger.logInfo("POLICY_ENFORCE", "Auto-pause FAILED mac=${pol.mac} v=${pol.policyVersion} err=$err")
            }
          }
        }
      }
    }

    return when {
      haltedCount > 0 ->
        "$haltedCount client(s) halted auto-pause retries because Samsung telemetry did not report paused=true."
      waitingForApi > 0 ->
        "$waitingForApi paused/expired client(s) cannot be natively paused under current UID."
      enforcedOrAttempted > 0 ->
        "Reconciled $enforcedOrAttempted paused/expired policy(ies) on active hotspot."
      else ->
        "Monitoring ${activePausedPolicies.size} persisted paused policy(ies)."
    }
  }

  private fun reconcileClients(
    previous: List<TestClient>,
    live: List<LiveClientJson>,
    labels: Map<String, String>,
    policies: Map<String, ClientPolicyRecord>,
    hotspotState: HotspotRuntimeState,
    trafficFlowByMac: Map<String, Boolean?>,
  ): List<TestClient> {
    if (hotspotState == HotspotRuntimeState.STOPPED && live.isEmpty()) {
      return previous.map {
        val pol = policies[it.associationMac] ?: it.policyRecord
        it.copy(
          isCurrentlyAssociated = false,
          desiredSharing = pol?.desiredSharing ?: it.desiredSharing,
          policySavedStatus = if (pol != null) PolicyStageStatus.VERIFIED else PolicyStageStatus.NONE,
          connectivityStatus = ConnectivityVerificationStatus.WIFI_DISCONNECTED,
          policyRecord = pol,
          evidenceNote = "Hotspot stopped — Wi-Fi association offline.",
        )
      }
    }

    val prevMap = previous.associateBy { it.associationMac }
    val liveMap = live.associateBy { it.mac.lowercase(Locale.US) }
    val allMacs = LinkedHashSet<String>()
    liveMap.keys.forEach { allMacs.add(it) }
    prevMap.keys.forEach { allMacs.add(it) }

    return allMacs.map { mac ->
      val liveRec = liveMap[mac]
      val prevRec = prevMap[mac]
      val polRec = policies[mac]
      val isAssociated = liveRec != null
      val desiredSharing = polRec?.desiredSharing ?: prevRec?.desiredSharing ?: SharingAuthState.ACTIVE
      val policySaved = if (polRec != null) PolicyStageStatus.VERIFIED else PolicyStageStatus.NONE

      val pauseState =
        when (liveRec?.isPaused) {
          true -> PauseObservedState.PAUSED_VERIFIED
          false -> PauseObservedState.SHARING_ACTIVE
          null -> prevRec?.pauseState ?: PauseObservedState.UNKNOWN
        }

      val apiStatus =
        nativeApiStatusByMac[mac]
          ?: prevRec?.nativeApiCallStatus
          ?: NativeApiCallStatus.NOT_REQUESTED

      val autoOutcome = autoPauseOutcomeByMac[mac]
      val pauseOpStatus =
        when {
          inFlightMacOps.contains(mac) || prevRec?.pauseOperationStatus == OperationStatus.REQUESTED ->
            OperationStatus.REQUESTED
          liveRec?.isPaused == true && desiredSharing == SharingAuthState.PAUSED -> OperationStatus.VERIFIED
          liveRec?.isPaused == false && desiredSharing == SharingAuthState.ACTIVE -> OperationStatus.VERIFIED
          autoOutcome != null -> autoOutcome.first
          liveRec?.isPaused != null -> OperationStatus.VERIFIED
          prevRec != null && prevRec.pauseOperationStatus != OperationStatus.NOT_REQUESTED ->
            prevRec.pauseOperationStatus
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
          desiredSharing == SharingAuthState.PAUSED && pauseState == PauseObservedState.PAUSED_VERIFIED ->
            EnforcementVerdict.VERIFIED_PAUSED
          desiredSharing == SharingAuthState.PAUSED && apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            if (pauseOpStatus == OperationStatus.FAILED) EnforcementVerdict.NOT_ENFORCED
            else EnforcementVerdict.APPLIED_UNVERIFIED
          desiredSharing == SharingAuthState.ACTIVE && pauseState == PauseObservedState.SHARING_ACTIVE ->
            EnforcementVerdict.VERIFIED_ACTIVE
          apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            EnforcementVerdict.APPLIED_UNVERIFIED
          else -> EnforcementVerdict.NOT_REQUESTED
        }

      val pauseNote =
        when {
          autoOutcome != null && autoOutcome.first == OperationStatus.FAILED -> autoOutcome.second
          liveRec?.isPaused == true -> "Platform telemetry reports client sharing PAUSED while Wi-Fi stays connected."
          liveRec?.isPaused == false && desiredSharing == SharingAuthState.PAUSED ->
            autoOutcome?.second ?: "Desired=PAUSED (v${polRec?.policyVersion ?: 1}), platform reports paused=false."
          liveRec?.isPaused == false -> "Platform telemetry reports client sharing ACTIVE."
          else -> autoOutcome?.second ?: prevRec?.pauseNote ?: ""
        }

      val wifiNote =
        when {
          isAssociated -> "Wi-Fi Associated via ${liveRec!!.discoverySource}"
          prevRec != null && prevRec.evidenceNote.isNotBlank() -> prevRec.evidenceNote
          else -> "Wi-Fi Disconnected"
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

      val operationalStatus =
        when {
          pauseOpStatus == OperationStatus.REQUESTED ->
            if (desiredSharing == SharingAuthState.PAUSED) ClientOperationalStatus.APPLYING_PAUSE
            else ClientOperationalStatus.APPLYING_RESUME
          apiStatus == NativeApiCallStatus.PERMISSION_DENIED ||
            apiStatus == NativeApiCallStatus.CALL_FAILED ||
            pauseOpStatus == OperationStatus.FAILED ||
            verdict == EnforcementVerdict.FAILED ||
            verdict == EnforcementVerdict.NOT_ENFORCED ||
            verdict == EnforcementVerdict.UNSUPPORTED -> ClientOperationalStatus.FAILED
          pauseState == PauseObservedState.PAUSED_VERIFIED -> ClientOperationalStatus.PAUSED
          pauseState == PauseObservedState.SHARING_ACTIVE && desiredSharing == SharingAuthState.ACTIVE ->
            ClientOperationalStatus.ACTIVE
          desiredSharing == SharingAuthState.PAUSED && apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            ClientOperationalStatus.APPLYING_PAUSE
          desiredSharing == SharingAuthState.ACTIVE && apiStatus == NativeApiCallStatus.CALL_SUCCEEDED ->
            ClientOperationalStatus.APPLYING_RESUME
          else -> ClientOperationalStatus.UNKNOWN
        }

      TestClient(
        associationMac = mac,
        label = displayLabel,
        discoverySource = liveRec?.discoverySource ?: prevRec?.discoverySource ?: "Registry",
        apInstance = liveRec?.apInstance ?: prevRec?.apInstance,
        isCurrentlyAssociated = isAssociated,
        desiredSharing = desiredSharing,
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
        lastSeenAtMs = liveRec?.lastSeenAtMs ?: prevRec?.lastSeenAtMs ?: System.currentTimeMillis(),
        evidenceNote = wifiNote,
        detectedName = detectedName,
        customName = customName,
        operationalStatus = operationalStatus,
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
}
