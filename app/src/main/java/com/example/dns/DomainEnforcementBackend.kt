package com.example.dns

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

data class BackendActivationResult(
  val ok: Boolean,
  val status: DomainEnforcementStatus,
  val errorCode: String? = null,
  val errorMessage: String? = null,
)

data class BackendRestoreResult(
  val ok: Boolean,
  val status: DomainEnforcementStatus,
  val message: String,
)

interface DomainEnforcementBackend {
  suspend fun probe(): DomainCapabilityProbeResult
  suspend fun activate(config: DnsSettings, rules: List<DomainRule>): BackendActivationResult
  suspend fun updateRules(rules: List<DomainRule>): BackendActivationResult
  suspend fun stopAndRestore(): BackendRestoreResult
  fun observedStatus(): Flow<DomainEnforcementStatus>
}

interface TestNetworkPlatformBridge {
  suspend fun probeCapabilities(): DomainCapabilityProbeResult
  suspend fun readPreferTestNetworks(): Result<Boolean?> = Result.success(null)
  suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean>
  suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?)
  suspend fun isDatapathReady(): Result<Unit> =
    Result.failure(UnsupportedOperationException("Test TUN datapath readiness has not been verified."))
  suspend fun startTestTunDatapath(
    dnsConfig: DnsSettings,
    filterEngine: DomainFilterEngine,
    onPacketOutcome: (allowed: Boolean, reason: DomainDropOrSkipReason, hostname: String, protocol: String, ruleId: String?, clientMac: String?) -> Unit,
  ): Result<String>
  suspend fun stopTestTunDatapath(): Result<Unit>
}

/**
 * Default safe non-mutating backend (`Config Only`).
 * Persists presets & domain rules accurately and always truthfully reports `NOT_ENFORCED`.
 */
class ConfigOnlyDomainBackend(
  private val probeFn: suspend () -> DomainCapabilityProbeResult,
) : DomainEnforcementBackend {
  private val _status = MutableStateFlow(DomainEnforcementStatus())

  override suspend fun probe(): DomainCapabilityProbeResult = probeFn()

  override suspend fun activate(config: DnsSettings, rules: List<DomainRule>): BackendActivationResult {
    val enabledCount = rules.count { it.enabled }
    val status =
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.CONFIG_ONLY,
        effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
        state =
          if (config.preset == DnsPreset.SYSTEM && enabledCount == 0) DomainEnforcementState.NOT_ENFORCED
          else DomainEnforcementState.SAVED,
        active = false,
        partialCoverage = false,
        reasonCode = "CONFIG_ONLY_SAVED",
        summary =
          if (config.preset == DnsPreset.SYSTEM && enabledCount == 0) {
            "Not enforced. Config Only mode stores DNS/domain rules without mutating hotspot routing."
          } else {
            "Saved — not enforced. Config Only mode stores DNS/domain rules ($enabledCount enabled) without mutating hotspot routing."
          },
      )
    _status.value = status
    return BackendActivationResult(ok = true, status = status)
  }

  override suspend fun updateRules(rules: List<DomainRule>): BackendActivationResult {
    val enabledCount = rules.count { it.enabled }
    val next =
      _status.value.copy(
        state = if (enabledCount > 0) DomainEnforcementState.SAVED else DomainEnforcementState.NOT_ENFORCED,
        testedClientLabel = null,
        summary =
          if (enabledCount > 0) {
            "Saved — not enforced ($enabledCount enabled rule(s) stored)."
          } else {
            "Not enforced ($enabledCount enabled rule(s) stored)."
          },
      )
    _status.value = next
    return BackendActivationResult(ok = true, status = next)
  }

  override suspend fun stopAndRestore(): BackendRestoreResult {
    val restored =
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.CONFIG_ONLY,
        effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
        state = DomainEnforcementState.NOT_ENFORCED,
        active = false,
        reasonCode = "RESTORED_DEFAULT",
        summary = "Not enforced. System default state active.",
      )
    _status.value = restored
    return BackendRestoreResult(ok = true, status = restored, message = restored.summary)
  }

  override fun observedStatus(): Flow<DomainEnforcementStatus> = _status.asStateFlow()
}

/**
 * Guarded Samsung Native DNS/Domain backend.
 * Never assumes a Samsung setter works: refuses honestly with `UNSUPPORTED` unless the Stage B probe
 * observes a verified, authorized OEM setter.
 */
class SamsungNativeDnsBackend(
  private val probeFn: suspend () -> DomainCapabilityProbeResult,
) : DomainEnforcementBackend {
  private val _status =
    MutableStateFlow(
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.SAMSUNG_NATIVE_DNS,
        effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
        state = DomainEnforcementState.UNSUPPORTED,
        active = false,
        reasonCode = "SAMSUNG_NATIVE_NOT_VERIFIED",
        summary = "Unsupported: Samsung SemWifiManager does not expose a verified hotspot DNS/domain setter.",
      )
    )

  override suspend fun probe(): DomainCapabilityProbeResult = probeFn()

  override suspend fun activate(config: DnsSettings, rules: List<DomainRule>): BackendActivationResult {
    val cap = probeFn()
    if (!cap.samsungNativeDnsSupported) {
      val unsupported =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.SAMSUNG_NATIVE_DNS,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.UNSUPPORTED,
          active = false,
          reasonCode = "SAMSUNG_NATIVE_UNSUPPORTED",
          summary = "Unsupported: no authorized SemWifiManager hotspot DNS or domain-blocking setter on this firmware.",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = unsupported
      return BackendActivationResult(
        ok = false,
        status = unsupported,
        errorCode = "SAMSUNG_NATIVE_UNSUPPORTED",
        errorMessage = unsupported.summary,
      )
    }
    // Even if a setter appears via reflection, require explicit on-device client verification before claiming VERIFIED_FROM_CLIENT.
    val degraded =
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.SAMSUNG_NATIVE_DNS,
        effectiveBackend = DomainEnforcementMode.SAMSUNG_NATIVE_DNS,
        state = DomainEnforcementState.DEGRADED,
        active = false,
        reasonCode = "SAMSUNG_NATIVE_UNVERIFIED_ON_CLIENT",
        summary = "Candidate method discovered (${cap.semWifiDnsMethods.firstOrNull().orEmpty()}), pending client verification.",
        lastCheckedAtMs = System.currentTimeMillis(),
      )
    _status.value = degraded
    return BackendActivationResult(
      ok = false,
      status = degraded,
      errorCode = "CLIENT_VERIFICATION_REQUIRED",
      errorMessage = degraded.summary,
    )
  }

  override suspend fun updateRules(rules: List<DomainRule>): BackendActivationResult =
    BackendActivationResult(ok = false, status = _status.value, errorCode = "SAMSUNG_NATIVE_UNSUPPORTED", errorMessage = _status.value.summary)

  override suspend fun stopAndRestore(): BackendRestoreResult =
    BackendRestoreResult(ok = true, status = _status.value, message = "No Samsung native DNS overrides to restore.")

  override fun observedStatus(): Flow<DomainEnforcementStatus> = _status.asStateFlow()
}

/**
 * Guarded experimental Test Network TUN datapath adapted from Shizzy Luna 2.
 * Never activates without explicit opt-in & confirmation; preserves Tailscale/VPN by checking coexistence
 * and writing a persistent rollback journal before mutating `setPreferTestNetworks`.
 */
class TestTunDomainBackend(
  private val platformBridge: TestNetworkPlatformBridge,
  private val filterEngine: DomainFilterEngine,
  private val isOptInConfirmed: () -> Boolean,
) : DomainEnforcementBackend {
  private val inspectedCounter = AtomicLong(0L)
  private val blockedCounter = AtomicLong(0L)
  private val skippedCounter = AtomicLong(0L)
  private var rollbackPendingState: Boolean = false
  private var savedPreviousPreferTestNetworks: Boolean? = null
  private var activeBackendSessionId: String? = null

  private val _status =
    MutableStateFlow(
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
        effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
        state = DomainEnforcementState.NOT_ENFORCED,
        active = false,
        reasonCode = "OPT_IN_REQUIRED",
        summary = "Test Network TUN disabled by default. Explicit opt-in & confirmation required.",
      )
    )

  override suspend fun probe(): DomainCapabilityProbeResult = platformBridge.probeCapabilities()

  fun isRollbackPending(): Boolean = rollbackPendingState

  override suspend fun activate(config: DnsSettings, rules: List<DomainRule>): BackendActivationResult {
    if (!isOptInConfirmed()) {
      val deniedStatus =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.NOT_ENFORCED,
          active = false,
          reasonCode = "OPT_IN_REQUIRED",
          summary = "Test Network TUN requires explicit user opt-in and restart confirmation before mutating tethering routing.",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = deniedStatus
      return BackendActivationResult(
        ok = false,
        status = deniedStatus,
        errorCode = "OPT_IN_REQUIRED",
        errorMessage = deniedStatus.summary,
      )
    }

    val cap = platformBridge.probeCapabilities()
    if (!cap.testNetworkSupported || !cap.setPreferTestNetworksSupported) {
      val unsupported =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.UNSUPPORTED,
          active = false,
          reasonCode = "TEST_NETWORK_API_UNAVAILABLE",
          summary = "Unsupported: TestNetworkManager or TetheringManager.setPreferTestNetworks unavailable in current UID (${cap.executionUid}).",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = unsupported
      return BackendActivationResult(
        ok = false,
        status = unsupported,
        errorCode = "TEST_NETWORK_API_UNAVAILABLE",
        errorMessage = unsupported.summary,
      )
    }

    if (cap.tailscaleActive) {
      val conflict =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.DEGRADED,
          active = false,
          tailscaleConflictDetected = true,
          reasonCode = "TAILSCALE_VPN_COEXISTENCE_GUARD",
          summary = "Degraded: active VPN/Tailscale (${cap.tailscaleInterfaces.joinToString(", ")}) detected. Aborted Test TUN activation to preserve external VPN connectivity.",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = conflict
      return BackendActivationResult(
        ok = false,
        status = conflict,
        errorCode = "TAILSCALE_VPN_CONFLICT",
        errorMessage = conflict.summary,
      )
    }

    val readyRes = runCatching { platformBridge.isDatapathReady() }.getOrElse { Result.failure(it) }
    if (readyRes.isFailure) {
      val reason = readyRes.exceptionOrNull()?.message ?: "Test Network TUN datapath is not implemented/verified."
      val unavailable =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.UNSUPPORTED,
          active = false,
          reasonCode = "TEST_TUN_DATAPATH_NOT_READY",
          summary = "Saved — not enforced. $reason (setPreferTestNetworks was not modified).",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = unavailable
      return BackendActivationResult(
        ok = false,
        status = unavailable,
        errorCode = "TEST_TUN_DATAPATH_NOT_READY",
        errorMessage = unavailable.summary,
      )
    }

    if (rollbackPendingState) {
      val blocked =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.DEGRADED,
          active = false,
          rollbackPending = true,
          reasonCode = "ROLLBACK_PENDING",
          summary = "Rollback pending from a previous operation. Stop & restore cleanly before re-enabling.",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = blocked
      return BackendActivationResult(
        ok = false,
        status = blocked,
        errorCode = "ROLLBACK_PENDING",
        errorMessage = blocked.summary,
      )
    }

    // Read real prior preferTestNetworks state before mutating; refuse if unknown!
    val prevReadRes = runCatching { platformBridge.readPreferTestNetworks() }.getOrElse { Result.failure(it) }
    val priorPrefer = prevReadRes.getOrNull()
    if (prevReadRes.isFailure || priorPrefer == null) {
      val err = prevReadRes.exceptionOrNull()?.message ?: "Prior preferTestNetworks state is unreadable."
      val unknownState =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.UNSUPPORTED,
          active = false,
          reasonCode = "PREFER_TEST_NETWORKS_STATE_UNKNOWN",
          summary = "Saved — not enforced. Refusing to toggle preferTestNetworks because prior state could not be read ($err).",
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = unknownState
      return BackendActivationResult(
        ok = false,
        status = unknownState,
        errorCode = "PREFER_TEST_NETWORKS_STATE_UNKNOWN",
        errorMessage = unknownState.summary,
      )
    }

    // Record rollback journal with the verified prior state BEFORE toggling setPreferTestNetworks
    savedPreviousPreferTestNetworks = priorPrefer
    platformBridge.saveRollbackJournal(pending = true, previousPreferTestNetworks = priorPrefer)
    val preferRes = runCatching { platformBridge.setPreferTestNetworks(true) }.getOrElse { Result.failure(it) }
    if (preferRes.isFailure) {
      val err = preferRes.exceptionOrNull()?.message ?: "setPreferTestNetworks failed"
      val rollbackRes = runCatching { platformBridge.setPreferTestNetworks(priorPrefer) }.getOrElse { Result.failure(it) }
      val rolledBackClean = rollbackRes.isSuccess
      rollbackPendingState = !rolledBackClean
      if (rolledBackClean) {
        savedPreviousPreferTestNetworks = null
        platformBridge.saveRollbackJournal(pending = false, previousPreferTestNetworks = null)
      } else {
        platformBridge.saveRollbackJournal(pending = true, previousPreferTestNetworks = priorPrefer)
      }
      val failed =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.DEGRADED,
          active = false,
          rollbackPending = !rolledBackClean,
          reasonCode = if (rolledBackClean) "PREFER_TEST_NETWORKS_FAILED" else "PREFER_TEST_NETWORKS_ROLLBACK_PENDING",
          summary =
            if (rolledBackClean) {
              "Failed to set preferTestNetworks(true): $err. Restored prior value ($priorPrefer)."
            } else {
              "Failed to set preferTestNetworks(true): $err. Rollback pending (${rollbackRes.exceptionOrNull()?.message ?: "restore failed"})."
            },
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = failed
      return BackendActivationResult(
        ok = false,
        status = failed,
        errorCode = if (rolledBackClean) "PREFER_TEST_NETWORKS_FAILED" else "ROLLBACK_PENDING",
        errorMessage = failed.summary,
      )
    }

    val datapathRes =
      runCatching {
        platformBridge.startTestTunDatapath(
          dnsConfig = config,
          filterEngine = filterEngine,
        ) { allowed, reason, hostname, protocol, ruleId, clientMac ->
          val inspected = inspectedCounter.incrementAndGet()
          if (!allowed) blockedCounter.incrementAndGet()
          else if (reason != DomainDropOrSkipReason.NONE) skippedCounter.incrementAndGet()
          filterEngine.recordEventIfOptedIn(
            ruleId = ruleId,
            normalizedDomain = hostname,
            scopeLabel = clientMac ?: "GLOBAL",
            protocol = protocol,
            outcome = if (allowed) reason.code else "REFUSED_${reason.code}",
            engine = "TEST_TUN_SHIZZY_PORT",
          )
          _status.value =
            _status.value.copy(
              inspectedPackets = inspected,
              blockedPackets = blockedCounter.get(),
              skippedPackets = skippedCounter.get(),
              lastReasonCode = reason.code,
            )
        }
      }.getOrElse { Result.failure(it) }

    if (datapathRes.isFailure) {
      val stopRes = runCatching { platformBridge.stopTestTunDatapath() }.getOrElse { Result.failure(it) }
      val rollbackRes = runCatching { platformBridge.setPreferTestNetworks(priorPrefer) }.getOrElse { Result.failure(it) }
      val rolledBackClean = stopRes.isSuccess && rollbackRes.isSuccess
      rollbackPendingState = !rolledBackClean
      if (rolledBackClean) {
        savedPreviousPreferTestNetworks = null
        platformBridge.saveRollbackJournal(pending = false, previousPreferTestNetworks = null)
      } else {
        platformBridge.saveRollbackJournal(pending = true, previousPreferTestNetworks = priorPrefer)
      }
      val err = datapathRes.exceptionOrNull()?.message ?: "TUN startup failed"
      val rolledBack =
        DomainEnforcementStatus(
          configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.DEGRADED,
          active = false,
          rollbackPending = !rolledBackClean,
          reasonCode = if (rolledBackClean) "TUN_START_FAILED_ROLLED_BACK" else "TUN_START_FAILED_ROLLBACK_PENDING",
          summary =
            if (rolledBackClean) {
              "Test TUN startup failed ($err); restored preferTestNetworks=$priorPrefer without modifying Pause Sharing."
            } else {
              "Test TUN startup failed ($err); rollback pending because cleanup failed (stop=${stopRes.isSuccess}, restore=${rollbackRes.isSuccess})."
            },
          lastCheckedAtMs = System.currentTimeMillis(),
        )
      _status.value = rolledBack
      return BackendActivationResult(
        ok = false,
        status = rolledBack,
        errorCode = if (rolledBackClean) "TUN_START_FAILED" else "ROLLBACK_PENDING",
        errorMessage = rolledBack.summary,
      )
    }

    val ifaceSummary = datapathRes.getOrDefault("testtun")
    val isWifiSharing = cap.upstreamMode.equals("WIFI_SHARING", ignoreCase = true)
    val sessionId = java.util.UUID.randomUUID().toString().take(12)
    activeBackendSessionId = sessionId
    val applied =
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
        effectiveBackend = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
        state = if (isWifiSharing) DomainEnforcementState.DEGRADED else DomainEnforcementState.APPLIED_TO_HOTSPOT,
        active = true,
        partialCoverage = isWifiSharing,
        rollbackPending = false,
        appliedGenerationId = filterEngine.currentSnapshot().generationId,
        backendSessionId = sessionId,
        reasonCode = if (isWifiSharing) "PARTIAL_WIFI_SHARING_COVERAGE" else "TEST_TUN_APPLIED_UNVERIFIED_CLIENT",
        summary =
          if (isWifiSharing) {
            "Applied on $ifaceSummary, but upstream is WIFI_SHARING — partial coverage possible; verify from connected client."
          } else {
            "Applied to hotspot via $ifaceSummary. Run client DNS verification to confirm client enforcement."
          },
        lastCheckedAtMs = System.currentTimeMillis(),
        inspectedPackets = inspectedCounter.get(),
        blockedPackets = blockedCounter.get(),
        skippedPackets = skippedCounter.get(),
      )
    _status.value = applied
    return BackendActivationResult(ok = true, status = applied)
  }

  override suspend fun updateRules(rules: List<DomainRule>): BackendActivationResult {
    // Atomic rule snapshot is read directly by datapath via DomainFilterEngine
    val next = _status.value.copy(appliedGenerationId = filterEngine.currentSnapshot().generationId)
    _status.value = next
    return BackendActivationResult(ok = true, status = next)
  }

  override suspend fun stopAndRestore(): BackendRestoreResult {
    val stopRes = runCatching { platformBridge.stopTestTunDatapath() }.getOrElse { Result.failure(it) }
    val restoreTarget = savedPreviousPreferTestNetworks
    val restorePrefRes =
      if (restoreTarget != null) {
        runCatching { platformBridge.setPreferTestNetworks(restoreTarget) }.getOrElse { Result.failure(it) }
      } else {
        // Nothing was mutated by this session (or journal lacks prior state): avoid blindly writing false
        Result.failure(IllegalStateException("Previous preferTestNetworks value is unknown."))
      }
    val clean = stopRes.isSuccess && (restoreTarget == null && !rollbackPendingState || restorePrefRes.isSuccess)
    rollbackPendingState = !clean
    if (clean) {
      savedPreviousPreferTestNetworks = null
      activeBackendSessionId = null
      platformBridge.saveRollbackJournal(pending = false, previousPreferTestNetworks = null)
    } else {
      platformBridge.saveRollbackJournal(pending = true, previousPreferTestNetworks = restoreTarget)
    }
    val status =
      DomainEnforcementStatus(
        configuredMode = DomainEnforcementMode.TEST_TUN_SHIZZY_PORT,
        effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
        state = if (clean) DomainEnforcementState.NOT_ENFORCED else DomainEnforcementState.DEGRADED,
        active = false,
        rollbackPending = !clean,
        reasonCode = if (clean) "STOPPED_AND_RESTORED" else "RESTORE_PENDING",
        summary =
          if (clean) {
            if (restoreTarget != null) {
              "Test Network TUN stopped cleanly and setPreferTestNetworks($restoreTarget) restored."
            } else {
              "Test Network TUN stopped cleanly; no prior preferTestNetworks change to revert."
            }
          } else {
            "Rollback pending: cleanup failed (stop=${stopRes.isSuccess}, restore=${restorePrefRes.isSuccess})."
          },
        lastCheckedAtMs = System.currentTimeMillis(),
        inspectedPackets = inspectedCounter.get(),
        blockedPackets = blockedCounter.get(),
        skippedPackets = skippedCounter.get(),
      )
    _status.value = status
    return BackendRestoreResult(ok = clean, status = status, message = status.summary)
  }

  override fun observedStatus(): Flow<DomainEnforcementStatus> = _status.asStateFlow()

  companion object {
    /**
     * Evaluates a single raw TUN IP packet through `DnsWirePacketParser`, `DomainFilterEngine`,
     * and `DnsRefusedResponseBuilder` + optional TLS SNI / HTTP Host classifier.
     * Returns a synthesized REFUSED packet if DNS should be refused, or `dropPayload=true` if Host/SNI blocked.
     */
    fun processOutboundPacket(
      packet: ByteArray,
      length: Int,
      filterEngine: DomainFilterEngine,
      clientMac: String?,
      isHotspotClientTraffic: Boolean,
    ): PacketProcessResult {
      val dnsParsed = DnsWirePacketParser.parseIpPacket(packet, length)
      if (dnsParsed.isDnsCandidate) {
        val q = dnsParsed.query
          ?: return PacketProcessResult(
            forwardToUpstream = true,
            reason = DomainDropOrSkipReason.DNS_PARSE_ERROR,
            protocol = "DNS",
          )
        val decision =
          filterEngine.evaluateDnsQuery(
            hostname = q.normalizedQName,
            isHotspotClientTraffic = isHotspotClientTraffic,
            clientMac = clientMac,
          )
        if (!decision.allowed) {
          val refused =
            if (q.protocol == 17) {
              DnsRefusedResponseBuilder.buildRefusedResponse(packet, length, q)
            } else {
              null
            }
          return PacketProcessResult(
            forwardToUpstream = false,
            refusedReplyPacket = refused,
            reason = decision.reason,
            hostname = q.normalizedQName,
            protocol = if (q.protocol == 6) "DNS_TCP" else "DNS_UDP",
            ruleId = decision.matchedRule?.id,
          )
        }
        return PacketProcessResult(
          forwardToUpstream = true,
          reason = decision.reason,
          hostname = q.normalizedQName,
          protocol = if (q.protocol == 6) "DNS_TCP" else "DNS_UDP",
        )
      }

      // Bounded plaintext TCP payload inspection for TLS SNI / HTTP Host
      if (length > 40) {
        val ver = (packet[0].toInt() ushr 4) and 0x0F
        val ipLen = if (ver == 4) (packet[0].toInt() and 0x0F) * 4 else 40
        val proto = if (ver == 4) packet[9].toInt() and 0xFF else packet[6].toInt() and 0xFF
        if (proto == 6 && ipLen + 20 <= length) {
          val tcpHdrLen = ((packet[ipLen + 12].toInt() ushr 4) and 0x0F) * 4
          val payloadOff = ipLen + tcpHdrLen
          if (tcpHdrLen >= 20 && payloadOff < length) {
            val slice = packet.copyOfRange(payloadOff, length)
            val extracted = ConnectionHostnameClassifier.extractHostname(slice, slice.size)
            if (extracted != null) {
              val decision =
                filterEngine.evaluateHostname(
                  hostname = extracted.normalizedHostname,
                  isHotspotClientTraffic = isHotspotClientTraffic,
                  clientMac = clientMac,
                )
              if (!decision.allowed) {
                return PacketProcessResult(
                  forwardToUpstream = false,
                  reason = decision.reason,
                  hostname = extracted.normalizedHostname,
                  protocol = extracted.source.name,
                  ruleId = decision.matchedRule?.id,
                )
              }
            }
          }
        }
      }

      return PacketProcessResult(forwardToUpstream = true)
    }

    /**
     * Relays a single UDP/53 query payload safely to an upstream DNS IPv4 literal socket.
     */
    fun forwardUdpDnsPayload(
      dnsQueryPayload: ByteArray,
      upstreamServerIp: String,
      timeoutMs: Int = 2500,
    ): ByteArray? =
      runCatching {
        DatagramSocket().use { sock ->
          sock.soTimeout = timeoutMs
          val addr = InetAddress.getByName(upstreamServerIp)
          sock.send(DatagramPacket(dnsQueryPayload, dnsQueryPayload.size, addr, 53))
          val buf = ByteArray(4096)
          val resp = DatagramPacket(buf, buf.size)
          sock.receive(resp)
          buf.copyOf(resp.length)
        }
      }.getOrNull()
  }

  data class PacketProcessResult(
    val forwardToUpstream: Boolean,
    val refusedReplyPacket: ByteArray? = null,
    val reason: DomainDropOrSkipReason = DomainDropOrSkipReason.NONE,
    val hostname: String = "",
    val protocol: String = "PACKET",
    val ruleId: String? = null,
  )
}

/**
 * Coordinates a single active `DomainEnforcementBackend` at a time and handles
 * startup/stop rollback recovery without ever auto-selecting disruptive backends.
 */
class DomainEnforcementCoordinator(
  private val configOnlyBackend: ConfigOnlyDomainBackend,
  private val samsungNativeBackend: SamsungNativeDnsBackend,
  private val testTunBackend: TestTunDomainBackend,
) {
  private val opMutex = Mutex()
  private var activeBackend: DomainEnforcementBackend = configOnlyBackend
  private var activeBackendMode: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY
  private val _status = MutableStateFlow(DomainEnforcementStatus())
  val status: Flow<DomainEnforcementStatus> = _status.asStateFlow()

  fun currentStatus(): DomainEnforcementStatus = _status.value

  suspend fun setRollbackPendingStatus(reason: String) {
    opMutex.withLock {
      _status.value =
        _status.value.copy(
          effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
          state = DomainEnforcementState.DEGRADED,
          active = false,
          rollbackPending = true,
          reasonCode = "ROLLBACK_PENDING",
          summary = reason,
          lastCheckedAtMs = System.currentTimeMillis(),
        )
    }
  }

  suspend fun startOrApply(
    requestedMode: DomainEnforcementMode,
    dnsConfig: DnsSettings,
    rules: List<DomainRule>,
  ): BackendActivationResult =
    opMutex.withLock {
      if (_status.value.rollbackPending && requestedMode != DomainEnforcementMode.CONFIG_ONLY) {
        val blocked =
          _status.value.copy(
            configuredMode = requestedMode,
            active = false,
            rollbackPending = true,
            reasonCode = "ROLLBACK_PENDING",
          )
        _status.value = blocked
        return@withLock BackendActivationResult(
          ok = false,
          status = blocked,
          errorCode = "ROLLBACK_PENDING",
          errorMessage = blocked.summary,
        )
      }
      // Mutual exclusion: stop any prior non-config backend before switching
      if (activeBackend !== configOnlyBackend && requestedMode != activeBackendMode) {
        val stopRes = activeBackend.stopAndRestore()
        if (!stopRes.ok || stopRes.status.rollbackPending) {
          _status.value = stopRes.status
          return@withLock BackendActivationResult(
            ok = false,
            status = stopRes.status,
            errorCode = "ROLLBACK_PENDING",
            errorMessage = stopRes.message,
          )
        }
        activeBackend = configOnlyBackend
        activeBackendMode = DomainEnforcementMode.CONFIG_ONLY
      }
      val resolvedBackendMode =
        when (requestedMode) {
          DomainEnforcementMode.AUTO -> {
            val cap = configOnlyBackend.probe()
            if (cap.samsungNativeDnsSupported) DomainEnforcementMode.SAMSUNG_NATIVE_DNS
            else DomainEnforcementMode.CONFIG_ONLY // Never auto-select Test TUN!
          }
          else -> requestedMode
        }

      val targetBackend: DomainEnforcementBackend =
        when (resolvedBackendMode) {
          DomainEnforcementMode.SAMSUNG_NATIVE_DNS -> samsungNativeBackend
          DomainEnforcementMode.TEST_TUN_SHIZZY_PORT -> testTunBackend
          DomainEnforcementMode.CONFIG_ONLY,
          DomainEnforcementMode.AUTO -> configOnlyBackend
        }

      val result = targetBackend.activate(dnsConfig, rules)
      if (result.ok && result.status.active) {
        activeBackend = targetBackend
        activeBackendMode = resolvedBackendMode
      } else {
        activeBackend = configOnlyBackend
        activeBackendMode = DomainEnforcementMode.CONFIG_ONLY
      }
      _status.value = result.status
      result
    }

  suspend fun updateRulesOnly(rules: List<DomainRule>): BackendActivationResult =
    opMutex.withLock {
      val res = activeBackend.updateRules(rules)
      // Invalidate any prior client verification when rules change
      val invalidated =
        if (res.status.state == DomainEnforcementState.VERIFIED_FROM_CLIENT) {
          res.status.copy(
            state = if (res.status.active) DomainEnforcementState.APPLIED_TO_HOTSPOT else DomainEnforcementState.SAVED,
            testedClientLabel = null,
          )
        } else {
          res.status.copy(testedClientLabel = null)
        }
      _status.value = invalidated
      res.copy(status = invalidated)
    }

  suspend fun stopAndRestore(): BackendRestoreResult =
    opMutex.withLock {
      val res = activeBackend.stopAndRestore()
      if (res.ok && !res.status.rollbackPending) {
        activeBackend = configOnlyBackend
        activeBackendMode = DomainEnforcementMode.CONFIG_ONLY
      }
      _status.value = res.status
      res
    }

  fun markClientVerified(clientLabel: String, checkedAtMs: Long) {
    val cur = _status.value
    if (cur.active) {
      _status.value =
        cur.copy(
          state = DomainEnforcementState.VERIFIED_FROM_CLIENT,
          testedClientLabel = clientLabel,
          lastCheckedAtMs = checkedAtMs,
        )
    }
  }

  fun invalidateClientVerification() {
    val cur = _status.value
    if (cur.testedClientLabel != null || cur.state == DomainEnforcementState.VERIFIED_FROM_CLIENT) {
      _status.value =
        cur.copy(
          state = if (cur.active) DomainEnforcementState.APPLIED_TO_HOTSPOT else cur.state,
          testedClientLabel = null,
        )
    }
  }
}
