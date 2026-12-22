package com.example.dns

import android.content.Context
import com.example.logging.StructuredDiagnosticLogger
import com.example.shizuku.ISoftApPrivilegedService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.Locale

data class DnsDomainMutationResult(
  val ok: Boolean,
  val httpStatus: Int = 200,
  val errorCode: String? = null,
  val errorMessage: String? = null,
  val uiState: DnsDomainUiState,
)

/**
 * Shared Stage A/B/C controller for DNS presets, atomic DomainFilterEngine rules,
 * read-only capability probing, Host-vs-Client DNS testing, and pluggable enforcement backends.
 * Used identically by Android ViewModel and REST API v1 (`HotspotPolicyBackend`).
 */
class DnsDomainController(
  private val context: Context,
  private val store: DnsDomainPolicyStore = DnsDomainPolicyStore(context),
  private val logger: StructuredDiagnosticLogger = StructuredDiagnosticLogger(),
  private val activeServiceProvider: () -> ISoftApPrivilegedService?,
  private val upstreamModeProvider: () -> String = { "UNKNOWN" },
  private val hasConnectedClientsProvider: () -> Boolean = { false },
  private val onUiStateChanged: (DnsDomainUiState) -> Unit,
) {
  val filterEngine = DomainFilterEngine()
  private val opMutex = Mutex()
  @Volatile
  private var state = DnsDomainUiState()

  private val bridge =
    object : TestNetworkPlatformBridge {
      override suspend fun probeCapabilities(): DomainCapabilityProbeResult =
        probeCapabilitiesInternal()

      override suspend fun setPreferTestNetworks(prefer: Boolean): Result<Boolean> =
        withContext(Dispatchers.IO) {
          val svc =
            activeServiceProvider()
              ?: return@withContext Result.failure(
                IllegalStateException("Shizuku UserService is not bound."),
              )
          val raw =
            runCatching { svc.setTestNetworkTetheringPreference(prefer) }
              .getOrElse { return@withContext Result.failure(it) }
          val obj = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
          if (obj.optBoolean("ok", false)) {
            Result.success(prefer)
          } else {
            Result.failure(
              IllegalStateException(obj.optString("error", "setPreferTestNetworks($prefer) failed")),
            )
          }
        }

      override suspend fun saveRollbackJournal(pending: Boolean, previousPreferTestNetworks: Boolean?) {
        store.saveRollbackJournal(pending, previousPreferTestNetworks)
      }

      override suspend fun isDatapathReady(): Result<Unit> =
        Result.failure(
          UnsupportedOperationException(
            "Test TUN live socket/datapath handoff requires on-device TestNetworkManager TUN FD verification before claiming active packet capture.",
          ),
        )

      override suspend fun startTestTunDatapath(
        dnsConfig: DnsSettings,
        filterEngine: DomainFilterEngine,
        onPacketOutcome: (Boolean, DomainDropOrSkipReason, String, String, String?, String?) -> Unit,
      ): Result<String> {
        val svc = activeServiceProvider()
          ?: return Result.failure(IllegalStateException("Shizuku UserService is not bound."))
        val capRaw = withContext(Dispatchers.IO) { runCatching { svc.probeDomainDnsCapabilities() }.getOrNull() }
        val capObj = capRaw?.let { runCatching { JSONObject(it) }.getOrNull() }
        val testNetSupported = capObj?.optBoolean("testNetworkSupported", false) == true
        if (!testNetSupported) {
          return Result.failure(
            UnsupportedOperationException(
              "TestNetworkManager TUN datapath unavailable on current execution context; cannot attach packet loop without root/TestApi privilege.",
            ),
          )
        }
        return Result.failure(
          UnsupportedOperationException(
            "Test TUN live socket/datapath handoff requires on-device TestNetworkManager TUN FD verification before claiming active packet capture.",
          ),
        )
      }

      override suspend fun stopTestTunDatapath(): Result<Unit> = Result.success(Unit)
    }

  private val configOnlyBackend = ConfigOnlyDomainBackend { probeCapabilitiesInternal() }
  private val samsungNativeBackend = SamsungNativeDnsBackend { probeCapabilitiesInternal() }
  private val testTunBackend =
    TestTunDomainBackend(
      platformBridge = bridge,
      filterEngine = filterEngine,
      isOptInConfirmed = { state.testTunOptInConfirmed },
    )
  private val coordinator =
    DomainEnforcementCoordinator(
      configOnlyBackend = configOnlyBackend,
      samsungNativeBackend = samsungNativeBackend,
      testTunBackend = testTunBackend,
    )

  fun currentState(): DnsDomainUiState = state

  suspend fun initialize() {
    opMutex.withLock {
      val persisted = store.loadState()
      filterEngine.eventLoggingOptIn = persisted.eventLoggingOptIn
      val snap = filterEngine.replaceAllRules(persisted.globalBlockingEnabled, persisted.rules)
      var rollbackStillPending = false
      var rollbackReason: String? = null
      if (persisted.rollbackPending) {
        val restoreTarget = persisted.previousPreferTestNetworks
        if (restoreTarget == null) {
          rollbackStillPending = true
          rollbackReason = "Rollback pending: prior preferTestNetworks value is unknown; refusing blind reset to false."
          logger.logInfo("DNS_ROLLBACK_ERROR", rollbackReason)
          store.saveRollbackJournal(pending = true, previousPreferTestNetworks = null)
        } else {
          logger.logInfo("DNS_ROLLBACK", "Recovering pending Test Network rollback to previousPreferTestNetworks=$restoreTarget.")
          val rollbackRes = runCatching { bridge.setPreferTestNetworks(restoreTarget) }.getOrElse { Result.failure(it) }
          if (rollbackRes.isSuccess) {
            store.saveRollbackJournal(pending = false, previousPreferTestNetworks = null)
          } else {
            rollbackStillPending = true
            rollbackReason = "Rollback pending: failed to restore preferTestNetworks=$restoreTarget (${rollbackRes.exceptionOrNull()?.message ?: "unknown"})."
            logger.logInfo("DNS_ROLLBACK_ERROR", rollbackReason)
            store.saveRollbackJournal(pending = true, previousPreferTestNetworks = restoreTarget)
          }
        }
      }
      val cap = probeCapabilitiesInternal()
      val initialStatus =
        when {
          rollbackStillPending -> {
            val msg = rollbackReason ?: "Rollback pending from previous session."
            coordinator.setRollbackPendingStatus(msg)
            coordinator.currentStatus().copy(configuredMode = persisted.enforcementMode)
          }
          persisted.enforcementMode == DomainEnforcementMode.CONFIG_ONLY ->
            configOnlyBackend.activate(persisted.dnsSettings, snap.rules).status
          else ->
            DomainEnforcementStatus(
              configuredMode = persisted.enforcementMode,
              effectiveBackend = DomainEnforcementMode.CONFIG_ONLY,
              state = DomainEnforcementState.NOT_ENFORCED,
              active = false,
              reasonCode = "STARTUP_SAFE_DEFAULT",
              summary = "Configured — not enforced. Experimental routing is never auto-started at launch.",
            )
        }
      updateStateLocked(
        state.copy(
          dnsSettings = persisted.dnsSettings,
          globalBlockingEnabled = snap.globalEnabled,
          rules = snap.rules,
          ruleGenerationId = snap.generationId,
          enforcementMode = persisted.enforcementMode,
          testTunOptInConfirmed = persisted.testTunOptInConfirmed,
          eventLoggingOptIn = persisted.eventLoggingOptIn,
          capabilityProbe = cap,
          enforcementStatus = initialStatus,
          recentEvents = filterEngine.recentEvents(),
        ),
      )
    }
  }

  suspend fun probeCapabilities(): DomainCapabilityProbeResult =
    opMutex.withLock {
      val cap = probeCapabilitiesInternal()
      updateStateLocked(state.copy(capabilityProbe = cap))
      cap
    }

  suspend fun updateDnsConfig(
    preset: DnsPreset,
    customPrimaryIpv4: String = "",
    customSecondaryIpv4: String = "",
    customPrimaryIpv6: String = "",
    customSecondaryIpv6: String = "",
    caller: String = "UI",
  ): DnsDomainMutationResult =
    opMutex.withLock {
      val candidate =
        DnsSettings(
          preset = preset,
          customPrimaryIpv4 = customPrimaryIpv4,
          customSecondaryIpv4 = customSecondaryIpv4,
          customPrimaryIpv6 = customPrimaryIpv6,
          customSecondaryIpv6 = customSecondaryIpv6,
          updatedAtMs = System.currentTimeMillis(),
        )
      val validation = candidate.validate()
      if (!validation.valid || validation.normalizedSettings == null) {
        val err = validation.errorMessage ?: "Invalid DNS configuration"
        updateStateLocked(state.copy(lastValidationError = err))
        return@withLock DnsDomainMutationResult(
          ok = false,
          httpStatus = 400,
          errorCode = "INVALID_DNS_CONFIG",
          errorMessage = err,
          uiState = state,
        )
      }
      val normalized = validation.normalizedSettings
      store.saveDnsSettings(normalized)
      filterEngine.recordEventIfOptedIn(
        ruleId = null,
        normalizedDomain = normalized.displaySummary(),
        scopeLabel = "CONFIG",
        protocol = "DNS_CONFIG",
        outcome = "SAVED_BY_${caller.uppercase(Locale.US)}",
        engine = state.enforcementStatus.effectiveBackend.wireName,
        forceConfigAudit = true,
      )
      coordinator.invalidateClientVerification()
      val nextStatus =
        if (state.enforcementStatus.active) {
          coordinator.startOrApply(state.enforcementMode, normalized, state.rules).status
        } else {
          configOnlyBackend.activate(normalized, state.rules).status
        }
      updateStateLocked(
        state.copy(
          dnsSettings = normalized,
          enforcementStatus = nextStatus,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = null,
        ),
      )
      logger.logInfo("DNS_CONFIG", "caller=$caller preset=${normalized.preset.wireName} ipv4=${normalized.effectiveIpv4Servers()}")
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  suspend fun restoreSystemDns(caller: String = "UI"): DnsDomainMutationResult =
    opMutex.withLock {
      val restoredDns = DnsSettings(preset = DnsPreset.SYSTEM, updatedAtMs = System.currentTimeMillis())
      store.saveDnsSettings(restoredDns)
      val restoreRes = coordinator.stopAndRestore()
      store.saveEnforcementPreferences(
        mode = DomainEnforcementMode.CONFIG_ONLY,
        testTunOptInConfirmed = state.testTunOptInConfirmed,
        eventLoggingOptIn = state.eventLoggingOptIn,
      )
      filterEngine.recordEventIfOptedIn(
        ruleId = null,
        normalizedDomain = "SYSTEM_DEFAULT",
        scopeLabel = "CONFIG",
        protocol = "DNS_CONFIG",
        outcome = "RESTORED_SYSTEM_BY_${caller.uppercase(Locale.US)}",
        engine = "CONFIG_ONLY",
        forceConfigAudit = true,
      )
      updateStateLocked(
        state.copy(
          dnsSettings = restoredDns,
          enforcementMode = DomainEnforcementMode.CONFIG_ONLY,
          enforcementStatus = restoreRes.status,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = null,
        ),
      )
      logger.logInfo("DNS_RESTORE", "caller=$caller restored system default DNS and stopped enforcement.")
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  suspend fun runDnsTest(
    target: DnsTestTarget,
    hostnameRaw: String = "example.com",
  ): DnsTestResult {
    val hostInput = hostnameRaw.ifBlank { "example.com" }
    val norm = DomainNormalizer.validateAndNormalize(hostInput)
    val nowMs = System.currentTimeMillis()
    if (!norm.isValid) {
      val failed =
        DnsTestResult(
          ok = false,
          target = target,
          targetLabel = target.label,
          testedServers = state.dnsSettings.effectiveIpv4Servers(),
          hostname = hostInput,
          scopeNote = "Validation failed before executing DNS check.",
          errorMessage = norm.errorReason,
          checkedAtMs = nowMs,
        )
      opMutex.withLock { updateStateLocked(state.copy(lastDnsTest = failed)) }
      return failed
    }
    val host = norm.normalizedDomain
    val curSettings = state.dnsSettings
    val servers = curSettings.effectiveIpv4Servers()

    val res =
      when (target) {
        DnsTestTarget.HOST_RESOLVER -> {
          val startNs = System.nanoTime()
          val lookupResult =
            withContext(Dispatchers.IO) {
              if (servers.isNotEmpty() && curSettings.preset != DnsPreset.SYSTEM) {
                resolveViaUdp53(host, servers.first())
                  .map { ips -> ips to servers }
              } else {
                runCatching {
                  InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.distinct()
                }.map { ips -> ips to listOf("System Resolver") }
              }
            }
          val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
          lookupResult.fold(
            onSuccess = { (ips, usedServers) ->
              DnsTestResult(
                ok = ips.isNotEmpty(),
                target = DnsTestTarget.HOST_RESOLVER,
                targetLabel = "Host Device Resolver (${curSettings.preset.label})",
                testedServers = usedServers,
                hostname = host,
                resolvedAddresses = ips,
                latencyMs = elapsedMs,
                scopeNote =
                  "Tested from host Android app/resolver only. Does NOT verify hotspot client DNS enforcement unless an active backend applies to clients.",
                errorMessage = if (ips.isEmpty()) "No DNS answers returned" else null,
                checkedAtMs = nowMs,
              )
            },
            onFailure = { t ->
              DnsTestResult(
                ok = false,
                target = DnsTestTarget.HOST_RESOLVER,
                targetLabel = "Host Device Resolver (${curSettings.preset.label})",
                testedServers = if (servers.isNotEmpty()) servers else listOf("System Resolver"),
                hostname = host,
                latencyMs = elapsedMs,
                scopeNote = "Tested from host Android device only.",
                errorMessage = "${t.javaClass.simpleName}: ${t.message}",
                checkedAtMs = nowMs,
              )
            },
          )
        }
        DnsTestTarget.HOTSPOT_CLIENT_DNS -> {
          val enf = state.enforcementStatus
          val hasClients = hasConnectedClientsProvider()
          when {
            !enf.active ->
              DnsTestResult(
                ok = false,
                target = DnsTestTarget.HOTSPOT_CLIENT_DNS,
                targetLabel = "Hotspot Client DNS Check",
                testedServers = servers,
                hostname = host,
                scopeNote =
                  "Not enforced: backend is ${enf.effectiveBackendLabel} (${enf.state.label}). Host resolver checks cannot verify connected hotspot clients.",
                errorMessage = "No active hotspot DNS enforcement backend.",
                checkedAtMs = nowMs,
              )
            !hasClients ->
              DnsTestResult(
                ok = false,
                target = DnsTestTarget.HOTSPOT_CLIENT_DNS,
                targetLabel = "Hotspot Client DNS Check",
                testedServers = servers,
                hostname = host,
                scopeNote = "No connected hotspot clients detected to verify against.",
                errorMessage = "Connect a hotspot client to run client DNS verification.",
                checkedAtMs = nowMs,
              )
            else -> {
              // Presence of an associated client alone never proves DNS filtering is enforced.
              DnsTestResult(
                ok = false,
                target = DnsTestTarget.HOTSPOT_CLIENT_DNS,
                targetLabel = "Hotspot Client DNS Check",
                testedServers = servers,
                hostname = host,
                scopeNote =
                  "Unverified: backend ${enf.effectiveBackendLabel} reports active with connected client(s), " +
                    "but no client-observed DNS query result has been recorded. Run lookup directly on a connected client.",
                errorMessage = "Client-side DNS query observation required to verify enforcement.",
                checkedAtMs = nowMs,
              )
            }
          }
        }
      }

    opMutex.withLock {
      val updatedStatus =
        if (target == DnsTestTarget.HOST_RESOLVER) {
          // Host resolver lookups never prove or overwrite active hotspot backend enforcement status.
          state.enforcementStatus
        } else {
          state.enforcementStatus.copy(lastCheckedAtMs = res.checkedAtMs)
        }
      updateStateLocked(
        state.copy(
          lastDnsTest = res,
          enforcementStatus = updatedStatus,
        ),
      )
    }
    return res
  }

  suspend fun setGlobalBlockingEnabled(enabled: Boolean, caller: String = "UI"): DnsDomainMutationResult =
    opMutex.withLock {
      val snap = filterEngine.setGlobalEnabled(enabled)
      store.saveDomainSnapshot(snap.globalEnabled, snap.rules)
      filterEngine.recordEventIfOptedIn(
        ruleId = null,
        normalizedDomain = if (enabled) "GLOBAL_ENABLED" else "GLOBAL_DISABLED",
        scopeLabel = "GLOBAL",
        protocol = "POLICY",
        outcome = "TOGGLED_BY_${caller.uppercase(Locale.US)}",
        engine = state.enforcementStatus.effectiveBackend.wireName,
        forceConfigAudit = true,
      )
      val nextStatus = coordinator.updateRulesOnly(snap.rules).status
      updateStateLocked(
        state.copy(
          globalBlockingEnabled = snap.globalEnabled,
          rules = snap.rules,
          ruleGenerationId = snap.generationId,
          enforcementStatus = nextStatus,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = null,
        ),
      )
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  suspend fun addDomainRule(
    rawDomain: String,
    matchMode: DomainMatchMode = DomainMatchMode.INCLUDE_SUBDOMAINS,
    scope: DomainRuleScope = DomainRuleScope.GLOBAL,
    clientMac: String? = null,
    enabled: Boolean = true,
    caller: String = "UI",
  ): DnsDomainMutationResult =
    opMutex.withLock {
      val res =
        filterEngine.addRule(
          rawDomain = rawDomain,
          matchMode = matchMode,
          scope = scope,
          clientMac = clientMac,
          enabled = enabled,
        )
      res.fold(
        onSuccess = { rule ->
          val snap = filterEngine.currentSnapshot()
          store.saveDomainSnapshot(snap.globalEnabled, snap.rules)
          filterEngine.recordEventIfOptedIn(
            ruleId = rule.id,
            normalizedDomain = rule.normalizedDomain,
            scopeLabel = rule.clientMac ?: rule.scope.wireName,
            protocol = "RULE_ADD",
            outcome = "ADDED_BY_${caller.uppercase(Locale.US)}",
            engine = state.enforcementStatus.effectiveBackend.wireName,
            forceConfigAudit = true,
          )
          val nextStatus = coordinator.updateRulesOnly(snap.rules).status
          updateStateLocked(
            state.copy(
              globalBlockingEnabled = snap.globalEnabled,
              rules = snap.rules,
              ruleGenerationId = snap.generationId,
              enforcementStatus = nextStatus,
              recentEvents = filterEngine.recentEvents(),
              lastValidationError = null,
            ),
          )
          DnsDomainMutationResult(ok = true, httpStatus = 201, uiState = state)
        },
        onFailure = { err ->
          val msg = err.message ?: "Failed to add domain rule"
          updateStateLocked(state.copy(lastValidationError = msg))
          DnsDomainMutationResult(
            ok = false,
            httpStatus = if (err is IllegalStateException) 409 else 400,
            errorCode = "INVALID_DOMAIN_RULE",
            errorMessage = msg,
            uiState = state,
          )
        },
      )
    }

  suspend fun updateDomainRule(
    ruleId: String,
    rawDomain: String? = null,
    matchMode: DomainMatchMode? = null,
    enabled: Boolean? = null,
    scope: DomainRuleScope? = null,
    clientMac: String? = null,
    caller: String = "UI",
  ): DnsDomainMutationResult =
    opMutex.withLock {
      val res = filterEngine.updateRule(ruleId, rawDomain, matchMode, enabled, scope, clientMac)
      res.fold(
        onSuccess = { rule ->
          val snap = filterEngine.currentSnapshot()
          store.saveDomainSnapshot(snap.globalEnabled, snap.rules)
          filterEngine.recordEventIfOptedIn(
            ruleId = rule.id,
            normalizedDomain = rule.normalizedDomain,
            scopeLabel = rule.clientMac ?: rule.scope.wireName,
            protocol = "RULE_UPDATE",
            outcome = "UPDATED_BY_${caller.uppercase(Locale.US)}",
            engine = state.enforcementStatus.effectiveBackend.wireName,
            forceConfigAudit = true,
          )
          val nextStatus = coordinator.updateRulesOnly(snap.rules).status
          updateStateLocked(
            state.copy(
              rules = snap.rules,
              ruleGenerationId = snap.generationId,
              enforcementStatus = nextStatus,
              recentEvents = filterEngine.recentEvents(),
              lastValidationError = null,
            ),
          )
          DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
        },
        onFailure = { err ->
          val msg = err.message ?: "Failed to update domain rule"
          val status = if (err is NoSuchElementException) 404 else 400
          updateStateLocked(state.copy(lastValidationError = msg))
          DnsDomainMutationResult(
            ok = false,
            httpStatus = status,
            errorCode = if (status == 404) "RULE_NOT_FOUND" else "INVALID_DOMAIN_RULE",
            errorMessage = msg,
            uiState = state,
          )
        },
      )
    }

  suspend fun deleteDomainRule(ruleId: String, caller: String = "UI"): DnsDomainMutationResult =
    opMutex.withLock {
      val deleted = filterEngine.deleteRule(ruleId)
      if (!deleted) {
        return@withLock DnsDomainMutationResult(
          ok = false,
          httpStatus = 404,
          errorCode = "RULE_NOT_FOUND",
          errorMessage = "Rule '$ruleId' not found.",
          uiState = state,
        )
      }
      val snap = filterEngine.currentSnapshot()
      store.saveDomainSnapshot(snap.globalEnabled, snap.rules)
      filterEngine.recordEventIfOptedIn(
        ruleId = ruleId,
        normalizedDomain = ruleId,
        scopeLabel = "POLICY",
        protocol = "RULE_DELETE",
        outcome = "DELETED_BY_${caller.uppercase(Locale.US)}",
        engine = state.enforcementStatus.effectiveBackend.wireName,
        forceConfigAudit = true,
      )
      val nextStatus = coordinator.updateRulesOnly(snap.rules).status
      updateStateLocked(
        state.copy(
          rules = snap.rules,
          ruleGenerationId = snap.generationId,
          enforcementStatus = nextStatus,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = null,
        ),
      )
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  suspend fun importRulesJson(rawJson: String, caller: String = "UI"): DnsDomainMutationResult =
    opMutex.withLock {
      val res = filterEngine.importRulesJson(rawJson)
      res.fold(
        onSuccess = {
          val snap = filterEngine.currentSnapshot()
          store.saveDomainSnapshot(snap.globalEnabled, snap.rules)
          val nextStatus = coordinator.updateRulesOnly(snap.rules).status
          updateStateLocked(
            state.copy(
              globalBlockingEnabled = snap.globalEnabled,
              rules = snap.rules,
              ruleGenerationId = snap.generationId,
              enforcementStatus = nextStatus,
              lastValidationError = null,
            ),
          )
          DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
        },
        onFailure = { err ->
          val msg = err.message ?: "Import failed"
          updateStateLocked(state.copy(lastValidationError = msg))
          DnsDomainMutationResult(
            ok = false,
            httpStatus = 400,
            errorCode = "INVALID_IMPORT_JSON",
            errorMessage = msg,
            uiState = state,
          )
        },
      )
    }

  suspend fun startEnforcement(
    requestedMode: DomainEnforcementMode,
    optInConfirmed: Boolean,
    caller: String = "UI",
  ): DnsDomainMutationResult =
    opMutex.withLock {
      if (requestedMode == DomainEnforcementMode.TEST_TUN_SHIZZY_PORT && !optInConfirmed) {
        updateStateLocked(
          state.copy(
            lastValidationError = "Explicit opt-in confirmation required before starting Test Network TUN.",
          ),
        )
        return@withLock DnsDomainMutationResult(
          ok = false,
          httpStatus = 409,
          errorCode = "OPT_IN_REQUIRED",
          errorMessage = "Explicit opt-in confirmation is required before enabling Test Network TUN.",
          uiState = state,
        )
      }
      store.saveEnforcementPreferences(
        mode = requestedMode,
        testTunOptInConfirmed = optInConfirmed || state.testTunOptInConfirmed,
        eventLoggingOptIn = state.eventLoggingOptIn,
      )
      updateStateLocked(
        state.copy(
          enforcementMode = requestedMode,
          testTunOptInConfirmed = optInConfirmed || state.testTunOptInConfirmed,
          pendingTestTunStartConfirm = false,
        ),
      )
      val activation = coordinator.startOrApply(requestedMode, state.dnsSettings, state.rules)
      filterEngine.recordEventIfOptedIn(
        ruleId = null,
        normalizedDomain = requestedMode.wireName,
        scopeLabel = "ENFORCEMENT",
        protocol = "START",
        outcome = if (activation.ok) activation.status.state.wireName else (activation.errorCode ?: "FAILED"),
        engine = activation.status.effectiveBackend.wireName,
        forceConfigAudit = true,
      )
      updateStateLocked(
        state.copy(
          enforcementStatus = activation.status,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = activation.errorMessage,
        ),
      )
      logger.logInfo(
        "DOMAIN_ENFORCEMENT_START",
        "caller=$caller requested=${requestedMode.wireName} ok=${activation.ok} effective=${activation.status.effectiveBackend.wireName} state=${activation.status.state.wireName}",
      )
      DnsDomainMutationResult(
        ok = activation.ok,
        httpStatus = if (activation.ok) 200 else 409,
        errorCode = activation.errorCode,
        errorMessage = activation.errorMessage,
        uiState = state,
      )
    }

  suspend fun stopEnforcement(caller: String = "UI"): DnsDomainMutationResult =
    opMutex.withLock {
      val restore = coordinator.stopAndRestore()
      store.saveEnforcementPreferences(
        mode = DomainEnforcementMode.CONFIG_ONLY,
        testTunOptInConfirmed = state.testTunOptInConfirmed,
        eventLoggingOptIn = state.eventLoggingOptIn,
      )
      filterEngine.recordEventIfOptedIn(
        ruleId = null,
        normalizedDomain = "STOP_AND_RESTORE",
        scopeLabel = "ENFORCEMENT",
        protocol = "STOP",
        outcome = "STOPPED_BY_${caller.uppercase(Locale.US)}",
        engine = "CONFIG_ONLY",
        forceConfigAudit = true,
      )
      updateStateLocked(
        state.copy(
          enforcementMode = DomainEnforcementMode.CONFIG_ONLY,
          enforcementStatus = restore.status,
          recentEvents = filterEngine.recentEvents(),
          lastValidationError = null,
        ),
      )
      DnsDomainMutationResult(ok = restore.ok, httpStatus = 200, uiState = state)
    }

  suspend fun setEventLoggingOptIn(optIn: Boolean): DnsDomainMutationResult =
    opMutex.withLock {
      filterEngine.eventLoggingOptIn = optIn
      store.saveEnforcementPreferences(
        mode = state.enforcementMode,
        testTunOptInConfirmed = state.testTunOptInConfirmed,
        eventLoggingOptIn = optIn,
      )
      updateStateLocked(state.copy(eventLoggingOptIn = optIn))
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  suspend fun clearEvents(): DnsDomainMutationResult =
    opMutex.withLock {
      filterEngine.clearEvents()
      updateStateLocked(state.copy(recentEvents = emptyList()))
      DnsDomainMutationResult(ok = true, httpStatus = 200, uiState = state)
    }

  private suspend fun probeCapabilitiesInternal(): DomainCapabilityProbeResult {
    val svc = activeServiceProvider()
    if (svc == null) {
      return DomainCapabilityProbeResult(
        probedAtMs = System.currentTimeMillis(),
        executionUid = android.os.Process.myUid(),
        upstreamMode = upstreamModeProvider(),
        recommendedBackend = DomainEnforcementMode.CONFIG_ONLY,
        summary = "Shizuku UserService not bound; running read-only fallback probe in app UID.",
        notes = listOf("Bind Shizuku UID 2000 service to inspect Samsung SemWifiManager and TestNetworkManager."),
      )
    }
    val raw = withContext(Dispatchers.IO) { runCatching { svc.probeDomainDnsCapabilities() }.getOrNull() }
      ?: return DomainCapabilityProbeResult(
        probedAtMs = System.currentTimeMillis(),
        upstreamMode = upstreamModeProvider(),
        summary = "Capability IPC probe returned null.",
      )
    val obj = runCatching { JSONObject(raw) }.getOrNull()
      ?: return DomainCapabilityProbeResult(
        probedAtMs = System.currentTimeMillis(),
        upstreamMode = upstreamModeProvider(),
        summary = "Capability IPC probe returned invalid JSON.",
      )
    fun jsonStringList(key: String): List<String> {
      val arr = obj.optJSONArray(key) ?: return emptyList()
      return buildList { for (i in 0 until arr.length()) add(arr.optString(i)) }.filter { it.isNotBlank() }
    }
    return DomainCapabilityProbeResult(
      probedAtMs = obj.optLong("probedAtMs", System.currentTimeMillis()),
      executionUid = obj.optInt("executionUid", android.os.Process.myUid()),
      semWifiDnsMethods = jsonStringList("semWifiDnsMethods"),
      tetherResolverMethods = jsonStringList("tetherResolverMethods"),
      samsungNativeDnsSupported = obj.optBoolean("samsungNativeDnsSupported", false),
      testNetworkSupported = obj.optBoolean("testNetworkSupported", false),
      setPreferTestNetworksSupported = obj.optBoolean("setPreferTestNetworksSupported", false),
      startStopTetheringSupported = obj.optBoolean("startStopTetheringSupported", false),
      pauseReadbackAvailableInTestMode = obj.optBoolean("pauseReadbackAvailableInTestMode", false),
      canReceiveTetheredQueries = obj.optBoolean("canReceiveTetheredQueries", false),
      canReplyToClients = obj.optBoolean("canReplyToClients", false),
      canForwardAllowedQueries = obj.optBoolean("canForwardAllowedQueries", false),
      canAttributeClients = obj.optBoolean("canAttributeClients", false),
      canSafelyTearDown = obj.optBoolean("canSafelyTearDown", false),
      missingPrerequisite = obj.optString("missingPrerequisite", "").takeIf { it.isNotBlank() && it != "null" },
      checkedLocation = obj.optString("checkedLocation", "").takeIf { it.isNotBlank() && it != "null" },
      upstreamMode = obj.optString("upstreamMode", upstreamModeProvider()),
      upstreamInterfaces = jsonStringList("upstreamInterfaces"),
      downstreamInterface = obj.optString("downstreamInterface", "").takeIf { it.isNotBlank() && it != "null" },
      tailscaleActive = obj.optBoolean("tailscaleActive", false),
      tailscaleInterfaces = jsonStringList("tailscaleInterfaces"),
      recommendedBackend =
        DomainEnforcementMode.fromWire(obj.optString("recommendedBackend"))
          ?: DomainEnforcementMode.CONFIG_ONLY,
      summary = obj.optString("summary", "Read-only capability probe completed."),
      notes = jsonStringList("notes"),
    )
  }

  private fun resolveViaUdp53(hostname: String, serverIp: String): Result<List<String>> =
    runCatching {
      val labels = hostname.split('.').filter { it.isNotEmpty() }
      val qnameBytes =
        buildList<Byte> {
          for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            add(bytes.size.toByte())
            bytes.forEach { add(it) }
          }
          add(0)
        }.toByteArray()
      val packetLen = 12 + qnameBytes.size + 4
      val buf = ByteBuffer.allocate(packetLen)
      buf.putShort(0x4242.toShort()) // txId
      buf.putShort(0x0100.toShort()) // RD=1
      buf.putShort(1.toShort()) // QDCOUNT=1
      buf.putShort(0.toShort())
      buf.putShort(0.toShort())
      buf.putShort(0.toShort())
      buf.put(qnameBytes)
      buf.putShort(1.toShort()) // QTYPE A
      buf.putShort(1.toShort()) // QCLASS IN
      val query = buf.array()
      DatagramSocket().use { socket ->
        socket.soTimeout = 2500
        val serverAddr = InetAddress.getByName(serverIp)
        socket.send(DatagramPacket(query, query.size, serverAddr, 53))
        val rx = ByteArray(1024)
        val respPacket = DatagramPacket(rx, rx.size)
        socket.receive(respPacket)
        val len = respPacket.length
        if (len < 12) throw IllegalStateException("Short DNS response ($len bytes)")
        val rcode = rx[3].toInt() and 0x0F
        if (rcode != 0) throw IllegalStateException("DNS server returned RCODE=$rcode")
        val anCount = ((rx[6].toInt() and 0xFF) shl 8) or (rx[7].toInt() and 0xFF)
        if (anCount == 0) {
          emptyList()
        } else {
          // Best-effort extraction of A records after question section
          var cursor = 12
          while (cursor < len && (rx[cursor].toInt() and 0xFF) != 0) {
            val l = rx[cursor].toInt() and 0xFF
            if ((l and 0xC0) == 0xC0) {
              cursor += 2
              break
            }
            cursor += 1 + l
          }
          if (cursor < len && (rx[cursor].toInt() and 0xFF) == 0) cursor++
          cursor += 4 // QTYPE + QCLASS
          val ips = mutableListOf<String>()
          var i = 0
          while (i < anCount && cursor + 12 <= len) {
            val nameByte = rx[cursor].toInt() and 0xFF
            cursor += if ((nameByte and 0xC0) == 0xC0) 2 else {
              var c = cursor
              while (c < len && (rx[c].toInt() and 0xFF) != 0) c += 1 + (rx[c].toInt() and 0xFF)
              (c - cursor) + 1
            }
            if (cursor + 10 > len) break
            val rrType = ((rx[cursor].toInt() and 0xFF) shl 8) or (rx[cursor + 1].toInt() and 0xFF)
            val rdLen = ((rx[cursor + 8].toInt() and 0xFF) shl 8) or (rx[cursor + 9].toInt() and 0xFF)
            cursor += 10
            if (cursor + rdLen > len) break
            if (rrType == 1 && rdLen == 4) {
              ips.add(
                "${rx[cursor].toInt() and 0xFF}.${rx[cursor + 1].toInt() and 0xFF}.${rx[cursor + 2].toInt() and 0xFF}.${rx[cursor + 3].toInt() and 0xFF}",
              )
            }
            cursor += rdLen
            i++
          }
          ips.distinct()
        }
      }
    }

  private fun updateStateLocked(next: DnsDomainUiState) {
    state = next
    onUiStateChanged(next)
  }
}
