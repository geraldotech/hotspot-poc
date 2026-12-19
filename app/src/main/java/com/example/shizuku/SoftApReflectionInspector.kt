package com.example.shizuku

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.MacAddress
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process
import android.util.Log
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.net.NetworkInterface
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure-reflection SoftAP / Samsung MHS / Tethering probe & policy executor.
 * Runs identically in the unprivileged app process OR inside the Shizuku UserService UID.
 */
class SoftApReflectionInspector(rawContext: Context?) {

  private val resolvedExec: ResolvedExecutionContext = ShellContextResolver.resolve(rawContext)
  private val context: Context? = resolvedExec.context
  private val wifiManagerResolution: Pair<WifiManager?, String> =
    ShellContextResolver.resolveWifiManager(resolvedExec)
  private val wifiManager: WifiManager? = wifiManagerResolution.first
  private val wifiManagerNote: String = wifiManagerResolution.second
  private val wifiManagerOpPackage: String =
    ShellContextResolver.extractWifiManagerOpPackage(wifiManager)

  private val connectivityManagerResolution: Pair<ConnectivityManager?, String> =
    ShellContextResolver.resolveConnectivityManager(resolvedExec)
  private val connectivityManager: ConnectivityManager? = connectivityManagerResolution.first
  private val connectivityManagerNote: String = connectivityManagerResolution.second
  private val connectivityManagerOpPackage: String =
    ShellContextResolver.extractFieldOpPackage(
      ConnectivityManager::class.java,
      connectivityManager,
      "mContext",
    )

  private val pauseInspector: SamsungPauseSharingInspector =
    SamsungPauseSharingInspector(
      resolvedExec = resolvedExec,
      wifiManager = wifiManager,
      connectivityManager = connectivityManager,
    )

  private val mainExecutor = Executor { runnable -> runnable.run() }

  private val registeredProxyRef = AtomicReference<Any?>(null)
  private val lastCallbackAtMs = AtomicLong(0L)
  private val lastCallbackApState = AtomicInteger(-1)
  private val lastCapabilityForceDisconnect = AtomicReference<Boolean?>(null)
  private val lastCapabilityMaxClients = AtomicReference<Int?>(null)
  private val blockedCallbackSupported = AtomicReference(false)

  private val liveClientsByMac = ConcurrentHashMap<String, ClientRecord>()
  private val blockedAttemptTimestamps = ConcurrentHashMap<String, Long>()
  private val recentInfoBands = CopyOnWriteArrayList<String>()
  private val recentCallbackEvents = ConcurrentLinkedDeque<JSONObject>()

  data class ClientRecord(
    val mac: String,
    val discoverySource: String,
    val apInstance: String?,
    val lastSeenAtMs: Long,
    val detectedName: String? = null,
  )

  fun getExecutionIdentityJson(): String =
    JSONObject()
      .put("ok", true)
      .put("uid", Process.myUid())
      .put("pid", Process.myPid())
      .put("rawContextPackage", resolvedExec.rawContextPackage)
      .put("rawContextOpPackage", resolvedExec.rawContextOpPackage)
      .put("resolvedPackage", resolvedExec.resolvedPackage)
      .put("resolvedOpPackage", resolvedExec.resolvedOpPackage)
      .put("attributionPackage", resolvedExec.attributionPackage)
      .put("attributionUid", resolvedExec.attributionUid ?: JSONObject.NULL)
      .put("wifiManagerOpPackage", wifiManagerOpPackage)
      .put("connectivityManagerOpPackage", connectivityManagerOpPackage)
      .put("resolutionNote", "${resolvedExec.resolutionNote} | $wifiManagerNote | $connectivityManagerNote")
      .toString()

  fun inspectNativePauseCapabilitiesJson(): String = pauseInspector.inspectCapabilitiesJson()

  fun capturePauseDiagnosticStateJson(tag: String): String = pauseInspector.captureStateSnapshotJson(tag)

  fun invokeNativePauseSharingJson(
    targetMac: String,
    pause: Boolean,
    overrideMethodSpecJson: String,
  ): String = pauseInspector.invokeNativePauseSharingJson(targetMac, pause, overrideMethodSpecJson)

  fun probePerClientNativeLimitJson(
    targetMac: String,
    limitType: String,
    rawValue: Long,
  ): String = pauseInspector.probePerClientNativeLimitJson(targetMac, limitType, rawValue)

  fun probeGlobalHotspotQuotaJson(
    action: String,
    rawLimitValue: Long,
  ): String = pauseInspector.probeGlobalHotspotQuotaJson(action, rawLimitValue)

  fun probeDomainDnsCapabilitiesJson(): String =
    DomainDnsCapabilityInspector.probeCapabilitiesJson(
      context = context,
      connectivityManager = connectivityManager,
      pauseInspector = pauseInspector,
    )

  fun setTestNetworkTetheringPreferenceJson(preferTestNetworks: Boolean): String =
    DomainDnsCapabilityInspector.setPreferTestNetworksJson(
      context = context,
      prefer = preferTestNetworks,
    )

  fun registerObservers() {
    runCatching { registerObserversInternal() }
    runCatching { pauseInspector.registerSemWifiTelemetryCallbacks() }
  }

  private fun registerObserversInternal() {
    val wm = wifiManager ?: throw IllegalStateException("WifiManager system service unavailable")
    if (registeredProxyRef.get() != null) return
    val callbackClass = Class.forName("android.net.wifi.WifiManager\$SoftApCallback")
    val proxy =
      Proxy.newProxyInstance(callbackClass.classLoader, arrayOf(callbackClass)) { p, method, args ->
        when (method.name) {
          "equals" -> p === args?.firstOrNull()
          "hashCode" -> System.identityHashCode(p)
          "toString" -> "SoftApCallbackProxy@${System.identityHashCode(p)}"
          "onStateChanged" -> {
            val state = (args?.getOrNull(0) as? Int) ?: -1
            val prev = lastCallbackApState.getAndSet(state)
            val now = System.currentTimeMillis()
            lastCallbackAtMs.set(now)
            if (prev != state) {
              enqueueEvent("SOFTAP_STATE", "SoftApCallback.onStateChanged state=${mapApIntToString(state)} ($state)")
            }
            if (state == 11 || state == 14) {
              liveClientsByMac.clear()
            }
            null
          }
          "onConnectedClientsChanged" -> {
            lastCallbackAtMs.set(System.currentTimeMillis())
            handleConnectedClientsChanged(args)
            null
          }
          "onCapabilityChanged" -> {
            lastCallbackAtMs.set(System.currentTimeMillis())
            handleCapabilityChanged(args?.getOrNull(0))
            null
          }
          "onInfoChanged" -> {
            lastCallbackAtMs.set(System.currentTimeMillis())
            handleInfoChanged(args?.getOrNull(0))
            null
          }
          "onBlockedClientConnecting" -> {
            lastCallbackAtMs.set(System.currentTimeMillis())
            blockedCallbackSupported.set(true)
            handleBlockedClientConnecting(args)
            null
          }
          else -> null
        }
      }
    try {
      val registerMethod =
        wm.javaClass.getMethod("registerSoftApCallback", Executor::class.java, callbackClass)
      registerMethod.invoke(wm, mainExecutor, proxy)
      registeredProxyRef.set(proxy)
    } catch (t: Throwable) {
      throw unwrapInvocationTarget(t)
    }
  }

  fun unregisterObservers() {
    val wm = wifiManager ?: return
    val proxy = registeredProxyRef.getAndSet(null) ?: return
    runCatching {
      val callbackClass = Class.forName("android.net.wifi.WifiManager\$SoftApCallback")
      val unregisterMethod = wm.javaClass.getMethod("unregisterSoftApCallback", callbackClass)
      unregisterMethod.invoke(wm, proxy)
    }
  }

  fun probeEnvironmentAndCapabilitiesJson(): String {
    val root = JSONObject()
    val execUid = Process.myUid()
    root.put("env", buildEnvironmentJson(execUid))

    val inventory = JSONArray()
    val capabilities = JSONArray()

    // 1. Check critical Android permissions held by current execution UID
    val permissionsToCheck =
      listOf(
        "android.permission.NETWORK_SETTINGS",
        "android.permission.OVERRIDE_WIFI_CONFIG",
        "android.permission.MAINLINE_NETWORK_STACK",
        "android.permission.TETHER_PRIVILEGED",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_WIFI_STATE",
      )
    val grantedPerms = mutableSetOf<String>()
    permissionsToCheck.forEach { perm ->
      try {
        val granted =
          context?.checkPermission(perm, Process.myPid(), execUid) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) grantedPerms.add(perm)
        inventory.put(
          JSONObject()
            .put("apiName", "Permission: ${perm.substringAfterLast('.')}")
            .put("executionUid", execUid)
            .put("outcome", if (granted) "GRANTED" else "DENIED")
            .put("permissionOrException", perm)
            .put("notes", "Checked via Context.checkPermission for uid=$execUid"),
        )
      } catch (t: Throwable) {
        val rootCause = unwrapInvocationTarget(t)
        inventory.put(
          JSONObject()
            .put("apiName", "Permission: ${perm.substringAfterLast('.')}")
            .put("executionUid", execUid)
            .put("outcome", "FAILURE")
            .put("permissionOrException", "${rootCause.javaClass.simpleName}: ${rootCause.message}")
            .put("notes", "Context.checkPermission failed for uid=$execUid")
            .put("stackTrace", Log.getStackTraceString(rootCause)),
        )
      }
    }

    // 2. Probe WifiManager.getWifiApState()
    val apStateResult = probeWifiApState(execUid, inventory)

    // 3. Probe WifiManager.registerSoftApCallback() -> CLIENT_DISCOVERY & BLOCKED_ATTEMPT_CALLBACK
    val callbackProbe = probeSoftApCallbackRegistration(execUid, inventory)

    // 4. Probe WifiManager.getSoftApConfiguration() -> READ_SOFTAP_CONFIG
    val readConfigProbe = probeReadSoftApConfig(execUid, inventory)

    // 5. Probe SoftApConfiguration.Builder client control methods & setSoftApConfiguration -> WRITE_CLIENT_POLICY
    val writePolicyProbe =
      probeWriteClientPolicy(
        execUid,
        grantedPerms,
        readConfigProbe.status == "SUPPORTED_AND_AUTHORIZED",
        inventory,
      )

    // 6. Probe SoftApCapability & force disconnect methods -> FORCE_DISCONNECT
    val forceDisconnectProbe = probeForceDisconnect(execUid, inventory)

    // 7. Probe Samsung SemWifiManager & TetheringManager for OEM differences
    probeSamsungSemWifiManager(execUid, inventory)
    probeTetheringManager(execUid, inventory)

    capabilities.put(callbackProbe.toJson())
    capabilities.put(readConfigProbe.toJson())
    capabilities.put(writePolicyProbe.toJson())
    capabilities.put(forceDisconnectProbe.toJson())
    capabilities.put(
      CapabilityResult(
        name = "BLOCKED_ATTEMPT_CALLBACK",
        status =
          when {
            callbackProbe.status == "SUPPORTED_AND_AUTHORIZED" &&
              hasMethod(
                "android.net.wifi.WifiManager\$SoftApCallback",
                "onBlockedClientConnecting",
              ) -> "SUPPORTED_AND_AUTHORIZED"
            callbackProbe.status == "SUPPORTED_BUT_PERMISSION_DENIED" ->
              "SUPPORTED_BUT_PERMISSION_DENIED"
            else -> "UNSUPPORTED"
          },
        executionUid = execUid,
        apiSurface = "SoftApCallback.onBlockedClientConnecting",
        detail =
          if (callbackProbe.status == "SUPPORTED_AND_AUTHORIZED") {
            "Callback method exists on framework SoftApCallback; observed events=${blockedAttemptTimestamps.size}"
          } else {
            "Requires SoftApCallback registration authorization."
          },
        exceptionSummary = callbackProbe.exceptionSummary,
        stackTrace = callbackProbe.stackTrace,
      ).toJson(),
    )

    root.put("capabilities", capabilities)
    root.put("apiInventory", inventory)
    root.put("hotspotState", apStateResult)
    root.put("configSummary", runCatching { readConfigSummaryJson() }.getOrElse { JSONObject().put("readable", false) })
    root.put("upstreamMode", detectUpstreamMode(execUid = execUid, inventory = inventory))
    root.put("globalQuota", runCatching { pauseInspector.readGlobalQuotaJson() }.getOrElse { JSONObject().put("readable", false) })
    return root.toString()
  }

  fun getHotspotSnapshotJson(): String {
    val root = JSONObject()
    val execUid = Process.myUid()
    root.put("executionUid", execUid)
    root.put("hotspotState", runCatching { resolveHotspotStateString() }.getOrDefault("UNKNOWN"))
    root.put("upstreamMode", detectUpstreamMode(execUid = execUid, inventory = null))
    root.put("lastCallbackAtMs", lastCallbackAtMs.get())
    val capForce = lastCapabilityForceDisconnect.get()
    if (capForce != null) {
      root.put("forceDisconnectSupported", capForce)
    } else {
      root.put("forceDisconnectSupported", JSONObject.NULL)
    }
    val maxCap = lastCapabilityMaxClients.get()
    if (maxCap != null) {
      root.put("maxSupportedClients", maxCap)
    } else {
      root.put("maxSupportedClients", JSONObject.NULL)
    }
    root.put(
      "configSummary",
      runCatching { readConfigSummaryJson() }.getOrElse { JSONObject().put("readable", false) },
    )

    // Also inspect Samsung SemWifiManager client list ONLY if authorized (never scan/ARP)
    val semClients = runCatching { readSemWifiClientsIfAuthorized() }.getOrDefault(emptyList())
    val merged = LinkedHashMap<String, ClientRecord>(liveClientsByMac)
    semClients.forEach { rec ->
      if (!merged.containsKey(rec.mac)) {
        merged[rec.mac] = rec
      }
    }

    val telemetryByMac =
      runCatching { pauseInspector.readClientTelemetryMap(merged.keys) }.getOrDefault(emptyMap())
    root.put("trafficCallbackStatus", pauseInspector.telemetry.getCallbackStatus())
    root.put("globalQuota", runCatching { pauseInspector.readGlobalQuotaJson() }.getOrElse { JSONObject().put("readable", false) })

    val clientsArray = JSONArray()
    merged.values.forEach { rec ->
      val tel = telemetryByMac[rec.mac.lowercase()]
      val isPaused = tel?.pausedByPlatform
      val detectedName = tel?.detectedName ?: rec.detectedName
      clientsArray.put(
        JSONObject()
          .put("mac", rec.mac)
          .put("detectedName", detectedName ?: JSONObject.NULL)
          .put("discoverySource", rec.discoverySource)
          .put("apInstance", rec.apInstance ?: JSONObject.NULL)
          .put("lastSeenAtMs", rec.lastSeenAtMs)
          .put("isPaused", isPaused ?: JSONObject.NULL)
          .put("matchedMacFormat", tel?.matchedMacFormat ?: JSONObject.NULL)
          .put("ipAddress", tel?.ipAddress ?: JSONObject.NULL)
          .put("txBytes", tel?.txBytes ?: JSONObject.NULL)
          .put("rxBytes", tel?.rxBytes ?: JSONObject.NULL)
          .put("totalBytes", tel?.totalBytes ?: JSONObject.NULL)
          .put("dataLimitRaw", tel?.dataLimitRaw ?: JSONObject.NULL)
          .put("timeLimitRaw", tel?.timeLimitRaw ?: JSONObject.NULL)
          .put("remainingTimeRaw", tel?.remainingTimeRaw ?: JSONObject.NULL)
          .put("telemetrySource", tel?.source ?: "Unavailable")
          .put("telemetrySummary", tel?.detailsSummary ?: "")
          .put("rawDetailsDump", tel?.rawDetailsDump ?: ""),
      )
    }
    root.put("clients", clientsArray)

    val blockedEvents = JSONArray()
    blockedAttemptTimestamps.forEach { (mac, ts) ->
      blockedEvents.put(JSONObject().put("mac", mac).put("timestampMs", ts))
    }
    root.put("blockedAttempts", blockedEvents)

    val eventsArr = JSONArray()
    var drained = 0
    while (drained < 50) {
      val ev = recentCallbackEvents.pollFirst() ?: break
      eventsArr.put(ev)
      drained++
    }
    root.put("events", eventsArr)
    return root.toString()
  }

  fun exportRawSoftApConfigBackupJson(): String {
    val wm = wifiManager ?: return errorJson("WifiManager unavailable")
    return try {
      val getMethod = wm.javaClass.getMethod("getSoftApConfiguration")
      val config = getMethod.invoke(wm) ?: return errorJson("getSoftApConfiguration() returned null")
      serializeSoftApConfig(config).put("ok", true).toString()
    } catch (t: Throwable) {
      val rootCause = unwrapInvocationTarget(t)
      errorJson("${rootCause.javaClass.simpleName}: ${rootCause.message}")
    }
  }

  fun applyClientPolicyJson(
    action: String,
    targetMac: String,
    desiredAllowedMacsJson: String,
    desiredBlockedMacsJson: String,
    enableClientControlByUser: Boolean,
  ): String {
    val wm = wifiManager ?: return policyFailureJson(action, "WifiManager unavailable")
    val parsedTarget =
      runCatching { MacAddress.fromString(targetMac) }.getOrNull()
        ?: return policyFailureJson(action, "Invalid target MAC address: $targetMac")
    val normalizedTarget = parsedTarget.toString().lowercase()

    val allowedList = parseMacList(desiredAllowedMacsJson)
    val blockedList = parseMacList(desiredBlockedMacsJson)

    return try {
      val getConfigMethod = wm.javaClass.getMethod("getSoftApConfiguration")
      val currentConfig =
        getConfigMethod.invoke(wm)
          ?: return policyFailureJson(action, "getSoftApConfiguration returned null")
      val previousHash = computeConfigHash(currentConfig)
      val currentClientControl =
        runCatching {
          currentConfig.javaClass.getMethod("isClientControlByUserEnabled").invoke(currentConfig) as? Boolean
        }.getOrNull() ?: false
      val effectiveClientControl = if (enableClientControlByUser) true else currentClientControl

      val configClass = Class.forName("android.net.wifi.SoftApConfiguration")
      val builderClass = Class.forName("android.net.wifi.SoftApConfiguration\$Builder")
      val builderCtor = builderClass.getConstructor(configClass)
      val builder = builderCtor.newInstance(currentConfig)

      invokeBuilderMethod(
        builderClass,
        builder,
        "setClientControlByUserEnabled",
        arrayOf(Boolean::class.javaPrimitiveType!!),
        arrayOf(effectiveClientControl),
      )
      invokeBuilderMethod(
        builderClass,
        builder,
        "setAllowedClientList",
        arrayOf(List::class.java),
        arrayOf(allowedList),
      )
      invokeBuilderMethod(
        builderClass,
        builder,
        "setBlockedClientList",
        arrayOf(List::class.java),
        arrayOf(blockedList),
      )

      val updatedConfig = builderClass.getMethod("build").invoke(builder)
      val setConfigMethod = wm.javaClass.getMethod("setSoftApConfiguration", configClass)
      val setResult = setConfigMethod.invoke(wm, updatedConfig)
      val apiAccepted = (setResult as? Boolean) ?: true

      if (!apiAccepted) {
        return JSONObject()
          .put("ok", false)
          .put("policyApplied", false)
          .put("policyPersisted", false)
          .put("action", action)
          .put("previousConfigHash", previousHash)
          .put("method", "WifiManager.setSoftApConfiguration")
          .put("error", "setSoftApConfiguration returned false")
          .put("forceDisconnectAttempted", false)
          .put("forceDisconnectSucceeded", false)
          .put("forceDisconnectNote", "Skipped because setSoftApConfiguration returned false")
          .toString()
      }

      if (action.equals("ALLOW", ignoreCase = true)) {
        blockedAttemptTimestamps.remove(normalizedTarget)
      }

      // Re-read SoftApConfiguration to independently verify persistence (do not assume setSoftApConfiguration == persisted)
      val persistedConfig = runCatching { getConfigMethod.invoke(wm) }.getOrNull()
      val persistedAllowed =
        if (persistedConfig != null) extractMacListFromConfig(persistedConfig, "getAllowedClientList").toSet()
        else emptySet()
      val persistedBlocked =
        if (persistedConfig != null) extractMacListFromConfig(persistedConfig, "getBlockedClientList").toSet()
        else emptySet()
      val persistedHash =
        if (persistedConfig != null) computeConfigHash(persistedConfig) else "unreadable"

      val policyPersisted =
        if (action.equals("BLOCK", ignoreCase = true)) {
          persistedBlocked.contains(normalizedTarget) && !persistedAllowed.contains(normalizedTarget)
        } else {
          persistedAllowed.contains(normalizedTarget) && !persistedBlocked.contains(normalizedTarget)
        }

      var forceDisconnectAttempted = false
      var forceDisconnectSucceeded = false
      var forceDisconnectNote = "Not requested for ALLOW"
      if (action.equals("BLOCK", ignoreCase = true)) {
        forceDisconnectAttempted = true
        val fd = tryOptionalForceDisconnect(wm, parsedTarget)
        forceDisconnectSucceeded = fd.first
        forceDisconnectNote = fd.second
      }

      JSONObject()
        .put("ok", true)
        .put("policyApplied", true)
        .put("policyPersisted", policyPersisted)
        .put("action", action)
        .put("previousConfigHash", previousHash)
        .put("newConfigHash", computeConfigHash(updatedConfig!!))
        .put("persistedConfigHash", persistedHash)
        .put("clientControlByUserEnabled", effectiveClientControl)
        .put("method", "WifiManager.setSoftApConfiguration")
        .put("forceDisconnectSupported", lastCapabilityForceDisconnect.get() ?: JSONObject.NULL)
        .put("forceDisconnectAttempted", forceDisconnectAttempted)
        .put("forceDisconnectSucceeded", forceDisconnectSucceeded)
        .put("forceDisconnectNote", forceDisconnectNote)
        .toString()
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      JSONObject()
        .put("ok", false)
        .put("policyApplied", false)
        .put("policyPersisted", false)
        .put("action", action)
        .put("error", "${root.javaClass.name}: ${root.message}")
        .put("stackTrace", Log.getStackTraceString(root))
        .toString()
    }
  }

  fun restoreSoftApConfigJson(backupJson: String): String {
    val wm = wifiManager ?: return errorJson("WifiManager unavailable")
    return try {
      val json = JSONObject(backupJson)
      val getMethod = wm.javaClass.getMethod("getSoftApConfiguration")
      val currentConfig = getMethod.invoke(wm)
      val configClass = Class.forName("android.net.wifi.SoftApConfiguration")
      val builderClass = Class.forName("android.net.wifi.SoftApConfiguration\$Builder")
      val builder =
        if (currentConfig != null) {
          builderClass.getConstructor(configClass).newInstance(currentConfig)
        } else {
          builderClass.getConstructor().newInstance()
        }

      if (json.has("ssid") && !json.isNull("ssid")) {
        runCatching {
          builderClass.getMethod("setSsid", String::class.java).invoke(builder, json.getString("ssid"))
        }
      }
      if (json.has("securityType") && json.has("passphrase")) {
        val sec = json.getInt("securityType")
        val pass = if (json.isNull("passphrase")) null else json.getString("passphrase")
        runCatching {
          builderClass
            .getMethod("setPassphrase", String::class.java, Int::class.javaPrimitiveType)
            .invoke(builder, pass, sec)
        }
      }
      if (json.has("clientControlByUserEnabled")) {
        invokeBuilderMethod(
          builderClass,
          builder,
          "setClientControlByUserEnabled",
          arrayOf(Boolean::class.javaPrimitiveType!!),
          arrayOf(json.getBoolean("clientControlByUserEnabled")),
        )
      }
      if (json.has("allowedClientList")) {
        val allowed = parseMacList(json.getJSONArray("allowedClientList").toString())
        invokeBuilderMethod(builderClass, builder, "setAllowedClientList", arrayOf(List::class.java), arrayOf(allowed))
      }
      if (json.has("blockedClientList")) {
        val blocked = parseMacList(json.getJSONArray("blockedClientList").toString())
        invokeBuilderMethod(builderClass, builder, "setBlockedClientList", arrayOf(List::class.java), arrayOf(blocked))
      }
      if (json.has("maxNumberOfClients")) {
        runCatching {
          builderClass
            .getMethod("setMaxNumberOfClients", Int::class.javaPrimitiveType)
            .invoke(builder, json.getInt("maxNumberOfClients"))
        }
      }
      if (json.has("hiddenSsid")) {
        runCatching {
          builderClass
            .getMethod("setHiddenSsid", Boolean::class.javaPrimitiveType)
            .invoke(builder, json.getBoolean("hiddenSsid"))
        }
      }
      if (json.has("autoShutdownEnabled")) {
        runCatching {
          builderClass
            .getMethod("setAutoShutdownEnabled", Boolean::class.javaPrimitiveType)
            .invoke(builder, json.getBoolean("autoShutdownEnabled"))
        }
      }

      val restoredConfig = builderClass.getMethod("build").invoke(builder)
      val setResult =
        wm.javaClass.getMethod("setSoftApConfiguration", configClass).invoke(wm, restoredConfig)
      val ok = (setResult as? Boolean) ?: true
      JSONObject()
        .put("ok", ok)
        .put("configHash", computeConfigHash(restoredConfig!!))
        .put("error", if (ok) JSONObject.NULL else "setSoftApConfiguration returned false")
        .toString()
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      errorJson("${root.javaClass.name}: ${root.message}")
    }
  }

  @SuppressLint("WrongConstant")
  private fun tryOptionalForceDisconnect(wm: WifiManager, mac: MacAddress): Pair<Boolean, String> {
    val notes = mutableListOf<String>()
    val wmCandidates =
      listOf("disconnectSoftApClient", "semDisconnectSoftApClient", "forceDisconnectSoftApClient")
    for (name in wmCandidates) {
      val method = wm.javaClass.methods.firstOrNull { it.name == name && it.parameterCount == 1 }
      if (method != null) {
        try {
          val arg: Any =
            if (method.parameterTypes[0] == MacAddress::class.java) mac else mac.toString()
          val res = method.invoke(wm, arg)
          val ok = (res as? Boolean) ?: true
          if (ok) {
            return true to "WifiManager.$name($mac) returned $res"
          }
          notes.add("WifiManager.$name returned false")
        } catch (t: Throwable) {
          val root = unwrapInvocationTarget(t)
          notes.add("WifiManager.$name failed: ${root.javaClass.simpleName}: ${root.message}")
        }
      }
    }

    // Also inspect Samsung SemWifiManager for any explicit client disconnect method
    val sem = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    if (sem != null) {
      val semMethods =
        sem.javaClass.methods.filter { m ->
          val n = m.name.lowercase()
          m.parameterCount == 1 &&
            (n.contains("disconnect") || n.contains("kick")) &&
            (n.contains("softap") || n.contains("wifiap") || n.contains("mhs") || n.contains("client"))
        }
      for (method in semMethods) {
        try {
          val arg: Any =
            if (method.parameterTypes[0] == MacAddress::class.java) mac else mac.toString()
          val res = method.invoke(sem, arg)
          val ok = (res as? Boolean) ?: true
          if (ok) {
            return true to "SemWifiManager.${method.name}($mac) returned $res"
          }
          notes.add("SemWifiManager.${method.name} returned false")
        } catch (t: Throwable) {
          val root = unwrapInvocationTarget(t)
          notes.add("SemWifiManager.${method.name} failed: ${root.javaClass.simpleName}: ${root.message}")
        }
      }
    }

    val capFlag = lastCapabilityForceDisconnect.get()
    val detail =
      if (notes.isEmpty()) {
        "No explicit disconnectSoftApClient method exposed on WifiManager/SemWifiManager " +
          "(SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=$capFlag); relying on setSoftApConfiguration(blockedClientList) for disconnect/rejoin blocking."
      } else {
        notes.joinToString("; ") + " (SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=$capFlag)"
      }
    return false to detail
  }

  private fun probeWifiApState(execUid: Int, inventory: JSONArray): String {
    val wm = wifiManager ?: run {
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.getWifiApState()")
          .put("executionUid", execUid)
          .put("outcome", "UNAVAILABLE")
          .put("permissionOrException", "WifiManager service unavailable")
          .put("notes", wifiManagerNote),
      )
      return "UNKNOWN"
    }
    return try {
      val m = wm.javaClass.getMethod("getWifiApState")
      val state = m.invoke(wm) as Int
      val stateStr = mapApIntToString(state)
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.getWifiApState()")
          .put("executionUid", execUid)
          .put("outcome", "SUCCESS")
          .put("permissionOrException", "none")
          .put("notes", "Returned state=$state ($stateStr), wmOp=$wifiManagerOpPackage"),
      )
      stateStr
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      val trace = Log.getStackTraceString(root)
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.getWifiApState()")
          .put("executionUid", execUid)
          .put("outcome", if (root is SecurityException) "PERMISSION_DENIED" else "FAILURE")
          .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
          .put("notes", "Cannot read SoftAP state via WifiManager (wmOp=$wifiManagerOpPackage)")
          .put("stackTrace", trace),
      )
      runCatching { resolveHotspotStateString() }.getOrDefault("UNKNOWN")
    }
  }

  private fun probeSoftApCallbackRegistration(
    execUid: Int,
    inventory: JSONArray,
  ): CapabilityResult {
    if (wifiManager == null) {
      return CapabilityResult(
        "CLIENT_DISCOVERY",
        "UNSUPPORTED",
        execUid,
        "WifiManager",
        "WifiManager system service unavailable ($wifiManagerNote).",
      )
    }
    return try {
      registerObserversInternal()
      if (registeredProxyRef.get() != null) {
        inventory.put(
          JSONObject()
            .put("apiName", "WifiManager.registerSoftApCallback()")
            .put("executionUid", execUid)
            .put("outcome", "SUCCESS")
            .put("permissionOrException", "none")
            .put("notes", "Callback registered (wmOp=$wifiManagerOpPackage); waiting for SoftAP events"),
        )
        CapabilityResult(
          name = "CLIENT_DISCOVERY",
          status = "SUPPORTED_AND_AUTHORIZED",
          executionUid = execUid,
          apiSurface = "WifiManager.registerSoftApCallback",
          detail = "Registered live SoftApCallback from uid=$execUid (opPkg=$wifiManagerOpPackage).",
        )
      } else {
        throw IllegalStateException("registerSoftApCallback completed without active proxy")
      }
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      val isPerm = root is SecurityException
      val trace = Log.getStackTraceString(root)
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.registerSoftApCallback()")
          .put("executionUid", execUid)
          .put("outcome", if (isPerm) "PERMISSION_DENIED" else "FAILURE")
          .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
          .put("notes", "Live client callback unavailable from uid=$execUid (wmOp=$wifiManagerOpPackage)")
          .put("stackTrace", trace),
      )
      CapabilityResult(
        name = "CLIENT_DISCOVERY",
        status = if (isPerm) "SUPPORTED_BUT_PERMISSION_DENIED" else "UNSUPPORTED",
        executionUid = execUid,
        apiSurface = "WifiManager.registerSoftApCallback",
        detail = "Registration failed from uid=$execUid (opPkg=$wifiManagerOpPackage).",
        exceptionSummary = "${root.javaClass.simpleName}: ${root.message}",
        stackTrace = trace,
      )
    }
  }

  private fun probeReadSoftApConfig(execUid: Int, inventory: JSONArray): CapabilityResult {
    val wm = wifiManager
      ?: return CapabilityResult(
        "READ_SOFTAP_CONFIG",
        "UNSUPPORTED",
        execUid,
        "WifiManager.getSoftApConfiguration",
        "WifiManager unavailable.",
      )
    return try {
      val getMethod = wm.javaClass.getMethod("getSoftApConfiguration")
      val config = getMethod.invoke(wm)
      val hash = if (config != null) computeConfigHash(config) else "null"
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.getSoftApConfiguration()")
          .put("executionUid", execUid)
          .put("outcome", "SUCCESS")
          .put("permissionOrException", "none")
          .put("notes", "Read SoftApConfiguration (hash=$hash, wmOp=$wifiManagerOpPackage)"),
      )
      CapabilityResult(
        name = "READ_SOFTAP_CONFIG",
        status = "SUPPORTED_AND_AUTHORIZED",
        executionUid = execUid,
        apiSurface = "WifiManager.getSoftApConfiguration",
        detail = "SoftApConfiguration readable (hash=$hash, opPkg=$wifiManagerOpPackage).",
      )
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      val isPerm = root is SecurityException
      val trace = Log.getStackTraceString(root)
      inventory.put(
        JSONObject()
          .put("apiName", "WifiManager.getSoftApConfiguration()")
          .put("executionUid", execUid)
          .put("outcome", if (isPerm) "PERMISSION_DENIED" else "FAILURE")
          .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
          .put("notes", "Cannot read native SoftAP configuration (wmOp=$wifiManagerOpPackage)")
          .put("stackTrace", trace),
      )
      CapabilityResult(
        name = "READ_SOFTAP_CONFIG",
        status = if (isPerm) "SUPPORTED_BUT_PERMISSION_DENIED" else "UNSUPPORTED",
        executionUid = execUid,
        apiSurface = "WifiManager.getSoftApConfiguration",
        detail = "Blocked by platform permission boundary from uid=$execUid (opPkg=$wifiManagerOpPackage).",
        exceptionSummary = "${root.javaClass.simpleName}: ${root.message}",
        stackTrace = trace,
      )
    }
  }

  private fun probeWriteClientPolicy(
    execUid: Int,
    grantedPerms: Set<String>,
    readAuthorized: Boolean,
    inventory: JSONArray,
  ): CapabilityResult {
    val hasBuilderApis =
      runCatching {
        val builderClass = Class.forName("android.net.wifi.SoftApConfiguration\$Builder")
        builderClass.getMethod("setClientControlByUserEnabled", Boolean::class.javaPrimitiveType)
        builderClass.getMethod("setAllowedClientList", List::class.java)
        builderClass.getMethod("setBlockedClientList", List::class.java)
        true
      }.getOrDefault(false)

    val hasSetSoftApConfig =
      runCatching {
        val configClass = Class.forName("android.net.wifi.SoftApConfiguration")
        WifiManager::class.java.getMethod("setSoftApConfiguration", configClass)
        true
      }.getOrDefault(false)

    inventory.put(
      JSONObject()
        .put("apiName", "SoftApConfiguration.Builder client lists + setSoftApConfiguration")
        .put("executionUid", execUid)
        .put("outcome", if (hasBuilderApis && hasSetSoftApConfig) "PRESENT" else "MISSING")
        .put("permissionOrException", "Requires NETWORK_SETTINGS or OVERRIDE_WIFI_CONFIG")
        .put(
          "notes",
          "Builder methods present=$hasBuilderApis, setSoftApConfiguration present=$hasSetSoftApConfig",
        ),
    )

    if (!hasBuilderApis || !hasSetSoftApConfig) {
      return CapabilityResult(
        name = "WRITE_CLIENT_POLICY",
        status = "UNSUPPORTED",
        executionUid = execUid,
        apiSurface = "WifiManager.setSoftApConfiguration",
        detail = "SoftApConfiguration client-list APIs not present on this Android API level.",
      )
    }

    val hasWritePerm =
      grantedPerms.contains("android.permission.NETWORK_SETTINGS") ||
        grantedPerms.contains("android.permission.OVERRIDE_WIFI_CONFIG")

    return when {
      !readAuthorized || (!hasWritePerm && execUid > 0) ->
        CapabilityResult(
          name = "WRITE_CLIENT_POLICY",
          status = "SUPPORTED_BUT_PERMISSION_DENIED",
          executionUid = execUid,
          apiSurface = "WifiManager.setSoftApConfiguration",
          detail =
            "APIs exist in framework, but uid=$execUid lacks NETWORK_SETTINGS / OVERRIDE_WIFI_CONFIG.",
          exceptionSummary = "SecurityException expected on setSoftApConfiguration from uid=$execUid",
        )
      else ->
        CapabilityResult(
          name = "WRITE_CLIENT_POLICY",
          status = "SUPPORTED_AND_AUTHORIZED",
          executionUid = execUid,
          apiSurface = "WifiManager.setSoftApConfiguration",
          detail = "Write APIs present and permission check passed for uid=$execUid.",
        )
    }
  }

  @SuppressLint("WrongConstant")
  private fun probeForceDisconnect(execUid: Int, inventory: JSONArray): CapabilityResult {
    val capFlag = lastCapabilityForceDisconnect.get()
    val maxClients = lastCapabilityMaxClients.get()
    val wmMethods =
      wifiManager?.javaClass?.methods?.filter {
        it.name.contains("disconnectSoftApClient", ignoreCase = true)
      }?.map { it.name }.orEmpty()
    val semMethods =
      runCatching { context?.getSystemService("sem_wifi") }
        .getOrNull()
        ?.javaClass
        ?.methods
        ?.filter { m ->
          val n = m.name.lowercase()
          (n.contains("disconnect") || n.contains("kick")) &&
            (n.contains("softap") || n.contains("wifiap") || n.contains("mhs") || n.contains("client"))
        }
        ?.map { "Sem.${it.name}" }
        .orEmpty()
    val explicitMethods = (wmMethods + semMethods).distinct()

    inventory.put(
      JSONObject()
        .put("apiName", "SoftApCapability.SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT")
        .put("executionUid", execUid)
        .put("outcome", capFlag?.toString() ?: "UNKNOWN")
        .put("permissionOrException", "none")
        .put(
          "notes",
          "Callback forceDisconnect=$capFlag, maxClients=$maxClients, explicitDisconnectMethods=$explicitMethods",
        ),
    )

    val status =
      when {
        capFlag == true -> "SUPPORTED_AND_AUTHORIZED"
        capFlag == false -> "UNSUPPORTED"
        else -> "UNKNOWN"
      }
    return CapabilityResult(
      name = "FORCE_DISCONNECT",
      status = status,
      executionUid = execUid,
      apiSurface = "SoftApCapability.SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT",
      detail =
        when (capFlag) {
          true ->
            "Hardware/driver reports SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=true (max=$maxClients, methods=$explicitMethods)."
          false ->
            "Hardware/driver reports SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT=false; immediate kick of active clients may be limited while blockedClientList blocks future joins (methods=$explicitMethods)."
          null ->
            "Waiting for SoftApCallback.onCapabilityChanged (explicitMethods=$explicitMethods)."
        },
    )
  }

  @SuppressLint("WrongConstant")
  private fun probeSamsungSemWifiManager(execUid: Int, inventory: JSONArray) {
    val ctx = context ?: return
    val semService =
      try {
        ctx.getSystemService("sem_wifi")
      } catch (t: Throwable) {
        val root = unwrapInvocationTarget(t)
        inventory.put(
          JSONObject()
            .put("apiName", "Samsung SemWifiManager (sem_wifi)")
            .put("executionUid", execUid)
            .put("outcome", if (root is SecurityException) "PERMISSION_DENIED" else "FAILURE")
            .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
            .put("notes", "Context.getSystemService(\"sem_wifi\") threw")
            .put("stackTrace", Log.getStackTraceString(root)),
        )
        return
      }
    if (semService == null) {
      inventory.put(
        JSONObject()
          .put("apiName", "Samsung SemWifiManager (sem_wifi)")
          .put("executionUid", execUid)
          .put("outcome", "UNAVAILABLE")
          .put("permissionOrException", "Service not present (non-Samsung or restricted)")
          .put("notes", "Context.getSystemService(\"sem_wifi\") returned null"),
      )
      return
    }

    val matchingMethods =
      semService.javaClass.methods
        .filter { m ->
          val n = m.name.lowercase()
          n.contains("softap") ||
            n.contains("wifiap") ||
            n.contains("mhs") ||
            (n.contains("ap") && (n.contains("client") || n.contains("block") || n.contains("allow")))
        }
        .sortedBy { it.name }

    inventory.put(
      JSONObject()
        .put("apiName", "Samsung SemWifiManager discovery")
        .put("executionUid", execUid)
        .put("outcome", "FOUND_${matchingMethods.size}_METHODS")
        .put("permissionOrException", "none")
        .put(
          "notes",
          matchingMethods.take(16).joinToString(", ") { "${it.name}(${it.parameterCount})" },
        ),
    )

    // Safely invoke only zero-arg read-only getters
    matchingMethods
      .filter {
        it.parameterCount == 0 &&
          (it.name.startsWith("get") || it.name.startsWith("is")) &&
          !it.name.contains("Password", ignoreCase = true)
      }
      .take(12)
      .forEach { method ->
        try {
          val value = method.invoke(semService)
          val summary = summarizeSafeReturnValue(method.name, value)
          inventory.put(
            JSONObject()
              .put("apiName", "SemWifiManager.${method.name}()")
              .put("executionUid", execUid)
              .put("outcome", "SUCCESS")
              .put("permissionOrException", "none")
              .put("notes", summary),
          )
        } catch (t: Throwable) {
          val root = unwrapInvocationTarget(t)
          inventory.put(
            JSONObject()
              .put("apiName", "SemWifiManager.${method.name}()")
              .put("executionUid", execUid)
              .put("outcome", if (root is SecurityException) "PERMISSION_DENIED" else "FAILURE")
              .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
              .put("notes", "Invoked from uid=$execUid (opPkg=${resolvedExec.resolvedOpPackage})")
              .put("stackTrace", Log.getStackTraceString(root)),
          )
        }
      }
  }

  @SuppressLint("WrongConstant")
  private fun probeTetheringManager(execUid: Int, inventory: JSONArray) {
    val ctx = context ?: return
    val tetheringMgr =
      try {
        ctx.getSystemService("tethering")
      } catch (t: Throwable) {
        val root = unwrapInvocationTarget(t)
        inventory.put(
          JSONObject()
            .put("apiName", "TetheringManager (tethering)")
            .put("executionUid", execUid)
            .put("outcome", if (root is SecurityException) "PERMISSION_DENIED" else "FAILURE")
            .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
            .put("notes", "Context.getSystemService(\"tethering\") threw")
            .put("stackTrace", Log.getStackTraceString(root)),
        )
        return
      }
    if (tetheringMgr == null) {
      inventory.put(
        JSONObject()
          .put("apiName", "TetheringManager (tethering)")
          .put("executionUid", execUid)
          .put("outcome", "UNAVAILABLE")
          .put("permissionOrException", "null")
          .put("notes", "TetheringManager service not returned"),
      )
      return
    }
    val hasTetherPriv =
      runCatching {
        ctx.checkPermission("android.permission.TETHER_PRIVILEGED", Process.myPid(), execUid) ==
          PackageManager.PERMISSION_GRANTED
      }.getOrDefault(false)
    inventory.put(
      JSONObject()
        .put("apiName", "TetheringManager.registerTetheringEventCallback")
        .put("executionUid", execUid)
        .put("outcome", if (hasTetherPriv) "AUTHORIZED" else "PERMISSION_DENIED")
        .put("permissionOrException", "TETHER_PRIVILEGED / ACCESS_NETWORK_STATE")
        .put("notes", "TETHER_PRIVILEGED granted=$hasTetherPriv for uid=$execUid"),
    )
  }

  private fun readSemWifiClientsIfAuthorized(): List<ClientRecord> {
    val ctx = context ?: return emptyList()
    val sem = runCatching { ctx.getSystemService("sem_wifi") }.getOrNull() ?: return emptyList()
    val candidateNames = listOf("getSoftApClients", "getWifiApStaList", "semGetSoftApClients")
    for (name in candidateNames) {
      val method = sem.javaClass.methods.firstOrNull { it.name == name && it.parameterCount == 0 }
      if (method != null) {
        val result = runCatching { method.invoke(sem) }.getOrNull() ?: continue
        val now = System.currentTimeMillis()
        if (result is Collection<*>) {
          return result.mapNotNull { item ->
            val mac = extractMacString(item) ?: return@mapNotNull null
            ClientRecord(mac, "SemWifiManager.$name", null, now, extractClientName(item))
          }
        } else if (result is String && result.isNotBlank()) {
          val macRegex = Regex("([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
          return macRegex.findAll(result).map {
            ClientRecord(it.value.lowercase(), "SemWifiManager.$name", null, now)
          }.toList()
        }
      }
    }
    return emptyList()
  }

  private fun enqueueEvent(category: String, message: String) {
    val obj =
      JSONObject()
        .put("timestampMs", System.currentTimeMillis())
        .put("category", category)
        .put("message", message)
    recentCallbackEvents.addLast(obj)
    while (recentCallbackEvents.size > 80) {
      recentCallbackEvents.pollFirst()
    }
  }

  private fun handleConnectedClientsChanged(args: Array<out Any?>?) {
    if (args.isNullOrEmpty()) return
    var apInstance: String? = null
    var clientsList: List<*>? = null
    if (args.size == 1 && args[0] is List<*>) {
      clientsList = args[0] as List<*>
    } else if (args.size >= 2) {
      apInstance = extractApInstance(args[0])
      clientsList = args[1] as? List<*>
    }
    val list = clientsList ?: return
    val now = System.currentTimeMillis()
    val previousMacs =
      if (apInstance == null) liveClientsByMac.keys.toSet()
      else liveClientsByMac.values.filter { it.apInstance == apInstance }.map { it.mac }.toSet()

    val updated = LinkedHashMap<String, ClientRecord>()
    list.forEach { item ->
      val mac = extractMacString(item) ?: return@forEach
      val instance = extractApInstance(item) ?: apInstance
      updated[mac] = ClientRecord(mac, "WifiManager.SoftApCallback", instance, now, extractClientName(item))
    }

    val newMacs = updated.keys
    (newMacs - previousMacs).forEach { joined ->
      enqueueEvent(
        "CLIENT_CONNECTED",
        "SoftApCallback client connected mac=$joined ap=${apInstance ?: "primary"}",
      )
    }
    (previousMacs - newMacs).forEach { left ->
      enqueueEvent(
        "CLIENT_DISCONNECTED",
        "SoftApCallback client disconnected mac=$left ap=${apInstance ?: "primary"}",
      )
    }

    if (apInstance == null) {
      liveClientsByMac.clear()
    } else {
      liveClientsByMac.entries.removeIf { it.value.apInstance == apInstance }
    }
    liveClientsByMac.putAll(updated)
  }

  private fun handleCapabilityChanged(capability: Any?) {
    if (capability == null) return
    val maxClients =
      runCatching {
        capability.javaClass.getMethod("getMaxSupportedClients").invoke(capability) as? Int
      }.getOrNull()
    if (maxClients != null) {
      lastCapabilityMaxClients.set(maxClients)
    }
    val supported =
      runCatching {
        val flagField =
          runCatching { capability.javaClass.getField("SOFTAP_FEATURE_CLIENT_FORCE_DISCONNECT").getLong(null) }
            .getOrElse { 4L }
        capability.javaClass
          .getMethod("areFeaturesSupported", Long::class.javaPrimitiveType)
          .invoke(capability, flagField) as? Boolean
      }.getOrNull()
    if (supported != null) {
      val prev = lastCapabilityForceDisconnect.getAndSet(supported)
      if (prev != supported) {
        enqueueEvent(
          "CAPABILITY_CHANGED",
          "SoftApCapability forceDisconnect=$supported maxSupportedClients=$maxClients",
        )
      }
    }
  }

  private fun handleInfoChanged(infoArg: Any?) {
    if (infoArg == null) return
    val list = (infoArg as? List<*>) ?: listOf(infoArg)
    recentInfoBands.clear()
    list.filterNotNull().forEach { info ->
      val freq = runCatching { info.javaClass.getMethod("getFrequency").invoke(info) as? Int }.getOrNull()
      val band =
        when {
          freq == null -> "Unknown"
          freq in 2400..2500 -> "2.4 GHz ($freq MHz)"
          freq in 4900..5900 -> "5 GHz ($freq MHz)"
          freq >= 5925 -> "6 GHz ($freq MHz)"
          else -> "$freq MHz"
        }
      recentInfoBands.add(band)
    }
  }

  private fun handleBlockedClientConnecting(args: Array<out Any?>?) {
    val client = args?.getOrNull(0) ?: return
    val mac = extractMacString(client) ?: return
    val reason = args.getOrNull(1)
    blockedAttemptTimestamps[mac] = System.currentTimeMillis()
    enqueueEvent(
      "BLOCKED_ATTEMPT",
      "SoftApCallback.onBlockedClientConnecting mac=$mac reason=${reason ?: "unknown"}",
    )
  }

  private fun readConfigSummaryJson(): JSONObject {
    val obj = JSONObject()
    val wm = wifiManager ?: return obj.put("readable", false)
    return try {
      val config = wm.javaClass.getMethod("getSoftApConfiguration").invoke(wm)
        ?: return obj.put("readable", false)
      val ssid = runCatching { config.javaClass.getMethod("getSsid").invoke(config) as? String }.getOrNull()
      val sec = runCatching { config.javaClass.getMethod("getSecurityType").invoke(config) as? Int }.getOrNull()
      val max = runCatching { config.javaClass.getMethod("getMaxNumberOfClients").invoke(config) as? Int }.getOrNull()
      val ctrl =
        runCatching {
          config.javaClass.getMethod("isClientControlByUserEnabled").invoke(config) as? Boolean
        }.getOrNull()
      val allowed = extractMacListFromConfig(config, "getAllowedClientList")
      val blocked = extractMacListFromConfig(config, "getBlockedClientList")
      val bands = extractBandSummary(config)

      obj
        .put("readable", true)
        .put("ssidRedacted", redactSsid(ssid))
        .put("securityTypeLabel", mapSecurityType(sec))
        .put("bandSummary", if (recentInfoBands.isNotEmpty()) recentInfoBands.joinToString(" + ") else bands)
        .put("maxClients", max ?: JSONObject.NULL)
        .put("clientControlByUserEnabled", ctrl ?: JSONObject.NULL)
        .put("allowedMacs", JSONArray(allowed))
        .put("blockedMacs", JSONArray(blocked))
        .put("configHash", computeConfigHash(config))
    } catch (_: Throwable) {
      obj.put("readable", false)
    }
  }

  private fun serializeSoftApConfig(config: Any): JSONObject {
    val obj = JSONObject()
    runCatching { obj.put("ssid", config.javaClass.getMethod("getSsid").invoke(config) as? String) }
    runCatching { obj.put("passphrase", config.javaClass.getMethod("getPassphrase").invoke(config) as? String) }
    runCatching { obj.put("securityType", config.javaClass.getMethod("getSecurityType").invoke(config) as? Int) }
    runCatching { obj.put("maxNumberOfClients", config.javaClass.getMethod("getMaxNumberOfClients").invoke(config) as? Int) }
    runCatching { obj.put("hiddenSsid", config.javaClass.getMethod("isHiddenSsid").invoke(config) as? Boolean) }
    runCatching { obj.put("autoShutdownEnabled", config.javaClass.getMethod("isAutoShutdownEnabled").invoke(config) as? Boolean) }
    runCatching {
      obj.put(
        "clientControlByUserEnabled",
        config.javaClass.getMethod("isClientControlByUserEnabled").invoke(config) as? Boolean,
      )
    }
    obj.put("allowedClientList", JSONArray(extractMacListFromConfig(config, "getAllowedClientList")))
    obj.put("blockedClientList", JSONArray(extractMacListFromConfig(config, "getBlockedClientList")))
    obj.put("configHash", computeConfigHash(config))
    return obj
  }

  private fun resolveHotspotStateString(): String {
    val cbState = lastCallbackApState.get()
    if (cbState >= 10) return mapApIntToString(cbState)

    val wm = wifiManager
    if (wm != null) {
      val apState = runCatching { wm.javaClass.getMethod("getWifiApState").invoke(wm) as? Int }.getOrNull()
      if (apState != null) return mapApIntToString(apState)
      val enabled = runCatching { wm.javaClass.getMethod("isWifiApEnabled").invoke(wm) as? Boolean }.getOrNull()
      if (enabled != null) return if (enabled) "RUNNING" else "STOPPED"
    }

    // Fallback read-only check of tethered SoftAP interface (swlan0/ap0)
    val apIfaceUp =
      runCatching {
        NetworkInterface.getNetworkInterfaces()?.toList()?.any { iface ->
          val n = iface.name.lowercase()
          (n.startsWith("swlan") || n.startsWith("ap0")) && iface.isUp
        } == true
      }.getOrDefault(false)

    return if (apIfaceUp) "RUNNING" else "UNKNOWN"
  }

  private fun detectUpstreamMode(execUid: Int = Process.myUid(), inventory: JSONArray? = null): String {
    val cm = connectivityManager ?: return "UNKNOWN"
    return try {
      val active = cm.activeNetwork ?: return "UNKNOWN"
      val caps =
        try {
          cm.getNetworkCapabilities(active)
        } catch (t: Throwable) {
          val root = unwrapInvocationTarget(t)
          if (execUid == 2000 && root is SecurityException) {
            ShellContextResolver.queryNetworkCapabilitiesDirect(active, resolvedExec.resolvedOpPackage)
          } else {
            throw root
          }
        } ?: return "UNKNOWN"
      val mode =
        when {
          caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI_SHARING"
          caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
          else -> "UNKNOWN"
        }
      inventory?.put(
        JSONObject()
          .put("apiName", "ConnectivityManager.getNetworkCapabilities()")
          .put("executionUid", execUid)
          .put("outcome", "SUCCESS")
          .put("permissionOrException", "none")
          .put("notes", "Upstream mode=$mode ($connectivityManagerNote)"),
      )
      mode
    } catch (t: Throwable) {
      val root = unwrapInvocationTarget(t)
      inventory?.put(
        JSONObject()
          .put("apiName", "ConnectivityManager.getNetworkCapabilities()")
          .put("executionUid", execUid)
          .put("outcome", if (root is SecurityException) "PERMISSION_DENIED" else "FAILURE")
          .put("permissionOrException", "${root.javaClass.simpleName}: ${root.message}")
          .put("notes", "Upstream detection failed ($connectivityManagerNote)")
          .put("stackTrace", Log.getStackTraceString(root)),
      )
      "UNKNOWN"
    }
  }

  private fun buildEnvironmentJson(execUid: Int): JSONObject {
    val oneUi = detectOneUiVersion()
    val selinux =
      runCatching { File("/proc/self/attr/current").readText().trim('\u0000', '\n', ' ') }
        .getOrElse { "unreadable" }
    return JSONObject()
      .put("manufacturer", Build.MANUFACTURER)
      .put("model", Build.MODEL)
      .put("androidApi", Build.VERSION.SDK_INT)
      .put("androidRelease", Build.VERSION.RELEASE)
      .put("buildIncremental", Build.VERSION.INCREMENTAL)
      .put("buildDisplay", Build.DISPLAY)
      .put("oneUiVersion", oneUi)
      .put("executionUid", execUid)
      .put("executionPackage", resolvedExec.resolvedOpPackage)
      .put("rawContextPackage", resolvedExec.rawContextPackage)
      .put("attributionPackage", resolvedExec.attributionPackage)
      .put("attributionUid", resolvedExec.attributionUid ?: JSONObject.NULL)
      .put("wifiManagerOpPackage", wifiManagerOpPackage)
      .put("connectivityManagerOpPackage", connectivityManagerOpPackage)
      .put("contextResolutionNote", "${resolvedExec.resolutionNote} | $wifiManagerNote | $connectivityManagerNote")
      .put("executionPid", Process.myPid())
      .put("selinuxContext", selinux)
  }

  private fun detectOneUiVersion(): String {
    val prop =
      runCatching {
        val sp = Class.forName("android.os.SystemProperties")
        sp.getMethod("get", String::class.java, String::class.java)
          .invoke(null, "ro.build.version.oneui", "") as? String
      }.getOrNull()
    if (!prop.isNullOrBlank()) {
      val num = prop.toIntOrNull()
      if (num != null && num >= 10000) {
        val major = num / 10000
        val minor = (num % 10000) / 100
        return "One UI $major.$minor ($prop)"
      }
      return "One UI $prop"
    }
    val semInt =
      runCatching { Build.VERSION::class.java.getField("SEM_PLATFORM_INT").getInt(null) }.getOrNull()
    if (semInt != null && semInt >= 100000) {
      val offset = semInt - 90000
      val major = offset / 10000
      val minor = (offset % 10000) / 100
      return "One UI $major.$minor (SEM=$semInt)"
    }
    return "Non-Samsung / Undetected"
  }

  private fun extractMacString(obj: Any?): String? {
    if (obj == null) return null
    val macObj =
      runCatching { obj.javaClass.getMethod("getMacAddress").invoke(obj) }.getOrNull() ?: obj
    val str = macObj.toString().trim().lowercase()
    return if (Regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$").matches(str)) str else null
  }

  private fun extractApInstance(obj: Any?): String? {
    if (obj == null) return null
    return runCatching {
      obj.javaClass.getMethod("getApInstanceIdentifier").invoke(obj) as? String
    }.getOrNull()
  }

  private fun extractClientName(obj: Any?): String? {
    if (obj == null) return null
    val candidates = listOf("getDeviceName", "getHostName", "getName", "getClientName")
    for (m in candidates) {
      val value = runCatching { obj.javaClass.getMethod(m).invoke(obj) as? String }.getOrNull()
      val trimmed = value?.trim()
      if (!trimmed.isNullOrEmpty() && !trimmed.equals("null", true) &&
        !Regex("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$").matches(trimmed)
      ) {
        return trimmed
      }
    }
    return null
  }

  private fun extractMacListFromConfig(config: Any, methodName: String): List<String> {
    val list = runCatching { config.javaClass.getMethod(methodName).invoke(config) as? List<*> }.getOrNull()
    return list?.mapNotNull { it?.toString()?.lowercase() } ?: emptyList()
  }

  private fun extractBandSummary(config: Any): String {
    val band = runCatching { config.javaClass.getMethod("getBand").invoke(config) as? Int }.getOrNull() ?: return "Unknown"
    val parts = mutableListOf<String>()
    if ((band and 1) != 0) parts.add("2.4 GHz")
    if ((band and 2) != 0) parts.add("5 GHz")
    if ((band and 4) != 0) parts.add("6 GHz")
    return if (parts.isEmpty()) "Band($band)" else parts.joinToString(" + ")
  }

  private fun computeConfigHash(config: Any): String {
    val raw =
      buildString {
        append(runCatching { config.javaClass.getMethod("getSsid").invoke(config) }.getOrNull())
        append('|')
        append(runCatching { config.javaClass.getMethod("getSecurityType").invoke(config) }.getOrNull())
        append('|')
        append(runCatching { config.javaClass.getMethod("isClientControlByUserEnabled").invoke(config) }.getOrNull())
        append('|')
        append(extractMacListFromConfig(config, "getAllowedClientList").joinToString(","))
        append('|')
        append(extractMacListFromConfig(config, "getBlockedClientList").joinToString(","))
      }
    val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray())
    return digest.take(6).joinToString("") { "%02x".format(it) }
  }

  private fun parseMacList(jsonArrayStr: String): List<MacAddress> {
    val arr = runCatching { JSONArray(jsonArrayStr) }.getOrNull() ?: return emptyList()
    val list = mutableListOf<MacAddress>()
    for (i in 0 until arr.length()) {
      runCatching { MacAddress.fromString(arr.getString(i)) }.getOrNull()?.let { list.add(it) }
    }
    return list
  }

  private fun invokeBuilderMethod(
    builderClass: Class<*>,
    builder: Any,
    name: String,
    paramTypes: Array<Class<*>>,
    args: Array<Any>,
  ) {
    val m: Method = builderClass.getMethod(name, *paramTypes)
    m.invoke(builder, *args)
  }

  private fun hasMethod(className: String, methodName: String): Boolean =
    runCatching { Class.forName(className).methods.any { it.name == methodName } }.getOrDefault(false)

  private fun summarizeSafeReturnValue(methodName: String, value: Any?): String =
    when (value) {
      null -> "null"
      is Collection<*> -> "Collection(size=${value.size})"
      is Boolean, is Number -> value.toString()
      is String -> if (methodName.contains("Ssid", true)) redactSsid(value) else value.take(64)
      else -> value.javaClass.simpleName
    }

  private fun mapApIntToString(state: Int): String =
    when (state) {
      13 -> "RUNNING"
      11, 10, 14 -> "STOPPED"
      12 -> "RUNNING"
      else -> "UNKNOWN"
    }

  private fun mapSecurityType(sec: Int?): String =
    when (sec) {
      0 -> "OPEN"
      1 -> "WPA2_PSK"
      2 -> "WPA3_SAE_TRANSITION"
      3 -> "WPA3_SAE"
      4 -> "WPA3_OWE_TRANSITION"
      5 -> "WPA3_OWE"
      else -> "Type(${sec ?: "?"})"
    }

  private fun redactSsid(ssid: String?): String {
    if (ssid.isNullOrEmpty()) return "<empty>"
    return if (ssid.length <= 3) "***" else "${ssid.take(2)}***${ssid.takeLast(1)} (len=${ssid.length})"
  }

  private fun unwrapInvocationTarget(t: Throwable): Throwable =
    if (t is InvocationTargetException && t.targetException != null) t.targetException else t

  private fun errorJson(msg: String): String =
    JSONObject().put("ok", false).put("error", msg).toString()

  private fun policyFailureJson(action: String, msg: String): String =
    JSONObject().put("ok", false).put("action", action).put("error", msg).toString()

  private data class CapabilityResult(
    val name: String,
    val status: String,
    val executionUid: Int,
    val apiSurface: String,
    val detail: String,
    val exceptionSummary: String? = null,
    val stackTrace: String? = null,
  ) {
    fun toJson(): JSONObject =
      JSONObject()
        .put("name", name)
        .put("status", status)
        .put("executionUid", executionUid)
        .put("apiSurface", apiSurface)
        .put("detail", detail)
        .put("exceptionSummary", exceptionSummary ?: JSONObject.NULL)
        .put("stackTrace", stackTrace ?: JSONObject.NULL)
  }
}
