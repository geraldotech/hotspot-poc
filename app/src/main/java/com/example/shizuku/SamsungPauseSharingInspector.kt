package com.example.shizuku

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.MacAddress
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.provider.Settings
import android.util.Log
import java.io.BufferedReader
import java.io.InputStreamReader
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.util.Locale
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/**
 * Inspects Samsung One UI SoftAP / Mobile Hotspot ("Pause Sharing") surfaces from the
 * active execution context (Shizuku UID 2000 shell or app UID), captures before/after
 * diagnostic snapshots for manual Samsung Settings comparison, and invokes native
 * Samsung pause/resume methods ONLY if a real framework/service/shell path exists and passes auth.
 */
class SamsungPauseSharingInspector(
  private val resolvedExec: ResolvedExecutionContext,
  private val wifiManager: WifiManager?,
  private val connectivityManager: ConnectivityManager?,
) {

  private val context: Context? = resolvedExec.context
  val telemetry: SamsungSemWifiTelemetry = SamsungSemWifiTelemetry()

  @SuppressLint("WrongConstant", "PrivateApi", "DiscouragedPrivateApi")
  fun registerSemWifiTelemetryCallbacks(): String {
    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    return telemetry.tryRegisterTrafficCallbacks(semWifi)
  }

  @SuppressLint("WrongConstant", "PrivateApi", "DiscouragedPrivateApi")
  fun inspectCapabilitiesJson(): String {
    val execUid = Process.myUid()
    val root = JSONObject().put("executionUid", execUid)

    // 1. Discover relevant Binder services from ServiceManager.listServices()
    val binderServices = discoverBinderServices()
    root.put("binderServices", JSONArray(binderServices))

    // 2. Check relevant permissions (Android + Samsung MHS/SoftAP)
    val permissions =
      listOf(
        "android.permission.NETWORK_SETTINGS",
        "android.permission.OVERRIDE_WIFI_CONFIG",
        "android.permission.MAINLINE_NETWORK_STACK",
        "android.permission.TETHER_PRIVILEGED",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.MANAGE_NETWORK_POLICY",
        "android.permission.ACCESS_NETWORK_STATE",
        "com.samsung.android.permission.WIFI_AP_SETTINGS",
        "com.samsung.android.permission.SEM_WIFI_CONTROL",
        "com.sec.android.permission.WIFI_AP_SETTINGS",
      )
    val grantedPerms = mutableSetOf<String>()
    val permInventory = JSONArray()
    permissions.forEach { perm ->
      val granted =
        runCatching {
          context?.checkPermission(perm, Process.myPid(), execUid) == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
      if (granted) grantedPerms.add(perm)
      permInventory.put(
        JSONObject()
          .put("apiName", "Permission: ${perm.substringAfterLast('.')}")
          .put("executionUid", execUid)
          .put("outcome", if (granted) "GRANTED" else "DENIED")
          .put("permissionOrException", perm)
          .put("notes", "Checked for uid=$execUid"),
      )
    }

    // 3. Inspect framework managers and underlying AIDL stubs
    val methodCandidates = JSONArray()
    val discoveredTargets = mutableListOf<DiscoveredTarget>()
    val semGetterResults = JSONObject()

    val targets = resolveInspectableTargets()
    targets.forEach { target ->
      val methods =
        target.instance.javaClass.methods
          .filter { isHotspotOrPauseMethod(it.name) }
          .sortedBy { it.name }

      methods.forEach { method ->
        val category = classifyMethod(method.name)
        val sig = formatSignature(target.label, method)
        var authStatus = "DISCOVERED"
        var detail = "Exposed on ${target.instance.javaClass.name}"
        var excSummary: String? = null
        var trace: String? = null

        val isSafeZeroArgGetter =
          (target.label == "SemWifiManager" || target.label == "ISemWifiManager") &&
            method.parameterCount == 0 &&
            (method.name.startsWith("get") || method.name.startsWith("is")) &&
            !method.name.contains("Password", ignoreCase = true) &&
            !method.name.contains("Passphrase", ignoreCase = true) &&
            !method.name.contains("Psk", ignoreCase = true)

        if (isSafeZeroArgGetter) {
          try {
            val value = method.invoke(target.instance)
            val summary = summarizeSafeValue(method.name, value)
            authStatus = "READ_AUTHORIZED"
            detail = "Getter returned: $summary"
            semGetterResults.put("${target.label}.${method.name}()", summary)
          } catch (t: Throwable) {
            val cause = unwrap(t)
            val isPerm = cause is SecurityException
            authStatus = if (isPerm) "PERMISSION_DENIED" else "CALL_ERROR"
            excSummary = "${cause.javaClass.simpleName}: ${cause.message}"
            trace = Log.getStackTraceString(cause)
            detail = "Zero-arg getter failed from uid=$execUid"
            semGetterResults.put("${target.label}.${method.name}()", "ERROR: $excSummary")
          }
        } else if (category == "PAUSE_RESUME_CANDIDATE" ||
          category == "SCOPE_B_CLIENT_LIMIT" ||
          category == "SCOPE_C_GLOBAL_QUOTA" ||
          category == "DATA_CONTROL_CANDIDATE"
        ) {
          val hasSysPerm =
            grantedPerms.contains("android.permission.NETWORK_SETTINGS") ||
              grantedPerms.contains("android.permission.TETHER_PRIVILEGED") ||
              grantedPerms.contains("com.samsung.android.permission.WIFI_AP_SETTINGS") ||
              grantedPerms.contains("android.permission.MAINLINE_NETWORK_STACK")
          if (!hasSysPerm && execUid > 0) {
            authStatus = "REQUIRES_PRIVILEGED_OR_SIGNATURE_PERMISSION"
            detail =
              "[$category] uid=$execUid lacks NETWORK_SETTINGS / TETHER_PRIVILEGED / Samsung WIFI_AP_SETTINGS (verified only when invoked)."
          } else {
            authStatus = "CANDIDATE_CALLABLE"
            detail = "[$category] Method on ${target.label}; required permissions appear satisfied for uid=$execUid."
          }
          if (category == "PAUSE_RESUME_CANDIDATE") {
            discoveredTargets.add(
              DiscoveredTarget(
                ownerLabel = target.label,
                methodName = method.name,
                paramTypes = method.parameterTypes.map { it.name },
                signature = sig,
                category = category,
                hasSystemPerm = hasSysPerm || execUid == 0,
              )
            )
          }
        }

        methodCandidates.put(
          JSONObject()
            .put("owner", target.label)
            .put("signature", sig)
            .put("category", category)
            .put("returnType", method.returnType.simpleName)
            .put("authStatus", authStatus)
            .put("detail", detail)
            .put("exceptionSummary", excSummary ?: JSONObject.NULL)
            .put("stackTrace", trace ?: JSONObject.NULL),
        )
      }
    }

    // 4. Probe ContentProviders if Samsung settings/softap provider exists
    probeSamsungHotspotProviders(execUid, permInventory)

    // 5. Probe read-only shell diagnostic commands (`cmd sem_wifi help`, `cmd wifi help`, etc.)
    val shellProbes = JSONArray()
    val shellCommands =
      listOf(
        listOf("cmd", "sem_wifi", "help"),
        listOf("cmd", "sem_wifi"),
        listOf("cmd", "wifi", "help"),
        listOf("cmd", "tethering", "help"),
        listOf("cmd", "connectivity", "help"),
      )
    val callableShellCommands = mutableListOf<String>()
    shellCommands.forEach { cmdArgs ->
      val res = runBoundedCommand(cmdArgs, timeoutMs = 3_000L)
      val combined = (res.stdout + "\n" + res.stderr).lowercase()
      val supported =
        res.exitCode == 0 &&
          !combined.contains("can't find service") &&
          !combined.contains("unknown command")
      if (cmdArgs[1] == "sem_wifi" && supported) {
        val pauseMatches =
          combined.lineSequence().filter {
            it.contains("pause") || it.contains("resume") || it.contains("client") || it.contains("mhs")
          }.toList()
        callableShellCommands.addAll(pauseMatches)
      }
      shellProbes.put(
        JSONObject()
          .put("command", cmdArgs.joinToString(" "))
          .put("exitCode", res.exitCode)
          .put("stdoutExcerpt", redactSecrets(res.stdout).take(1400))
          .put("stderrExcerpt", redactSecrets(res.stderr).take(600))
          .put("supported", supported),
      )
    }

    // 6. Inspect tracked Samsung SemWifi / SoftAP API signatures (no blind limit invocation)
    val semWifiObj = targets.firstOrNull { it.label == "SemWifiManager" }?.instance
    val iSemWifiObj = targets.firstOrNull { it.label == "ISemWifiManager" }?.instance
    val trackedSamsungApis = telemetry.inspectTrackedMethodMetadata(semWifiObj, iSemWifiObj)
    trackedSamsungApis.forEach { apiObj ->
      permInventory.put(
        JSONObject()
          .put("apiName", "Samsung API: ${apiObj.optString("method")}")
          .put("executionUid", execUid)
          .put("outcome", if (apiObj.optBoolean("present")) "DISCOVERED" else "NOT_PRESENT")
          .put("permissionOrException", apiObj.optString("signature"))
          .put("notes", apiObj.optString("note")),
      )
    }

    // 7. Compute honest verdict & usability
    val explicitPauseTargets =
      discoveredTargets
        .filter { it.category == "PAUSE_RESUME_CANDIDATE" }
        .sortedBy { pausePriorityScore(it.ownerLabel, it.methodName, it.paramTypes) }
    val authorizedExplicit = explicitPauseTargets.filter { it.hasSystemPerm }
    val shellPauseSupported =
      callableShellCommands.any { it.contains("pause") || it.contains("resume") }

    val verdict: String
    val canInvoke: Boolean
    val preferredMethodLabel: String
    val summary: String

    when {
      authorizedExplicit.isNotEmpty() -> {
        val top = authorizedExplicit.first()
        verdict = "DISCOVERED_AND_AUTHORIZED"
        canInvoke = true
        preferredMethodLabel = top.signature
        summary =
          "Found ${authorizedExplicit.size} authorized Samsung pause/resume candidate method(s); prioritized ${top.signature}."
      }
      shellPauseSupported -> {
        verdict = "DISCOVERED_AND_AUTHORIZED"
        canInvoke = true
        preferredMethodLabel = "cmd sem_wifi"
        summary =
          "Found shell-callable 'cmd sem_wifi' pause/resume command(s) under UID $execUid."
      }
      explicitPauseTargets.isNotEmpty() -> {
        val top = explicitPauseTargets.first()
        verdict = "DISCOVERED_BUT_PERMISSION_DENIED"
        canInvoke = false
        preferredMethodLabel = top.signature
        summary =
          "Found ${explicitPauseTargets.size} Samsung pause/resume method(s) (prioritized: ${top.signature}), but UID $execUid lacks privileged/signature permission (NETWORK_SETTINGS / TETHER_PRIVILEGED / Samsung WIFI_AP_SETTINGS)."
      }
      else -> {
        verdict = "NO_USABLE_API_FOUND"
        canInvoke = false
        preferredMethodLabel = "None exposed to UID $execUid"
        summary =
          "Inspected SemWifiManager, ISemWifiManager, WifiManager, TetheringManager, ConnectivityManager, INetworkManagementService (${discoveredTargets.size} data/control candidates), and cmd sem_wifi/wifi/tethering. No usable per-client Pause Sharing API or shell command is exposed to Shizuku UID $execUid. Use Baseline vs After-Pause Diff on device to confirm the exact Settings transition."
      }
    }

    root.put("verdict", verdict)
    root.put("canInvokePauseResume", canInvoke)
    root.put("preferredMethodLabel", preferredMethodLabel)
    root.put("summary", summary)
    root.put("methodCandidates", methodCandidates)
    root.put("shellProbes", shellProbes)
    root.put("permissionMatrix", permInventory)
    root.put("semGetters", semGetterResults)
    root.put("trafficCallbackStatus", telemetry.getCallbackStatus())
    return root.toString()
  }

  @SuppressLint("WrongConstant", "PrivateApi", "DiscouragedPrivateApi")
  fun captureStateSnapshotJson(tag: String): String {
    val execUid = Process.myUid()
    val now = System.currentTimeMillis()
    val root =
      JSONObject()
        .put("ok", true)
        .put("tag", tag)
        .put("capturedAtMs", now)
        .put("executionUid", execUid)

    // 1. Safe zero-arg SemWifiManager / ISemWifiManager getters
    val semGetters = JSONObject()
    resolveInspectableTargets()
      .filter { it.label == "SemWifiManager" || it.label == "ISemWifiManager" }
      .forEach { target ->
        target.instance.javaClass.methods
          .filter { m ->
            m.parameterCount == 0 &&
              (m.name.startsWith("get") || m.name.startsWith("is")) &&
              isHotspotOrPauseMethod(m.name) &&
              !m.name.contains("Password", true) &&
              !m.name.contains("Passphrase", true) &&
              !m.name.contains("Psk", true)
          }
          .sortedBy { it.name }
          .forEach { method ->
            val key = "${target.label}.${method.name}()"
            val valStr =
              try {
                summarizeSafeValue(method.name, method.invoke(target.instance))
              } catch (t: Throwable) {
                val cause = unwrap(t)
                "ERROR(${cause.javaClass.simpleName}: ${cause.message})"
              }
            semGetters.put(key, redactSecrets(valStr))
          }
      }
    root.put("semGetters", semGetters)

    // 2. Settings.Global / Secure / System keys matching hotspot/mhs/pause/tether
    val settingsObj = JSONObject()
    val cr = context?.contentResolver
    if (cr != null) {
      val knownKeys =
        listOf(
          "wifi_ap_mode",
          "wifi_ap_smart_tethering_settings",
          "wifi_ap_smart_d2d_mhs",
          "wifi_ap_powersave_mode",
          "wifi_ap_pause_sharing",
          "wifi_ap_paused_clients",
          "mhs_pause_sharing",
          "wifi_ap_daily_data_limit",
          "wifi_ap_daily_data_limit_value",
          "wifi_ap_data_limit",
          "wifi_ap_mobile_data_limit",
          "wifi_ap_time_limit",
          "tether_offload_disabled",
          "tether_supported",
        )
      knownKeys.forEach { key ->
        runCatching { Settings.Global.getString(cr, key) }.getOrNull()?.let {
          settingsObj.put("global.$key", redactSecrets(it))
        }
        runCatching { Settings.Secure.getString(cr, key) }.getOrNull()?.let {
          settingsObj.put("secure.$key", redactSecrets(it))
        }
        runCatching { Settings.System.getString(cr, key) }.getOrNull()?.let {
          settingsObj.put("system.$key", redactSecrets(it))
        }
      }
      // Also query filtered keys via `settings list` commands (fast & comprehensive under UID 2000)
      listOf("global", "secure", "system").forEach { ns ->
        val res = runBoundedCommand(listOf("settings", "list", ns), timeoutMs = 2_500L)
        if (res.exitCode == 0) {
          res.stdout.lineSequence().forEach { line ->
            val key = line.substringBefore('=').lowercase()
            if (
              (key.contains("wifi_ap") ||
                key.contains("softap") ||
                key.contains("mhs") ||
                key.contains("hotspot") ||
                key.contains("pause") ||
                key.contains("tether") ||
                key.contains("sharing")) &&
                !key.contains("password") &&
                !key.contains("psk") &&
                !key.contains("passphrase")
            ) {
              val valPart = line.substringAfter('=', "")
              settingsObj.put("$ns.$key", redactSecrets(valPart.take(180)))
            }
          }
        }
      }
    }
    root.put("settingsKeys", settingsObj)

    // 3. SoftAP configuration summary & hash
    val configHash =
      runCatching {
        val cfg = wifiManager?.javaClass?.getMethod("getSoftApConfiguration")?.invoke(wifiManager)
        if (cfg != null) computeQuickConfigSummary(cfg) else "null"
      }.getOrDefault("unreadable")
    root.put("softApConfigHash", configHash)

    // 4. Filtered dumpsys sections (non-modifying, passphrases redacted)
    root.put(
      "dumpsysSemWifiLines",
      JSONArray(captureFilteredCommand(listOf("dumpsys", "sem_wifi"), HOTSPOT_LINE_FILTER, maxLines = 140)),
    )
    root.put(
      "dumpsysTetherLines",
      JSONArray(captureFilteredCommand(listOf("dumpsys", "tethering"), TETHER_LINE_FILTER, maxLines = 120)),
    )
    root.put(
      "dumpsysNetMgmtLines",
      JSONArray(captureFilteredCommand(listOf("dumpsys", "network_management"), NETMGMT_LINE_FILTER, maxLines = 120)),
    )

    // 5. Read-only neighbor & routing policy tables (no iptables, no modifications)
    root.put(
      "ipNeighLines",
      JSONArray(captureFilteredCommand(listOf("ip", "neigh"), null, maxLines = 60)),
    )
    root.put(
      "ipRuleLines",
      JSONArray(captureFilteredCommand(listOf("ip", "rule"), null, maxLines = 60)),
    )

    return root.toString()
  }

  /**
   * Scope A: Attempts to invoke a real Samsung Pause/Resume Sharing method (`setWifiApClientDataPaused`)
   * with MAC-casing detection (matching `getWifiApClientDetails` lookup key), and records exact
   * pre-call vs post-call `getWifiApClientDetails` + `dumpsys sem_wifi` pause state for auditability.
   * Never touches `blockedClientList`, `wifiApDisassocSta`, or hotspot shutdown APIs.
   */
  @SuppressLint("WrongConstant")
  fun invokeNativePauseSharingJson(
    targetMac: String,
    pause: Boolean,
    overrideMethodSpecJson: String,
  ): String {
    val actionLabel = if (pause) "PAUSE_SHARING" else "RESUME_SHARING"
    val normalizedMac = normalizeMac(targetMac)
      ?: return JSONObject()
        .put("ok", false)
        .put("action", actionLabel)
        .put("error", "Invalid MAC address: $targetMac")
        .toString()

    val execUid = Process.myUid()
    val overrideObj =
      runCatching {
        if (overrideMethodSpecJson.isNotBlank()) JSONObject(overrideMethodSpecJson) else null
      }.getOrNull()

    val requestedOwner = overrideObj?.optString("owner", "")?.takeIf { it.isNotBlank() }
    val requestedMethod = overrideObj?.optString("methodName", "")?.takeIf { it.isNotBlank() }

    val targets = resolveInspectableTargets()
    val candidates = mutableListOf<Pair<InspectableTarget, Method>>()

    targets.forEach { target ->
      target.instance.javaClass.methods
        .filter { m ->
          val cat = classifyMethod(m.name)
          if (cat == "LEGACY_DISCONNECT_EXCLUDED" || cat == "HOTSPOT_UPSTREAM_TOGGLE_EXCLUDED") {
            false
          } else if (requestedMethod != null) {
            m.name == requestedMethod && (requestedOwner == null || target.label == requestedOwner)
          } else {
            cat == "PAUSE_RESUME_CANDIDATE"
          }
        }
        .forEach { m -> candidates.add(target to m) }
    }

    val orderedCandidates =
      candidates.sortedBy { (target, method) ->
        pausePriorityScore(
          ownerLabel = target.label,
          methodName = method.name,
          paramTypes = method.parameterTypes.map { it.name },
        )
      }

    if (orderedCandidates.isEmpty()) {
      return JSONObject()
        .put("ok", false)
        .put("action", actionLabel)
        .put("targetMac", normalizedMac)
        .put("executionUid", execUid)
        .put("methodInvoked", "none")
        .put(
          "error",
          "No callable Samsung Pause/Resume method found on SemWifiManager, ISemWifiManager, WifiManager, TetheringManager, or ConnectivityManager from UID $execUid.",
        )
        .toString()
    }

    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    val preDetails = if (semWifi != null) telemetry.readWifiApClientDetails(semWifi, normalizedMac) else null
    val preferredMacArg = preDetails?.matchedMacFormat ?: normalizedMac
    val alternateMacArg =
      if (preferredMacArg == normalizedMac) normalizedMac.uppercase(Locale.US) else normalizedMac

    val attemptErrors = mutableListOf<String>()
    var firstTrace: String? = null

    for ((target, method) in orderedCandidates) {
      val macVariants = listOf(preferredMacArg, alternateMacArg).distinct()
      for (macVariant in macVariants) {
        val args = buildInvocationArgs(method, macVariant, pause) ?: continue
        val sig = formatSignature(target.label, method)
        try {
          val result = method.invoke(target.instance, *args)
          val ok = (result as? Boolean) ?: true
          if (ok) {
            runCatching { Thread.sleep(250L) }
            val postTelMap = readClientTelemetryMap(listOf(normalizedMac))
            val postDetails =
              if (semWifi != null) telemetry.readWifiApClientDetails(semWifi, normalizedMac) else null
            val postMerged = postTelMap[normalizedMac]
            val postPaused = postDetails?.pausedByPlatform ?: postMerged?.pausedByPlatform
            return JSONObject()
              .put("ok", true)
              .put("action", actionLabel)
              .put("targetMac", normalizedMac)
              .put("macPassed", macVariant)
              .put("matchedMacFormat", preDetails?.matchedMacFormat ?: postDetails?.matchedMacFormat ?: JSONObject.NULL)
              .put("executionUid", execUid)
              .put("methodInvoked", sig)
              .put("returnValue", result?.toString() ?: "void")
              .put("returnType", method.returnType.simpleName)
              .put("preCallPaused", preDetails?.pausedByPlatform ?: JSONObject.NULL)
              .put("postCallPaused", postPaused ?: JSONObject.NULL)
              .put("preCallRaw", preDetails?.rawDetailsDump ?: "")
              .put("postCallRaw", postDetails?.rawDetailsDump ?: postMerged?.rawDetailsDump ?: "")
              .put("telemetrySource", postDetails?.source ?: postMerged?.source ?: "Unavailable")
              .toString()
          } else {
            attemptErrors.add("$sig($macVariant, $pause) returned false")
          }
        } catch (t: Throwable) {
          val cause = unwrap(t)
          val trace = Log.getStackTraceString(cause)
          if (firstTrace == null) firstTrace = trace
          attemptErrors.add("$sig($macVariant) threw ${cause.javaClass.simpleName}: ${cause.message}")
          break // SecurityException or binder fault won't change by switching case
        }
      }
    }

    return JSONObject()
      .put("ok", false)
      .put("action", actionLabel)
      .put("targetMac", normalizedMac)
      .put("executionUid", execUid)
      .put(
        "methodInvoked",
        formatSignature(orderedCandidates.first().first.label, orderedCandidates.first().second),
      )
      .put("preCallPaused", preDetails?.pausedByPlatform ?: JSONObject.NULL)
      .put("preCallRaw", preDetails?.rawDetailsDump ?: "")
      .put(
        "error",
        if (attemptErrors.isEmpty()) {
          "Candidate methods found (${orderedCandidates.size}) but none matched (mac, pause) parameter shape."
        } else {
          attemptErrors.joinToString(" | ")
        },
      )
      .put("stackTrace", firstTrace ?: JSONObject.NULL)
      .toString()
  }

  /**
   * Scope B: Explicitly tests `SemWifiManager.setWifiApClientMobileDataLimit(String, long)` or
   * `SemWifiManager.setWifiApClientTimeLimit(String, long)` on user request with raw Long value,
   * capturing Before vs After `getWifiApClientDetails` raw fields to determine units & semantics.
   */
  @SuppressLint("WrongConstant")
  fun probePerClientNativeLimitJson(
    targetMac: String,
    limitType: String,
    rawValue: Long,
  ): String {
    val norm = normalizeMac(targetMac)
      ?: return JSONObject().put("ok", false).put("error", "Invalid MAC: $targetMac").toString()
    val methodName =
      when (limitType.uppercase(Locale.US)) {
        "MOBILE_DATA", "DATA" -> "setWifiApClientMobileDataLimit"
        "TIME" -> "setWifiApClientTimeLimit"
        else ->
          return JSONObject()
            .put("ok", false)
            .put("error", "Unsupported limitType=$limitType (expected MOBILE_DATA or TIME)")
            .toString()
      }

    val execUid = Process.myUid()
    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    val targets =
      resolveInspectableTargets().filter {
        it.label == "SemWifiManager" || it.label == "ISemWifiManager"
      }
    val match =
      targets.firstNotNullOfOrNull { t ->
        t.instance.javaClass.methods
          .firstOrNull { m -> m.name == methodName && m.parameterCount == 2 }
          ?.let { m -> t to m }
      }
        ?: return JSONObject()
          .put("ok", false)
          .put("targetMac", norm)
          .put("limitType", limitType)
          .put("executionUid", execUid)
          .put("methodInvoked", "none")
          .put("error", "$methodName(String, long) not found on SemWifiManager/ISemWifiManager")
          .toString()

    val (target, method) = match
    val sig = formatSignature(target.label, method)
    val preDetails = if (semWifi != null) telemetry.readWifiApClientDetails(semWifi, norm) else null
    val macArg = preDetails?.matchedMacFormat ?: norm
    val arg1: Any =
      when (method.parameterTypes[1]) {
        Long::class.javaPrimitiveType, Long::class.javaObjectType -> rawValue
        Int::class.javaPrimitiveType, Int::class.javaObjectType -> rawValue.toInt()
        else -> rawValue
      }

    return try {
      val ret = method.invoke(target.instance, macArg, arg1)
      runCatching { Thread.sleep(250L) }
      val postDetails = if (semWifi != null) telemetry.readWifiApClientDetails(semWifi, norm) else null
      val isDataLimit = limitType.equals("DATA", ignoreCase = true) || limitType.equals("MOBILE_DATA", ignoreCase = true)
      val postTargetValue = if (isDataLimit) postDetails?.dataLimitRaw else postDetails?.timeLimitRaw
      val readbackMatched = postTargetValue != null && postTargetValue == rawValue
      val verificationNote =
        when {
          readbackMatched -> "Native post-call readback matched rawValue=$rawValue."
          postTargetValue == null -> "Method call returned without exception, but post-call telemetry readback was unavailable (cannot confirm hardware enforcement)."
          else -> "Method call returned without exception, but post-call readback=$postTargetValue differed from passed rawValue=$rawValue."
        }
      JSONObject()
        .put("ok", true)
        .put("targetMac", norm)
        .put("macPassed", macArg)
        .put("limitType", limitType)
        .put("rawValuePassed", rawValue)
        .put("executionUid", execUid)
        .put("methodInvoked", sig)
        .put("returnValue", ret?.toString() ?: "void")
        .put("readbackMatched", readbackMatched)
        .put("verificationNote", verificationNote)
        .put("preDataLimitRaw", preDetails?.dataLimitRaw ?: JSONObject.NULL)
        .put("postDataLimitRaw", postDetails?.dataLimitRaw ?: JSONObject.NULL)
        .put("preTimeLimitRaw", preDetails?.timeLimitRaw ?: JSONObject.NULL)
        .put("postTimeLimitRaw", postDetails?.timeLimitRaw ?: JSONObject.NULL)
        .put("preRemainTimeRaw", preDetails?.remainingTimeRaw ?: JSONObject.NULL)
        .put("postRemainTimeRaw", postDetails?.remainingTimeRaw ?: JSONObject.NULL)
        .put("postPaused", postDetails?.pausedByPlatform ?: JSONObject.NULL)
        .put("preRawDump", preDetails?.rawDetailsDump ?: "unavailable")
        .put("postRawDump", postDetails?.rawDetailsDump ?: "unavailable")
        .toString()
    } catch (t: Throwable) {
      val cause = unwrap(t)
      JSONObject()
        .put("ok", false)
        .put("targetMac", norm)
        .put("limitType", limitType)
        .put("rawValuePassed", rawValue)
        .put("executionUid", execUid)
        .put("methodInvoked", sig)
        .put("error", "${cause.javaClass.simpleName}: ${cause.message}")
        .put("stackTrace", Log.getStackTraceString(cause))
        .put("preRawDump", preDetails?.rawDetailsDump ?: "unavailable")
        .toString()
    }
  }

  /**
   * Scope C: Reads global entire-hotspot daily quota snapshot (`getWifiApDailyDataLimit`,
   * `getWifiApTodaysTotalDataUsage`) as JSON without mutating any state.
   */
  @SuppressLint("WrongConstant")
  fun readGlobalQuotaJson(): JSONObject {
    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    val snap = telemetry.readGlobalQuotaSnapshot(semWifi)
    return JSONObject()
      .put("readable", snap.readable)
      .put("dailyDataLimitRaw", snap.dailyDataLimitRaw ?: JSONObject.NULL)
      .put("todaysTotalUsageRaw", snap.todaysTotalUsageRaw ?: JSONObject.NULL)
      .put("limitMethodPresent", snap.limitMethodPresent)
      .put("usageMethodPresent", snap.usageMethodPresent)
      .put("setMethodPresent", snap.setMethodPresent)
      .put("setMethodSignature", snap.setMethodSignature)
      .put("detailsSummary", snap.detailsSummary)
      .put("error", snap.error ?: JSONObject.NULL)
  }

  /**
   * Scope C: Probes global entire-hotspot daily limit (`READ` or `SET` with raw Long).
   * Completely independent from Scope A Pause/Resume and Scope B per-client controls.
   */
  @SuppressLint("WrongConstant")
  fun probeGlobalHotspotQuotaJson(
    action: String,
    rawLimitValue: Long,
  ): String {
    val execUid = Process.myUid()
    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    val before = telemetry.readGlobalQuotaSnapshot(semWifi)
    val apBefore = runCatching { wifiManager?.javaClass?.getMethod("getWifiApState")?.invoke(wifiManager) as? Int }.getOrNull()

    if (!action.equals("SET", ignoreCase = true)) {
      return readGlobalQuotaJson()
        .put("ok", before.readable || before.limitMethodPresent || before.usageMethodPresent)
        .put("action", "READ")
        .put("executionUid", execUid)
        .put("apStateBefore", apBefore ?: JSONObject.NULL)
        .toString()
    }

    val targets =
      resolveInspectableTargets().filter {
        it.label == "SemWifiManager" || it.label == "ISemWifiManager"
      }
    val match =
      targets.firstNotNullOfOrNull { t ->
        t.instance.javaClass.methods
          .firstOrNull { it.name == "setWifiApDailyDataLimit" && it.parameterCount == 1 }
          ?.let { m -> t to m }
      }
        ?: return JSONObject()
          .put("ok", false)
          .put("action", "SET")
          .put("executionUid", execUid)
          .put("methodInvoked", "none")
          .put("error", "setWifiApDailyDataLimit not found on SemWifiManager/ISemWifiManager")
          .toString()

    val (target, method) = match
    val sig = formatSignature(target.label, method)
    val arg0: Any =
      when (method.parameterTypes[0]) {
        Long::class.javaPrimitiveType, Long::class.javaObjectType -> rawLimitValue
        Int::class.javaPrimitiveType, Int::class.javaObjectType -> rawLimitValue.toInt()
        else -> rawLimitValue
      }

    return try {
      val ret = method.invoke(target.instance, arg0)
      runCatching { Thread.sleep(250L) }
      val after = telemetry.readGlobalQuotaSnapshot(semWifi)
      val apAfter = runCatching { wifiManager?.javaClass?.getMethod("getWifiApState")?.invoke(wifiManager) as? Int }.getOrNull()
      JSONObject()
        .put("ok", true)
        .put("action", "SET")
        .put("executionUid", execUid)
        .put("methodInvoked", sig)
        .put("rawLimitPassed", rawLimitValue)
        .put("returnValue", ret?.toString() ?: "void")
        .put("beforeLimitRaw", before.dailyDataLimitRaw ?: JSONObject.NULL)
        .put("afterLimitRaw", after.dailyDataLimitRaw ?: JSONObject.NULL)
        .put("beforeUsageRaw", before.todaysTotalUsageRaw ?: JSONObject.NULL)
        .put("afterUsageRaw", after.todaysTotalUsageRaw ?: JSONObject.NULL)
        .put("apStateBefore", apBefore ?: JSONObject.NULL)
        .put("apStateAfter", apAfter ?: JSONObject.NULL)
        .put("detailsSummary", after.detailsSummary)
        .toString()
    } catch (t: Throwable) {
      val cause = unwrap(t)
      JSONObject()
        .put("ok", false)
        .put("action", "SET")
        .put("executionUid", execUid)
        .put("methodInvoked", sig)
        .put("rawLimitPassed", rawLimitValue)
        .put("beforeLimitRaw", before.dailyDataLimitRaw ?: JSONObject.NULL)
        .put("beforeUsageRaw", before.todaysTotalUsageRaw ?: JSONObject.NULL)
        .put("error", "${cause.javaClass.simpleName}: ${cause.message}")
        .put("stackTrace", Log.getStackTraceString(cause))
        .toString()
    }
  }

  /**
   * Reads per-client telemetry (IP, Tx/Rx/Total bytes, platform paused bit, limits) for all
   * supplied MAC addresses using fast Binder APIs (`getMHSClientTrafficDetails`, `getWifiApClientDetails`)
   * and executes `dumpsys sem_wifi` at most ONCE as a shared tail-preserving fallback if needed.
   */
  @SuppressLint("WrongConstant")
  fun readClientTelemetryMap(macs: Collection<String>): Map<String, SamsungSemWifiTelemetry.ClientTelemetryRecord> {
    if (macs.isEmpty()) return emptyMap()
    val semWifi = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    val initial = telemetry.readAllClientTelemetry(semWifi, macs, emptyList())
    val needsDumpsysFallback = macs.any { mac ->
      val rec = initial[mac.lowercase()]
      rec?.pausedByPlatform == null
    }
    if (!needsDumpsysFallback || semWifi == null) {
      return initial
    }
    val dumpsysLines =
      captureFilteredCommand(listOf("dumpsys", "sem_wifi"), HOTSPOT_LINE_FILTER, maxLines = 180)
    return telemetry.readAllClientTelemetry(semWifi, macs, dumpsysLines)
  }

  /**
   * Single-client wrapper retained for compatibility; delegates to [readClientTelemetryMap].
   */
  fun queryPlatformClientPausedState(mac: String): Boolean? {
    val norm = normalizeMac(mac) ?: return null
    return readClientTelemetryMap(listOf(norm))[norm]?.pausedByPlatform
  }

  private fun pausePriorityScore(
    ownerLabel: String,
    methodName: String,
    paramTypes: List<String>,
  ): Int {
    val isExactSig =
      paramTypes.size == 2 &&
        paramTypes[0] == String::class.java.name &&
        (paramTypes[1] == Boolean::class.javaPrimitiveType?.name || paramTypes[1] == Boolean::class.javaObjectType.name)
    return when {
      ownerLabel == "SemWifiManager" && methodName == "setWifiApClientDataPaused" && isExactSig -> 0
      ownerLabel == "ISemWifiManager" && methodName == "setWifiApClientDataPaused" && isExactSig -> 1
      methodName == "setWifiApClientDataPaused" -> 2
      ownerLabel == "SemWifiManager" && isExactSig -> 3
      ownerLabel == "ISemWifiManager" && isExactSig -> 4
      paramTypes.size == 2 -> 5
      else -> 10
    }
  }

  @SuppressLint("PrivateApi")
  private fun discoverBinderServices(): List<String> {
    val all =
      runCatching {
        val sm = Class.forName("android.os.ServiceManager")
        val arr = sm.getMethod("listServices").invoke(null) as? Array<*>
        arr?.mapNotNull { it?.toString() } ?: emptyList()
      }.getOrDefault(emptyList())

    val filtered =
      all.filter { name ->
        val l = name.lowercase()
        l.contains("wifi") ||
          l.contains("sem_") ||
          l.contains("tether") ||
          l.contains("net") ||
          l.contains("conn") ||
          l.contains("mhs") ||
          l.contains("knox")
      }.sorted()

    val smClass = runCatching { Class.forName("android.os.ServiceManager") }.getOrNull()
    val getSvc = smClass?.let { runCatching { it.getMethod("getService", String::class.java) }.getOrNull() }

    return filtered.map { svcName ->
      val desc =
        runCatching {
          val binder = getSvc?.invoke(null, svcName) as? IBinder
          binder?.interfaceDescriptor
        }.getOrNull()
      if (!desc.isNullOrBlank()) "$svcName -> $desc" else svcName
    }
  }

  private data class InspectableTarget(
    val label: String,
    val instance: Any,
  )

  private data class DiscoveredTarget(
    val ownerLabel: String,
    val methodName: String,
    val paramTypes: List<String>,
    val signature: String,
    val category: String,
    val hasSystemPerm: Boolean,
  )

  @SuppressLint("WrongConstant", "PrivateApi", "DiscouragedPrivateApi")
  private fun resolveInspectableTargets(): List<InspectableTarget> {
    val out = mutableListOf<InspectableTarget>()
    val ctx = context

    val semWifi = runCatching { ctx?.getSystemService("sem_wifi") }.getOrNull()
    if (semWifi != null) {
      out.add(InspectableTarget("SemWifiManager", semWifi))
      extractInnerField(semWifi, "mService")?.let { stub ->
        out.add(InspectableTarget("ISemWifiManager", stub))
      }
    }

    if (wifiManager != null) {
      out.add(InspectableTarget("WifiManager", wifiManager))
      extractInnerField(wifiManager, "mService")?.let { stub ->
        out.add(InspectableTarget("IWifiManager", stub))
      }
    }

    val tethering = runCatching { ctx?.getSystemService("tethering") }.getOrNull()
    if (tethering != null) {
      out.add(InspectableTarget("TetheringManager", tethering))
      (extractInnerField(tethering, "mConnector") ?: extractInnerField(tethering, "mTetheringConnector"))?.let {
        out.add(InspectableTarget("ITetheringConnector", it))
      }
    }

    if (connectivityManager != null) {
      out.add(InspectableTarget("ConnectivityManager", connectivityManager))
      extractInnerField(connectivityManager, "mService")?.let { stub ->
        out.add(InspectableTarget("IConnectivityManager", stub))
      }
    }

    // Also resolve network_management binder service directly
    runCatching {
      val smClass = Class.forName("android.os.ServiceManager")
      val binder = smClass.getMethod("getService", String::class.java).invoke(null, "network_management") as? IBinder
      if (binder != null) {
        val stubClass = Class.forName("android.os.INetworkManagementService\$Stub")
        val svc = stubClass.getMethod("asInterface", IBinder::class.java).invoke(null, binder)
        if (svc != null) out.add(InspectableTarget("INetworkManagementService", svc))
      }
    }

    return out
  }

  private fun extractInnerField(obj: Any, fieldName: String): Any? {
    var cur: Class<*>? = obj.javaClass
    while (cur != null && cur != Any::class.java) {
      val f = runCatching { cur.getDeclaredField(fieldName) }.getOrNull()
      if (f != null) {
        f.isAccessible = true
        return runCatching { f.get(obj) }.getOrNull()
      }
      cur = cur.superclass
    }
    return null
  }

  private fun probeSamsungHotspotProviders(execUid: Int, inventory: JSONArray) {
    val cr = context?.contentResolver ?: return
    val uris =
      listOf(
        "content://com.samsung.android.wifi.softap",
        "content://com.samsung.android.wifi.softap.provider/client",
        "content://com.samsung.android.net.wifi.softap/clients",
      )
    uris.forEach { uriStr ->
      try {
        val cursor = cr.query(Uri.parse(uriStr), null, null, null, null)
        if (cursor == null) {
          inventory.put(
            JSONObject()
              .put("apiName", "Provider: $uriStr")
              .put("executionUid", execUid)
              .put("outcome", "UNAVAILABLE")
              .put("permissionOrException", "null cursor")
              .put("notes", "Provider not registered or returned null"),
          )
        } else {
          cursor.use { c ->
            inventory.put(
              JSONObject()
                .put("apiName", "Provider: $uriStr")
                .put("executionUid", execUid)
                .put("outcome", "SUCCESS")
                .put("permissionOrException", "none")
                .put("notes", "rows=${c.count}, cols=${c.columnNames.joinToString(",")}"),
            )
          }
        }
      } catch (t: Throwable) {
        val cause = unwrap(t)
        inventory.put(
          JSONObject()
            .put("apiName", "Provider: $uriStr")
            .put("executionUid", execUid)
            .put("outcome", if (cause is SecurityException) "PERMISSION_DENIED" else "FAILURE")
            .put("permissionOrException", "${cause.javaClass.simpleName}: ${cause.message}")
            .put("notes", "ContentResolver.query failed from uid=$execUid")
            .put("stackTrace", Log.getStackTraceString(cause)),
        )
      }
    }
  }

  private fun isHotspotOrPauseMethod(name: String): Boolean {
    val l = name.lowercase()
    return l.contains("pause") ||
      l.contains("resume") ||
      l.contains("softap") ||
      l.contains("wifiap") ||
      l.contains("mhs") ||
      l.contains("hotspot") ||
      l.contains("tether") ||
      ((l.contains("share") || l.contains("sharing")) &&
        (l.contains("wifi") || l.contains("ap") || l.contains("client") || l.contains("data"))) ||
      ((l.contains("client") || l.contains("station") || l.contains("stalist")) &&
        (l.contains("softap") || l.contains("wifiap") || l.contains("mhs") || l.contains("data") || l.contains("limit") || l.contains("block") || l.contains("allow") || l.contains("pause") || l.contains("internet")))
  }

  private fun classifyMethod(name: String): String {
    val l = name.lowercase()
    if (l.contains("disassoc") || l.contains("disconnect") || l.contains("kick")) {
      return "LEGACY_DISCONNECT_EXCLUDED"
    }
    if (l == "setwifisharingenabled" || l == "iswifisharingenabled" || l == "setwifiapenabled") {
      return "HOTSPOT_UPSTREAM_TOGGLE_EXCLUDED"
    }
    if (l == "setwifiapclientmobiledatalimit" || l == "setwifiapclienttimelimit") {
      return "SCOPE_B_CLIENT_LIMIT"
    }
    if (l == "getwifiapdailydatalimit" || l == "setwifiapdailydatalimit" || l == "getwifiaptodaystotaldatausage") {
      return "SCOPE_C_GLOBAL_QUOTA"
    }

    val isSetterOrAction =
      !l.startsWith("get") &&
        !l.startsWith("is") &&
        !l.startsWith("on") &&
        !l.startsWith("register") &&
        !l.startsWith("unregister")
    val hasPauseOrShareVerb =
      l.contains("pause") ||
        l.contains("resume") ||
        l.contains("suspend") ||
        ((l.contains("sharing") || l.contains("internet")) &&
          (l.startsWith("set") || l.startsWith("enable") || l.startsWith("disable") || l.startsWith("toggle") || l.startsWith("update")))
    val hasHotspotContext =
      l.contains("softap") ||
        l.contains("wifiap") ||
        l.contains("mhs") ||
        l.contains("hotspot") ||
        l.contains("tether") ||
        l.contains("client") ||
        l.contains("station") ||
        l.contains("sharing")
    if (isSetterOrAction && hasPauseOrShareVerb && hasHotspotContext) {
      return "PAUSE_RESUME_CANDIDATE"
    }
    if (isSetterOrAction &&
      (l.contains("datalimit") || l.contains("limit") || l.contains("quota") || l.contains("traffic") || l.contains("smartclient") || l.contains("smartmhs")) &&
      hasHotspotContext
    ) {
      return "DATA_CONTROL_CANDIDATE"
    }
    if ((l.startsWith("get") || l.startsWith("is")) &&
      (l.contains("client") || l.contains("station") || l.contains("stalist") || l.contains("mhs") || l.contains("wifiap") || l.contains("softap") || l.contains("pause"))
    ) {
      return "READ_ONLY_GETTER"
    }
    return "OTHER_AP_OR_TETHER"
  }

  private fun buildInvocationArgs(method: Method, normalizedMac: String, pause: Boolean): Array<Any>? {
    val types = method.parameterTypes
    return when (types.size) {
      1 -> {
        val arg0 = coerceMacArg(types[0], normalizedMac) ?: return null
        arrayOf(arg0)
      }
      2 -> {
        val macArg = coerceMacArg(types[0], normalizedMac) ?: return null
        val stateArg: Any =
          when (types[1]) {
            Boolean::class.javaPrimitiveType, Boolean::class.javaObjectType -> pause
            Int::class.javaPrimitiveType, Int::class.javaObjectType -> if (pause) 1 else 0
            String::class.java -> if (pause) "pause" else "resume"
            else -> return null
          }
        arrayOf(macArg, stateArg)
      }
      else -> null
    }
  }

  private fun coerceMacArg(paramType: Class<*>, normalizedMac: String): Any? {
    if (paramType == String::class.java) return normalizedMac
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && paramType == MacAddress::class.java) {
      return runCatching { MacAddress.fromString(normalizedMac) }.getOrNull()
    }
    return null
  }

  private fun formatSignature(owner: String, method: Method): String {
    val params = method.parameterTypes.joinToString(", ") { it.simpleName }
    return "$owner.${method.name}($params)"
  }

  private fun summarizeSafeValue(name: String, value: Any?): String =
    when (value) {
      null -> "null"
      is Collection<*> ->
        if (value.isEmpty()) "List(size=0)"
        else "List(size=${value.size}): " + value.take(8).joinToString("; ") { redactSecrets(it.toString()).take(64) }
      is Map<*, *> -> "Map(size=${value.size})"
      is Array<*> -> "Array(size=${value.size})"
      is Boolean, is Number -> value.toString()
      is String -> if (name.contains("Ssid", true)) redactSsid(value) else redactSecrets(value).take(140)
      else -> redactSecrets(value.toString()).take(140)
    }

  private data class CommandResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
  )

  private fun runBoundedCommand(cmdArgs: List<String>, timeoutMs: Long): CommandResult {
    return try {
      val proc = ProcessBuilder(cmdArgs).start()
      runCatching { proc.outputStream.close() }
      val outBuf = StringBuilder()
      val errBuf = StringBuilder()
      val outThread =
        Thread {
          BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
            var line = br.readLine()
            var count = 0
            while (line != null && count < 450) {
              outBuf.appendLine(line)
              count++
              line = br.readLine()
            }
          }
        }
      val errThread =
        Thread {
          BufferedReader(InputStreamReader(proc.errorStream)).use { br ->
            var line = br.readLine()
            var count = 0
            while (line != null && count < 150) {
              errBuf.appendLine(line)
              count++
              line = br.readLine()
            }
          }
        }
      outThread.start()
      errThread.start()

      val finished =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
          proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        } else {
          val deadline = System.currentTimeMillis() + timeoutMs
          var done = false
          while (System.currentTimeMillis() < deadline) {
            if (runCatching { proc.exitValue() }.isSuccess) {
              done = true
              break
            }
            Thread.sleep(30L)
          }
          done
        }
      if (!finished) {
        proc.destroy()
        outThread.join(250L)
        errThread.join(250L)
        return CommandResult(-1, outBuf.toString(), "Command timed out after ${timeoutMs}ms")
      }
      outThread.join(400L)
      errThread.join(400L)
      CommandResult(proc.exitValue(), outBuf.toString(), errBuf.toString())
    } catch (t: Throwable) {
      CommandResult(-1, "", "${t.javaClass.simpleName}: ${t.message}")
    }
  }

  private fun captureFilteredCommand(
    cmdArgs: List<String>,
    filterRegex: Regex?,
    maxLines: Int,
  ): List<String> {
    val res = runBoundedCommand(cmdArgs, timeoutMs = 3_500L)
    val raw =
      if (res.exitCode != 0 && res.stdout.isBlank()) {
        return listOf("CMD(${cmdArgs.joinToString(" ")}) exit=${res.exitCode}: ${res.stderr.trim().take(180)}")
      } else {
        res.stdout
      }
    return raw
      .lineSequence()
      .map { it.trimEnd() }
      .filter { line ->
        line.isNotBlank() && (filterRegex == null || filterRegex.containsMatchIn(line))
      }
      .map { redactSecrets(it).take(220) }
      .toList()
      .takeLast(maxLines)
  }

  private fun computeQuickConfigSummary(config: Any): String {
    val hash =
      runCatching { config.javaClass.getMethod("getSsid").invoke(config)?.toString()?.length ?: 0 }
        .getOrDefault(0)
    val ctrl =
      runCatching {
        config.javaClass.getMethod("isClientControlByUserEnabled").invoke(config)
      }.getOrNull()
    val allowed =
      runCatching {
        (config.javaClass.getMethod("getAllowedClientList").invoke(config) as? List<*>)?.joinToString(",")
      }.getOrNull()
    val blocked =
      runCatching {
        (config.javaClass.getMethod("getBlockedClientList").invoke(config) as? List<*>)?.joinToString(",")
      }.getOrNull()
    return "ssidLen=$hash|ctrl=$ctrl|allowed=[$allowed]|blocked=[$blocked]"
  }

  private fun normalizeMac(mac: String): String? {
    val trimmed = mac.trim().lowercase()
    return if (Regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$").matches(trimmed)) trimmed else null
  }

  private fun unwrap(t: Throwable): Throwable =
    if (t is InvocationTargetException && t.targetException != null) t.targetException else t

  private fun redactSsid(ssid: String?): String {
    if (ssid.isNullOrEmpty()) return "<empty>"
    return if (ssid.length <= 3) "***" else "${ssid.take(2)}***${ssid.takeLast(1)} (len=${ssid.length})"
  }

  private fun redactSecrets(raw: String): String {
    var out = raw
    SECRET_PATTERNS.forEach { regex ->
      out = out.replace(regex) { match ->
        val prefix = match.value.substringBefore('=').substringBefore(':')
        if (match.value.contains(':')) "$prefix:\"[REDACTED]\"" else "$prefix=[REDACTED]"
      }
    }
    return out
  }

  companion object {
    private val SECRET_PATTERNS =
      listOf(
        Regex("(?i)(passphrase|preSharedKey|password|psk)\\s*[=:]\\s*[^,\\s}\\]]+"),
        Regex("(?i)\"(passphrase|preSharedKey|password|psk)\"\\s*:\\s*\"[^\"]*\""),
      )

    private val HOTSPOT_LINE_FILTER =
      Regex("(?i)(softap|wifiap|mhs|client|pause|resume|sharing|blocked|allowed|sta_|smart|swlan|data_limit|datalimit|timelimit|remaintime|daily|limit|quota|todays|misdatapaused|usage|mac|paused)")

    private val TETHER_LINE_FILTER =
      Regex("(?i)(tether|softap|swlan|ap0|offload|bpf|client|upstream|downstream|pause|rule|uid)")

    private val NETMGMT_LINE_FILTER =
      Regex("(?i)(tether|swlan|ap0|softap|quota|bandwidth|alert|client|uid|iface|forward|nat|pause)")
  }
}
