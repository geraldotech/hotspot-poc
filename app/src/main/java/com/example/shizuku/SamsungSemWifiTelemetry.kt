package com.example.shizuku

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import org.json.JSONObject

/**
 * Pure-reflection telemetry and metadata reader for Samsung `SemWifiManager` / `ISemWifiManager`
 * across all three distinct control scopes:
 * - Scope A: Per-client Pause/Resume (`setWifiApClientDataPaused`, `getWifiApClientDetails`)
 * - Scope B: Per-client native limits & usage callbacks (`setWifiApClientMobileDataLimit`, `setWifiApClientTimeLimit`, `registerClient*DataUsageCallback`)
 * - Scope C: Global hotspot daily quota (`getWifiApDailyDataLimit`, `setWifiApDailyDataLimit`, `getWifiApTodaysTotalDataUsage`)
 */
class SamsungSemWifiTelemetry {

  data class ClientTelemetryRecord(
    val mac: String,
    val detectedName: String? = null,
    val matchedMacFormat: String? = null,
    val ipAddress: String? = null,
    val txBytes: Long? = null,
    val rxBytes: Long? = null,
    val totalBytes: Long? = null,
    val pausedByPlatform: Boolean? = null,
    val dataLimitRaw: Long? = null,
    val timeLimitRaw: Long? = null,
    val remainingTimeRaw: Long? = null,
    val detailsSummary: String = "",
    val rawDetailsDump: String = "",
    val source: String = "Unavailable",
    val pausePropertyName: String? = null,
    val pauseReadSource: String? = null,
    val observedAtMs: Long = System.currentTimeMillis(),
  )

  data class GlobalQuotaSnapshot(
    val readable: Boolean = false,
    val dailyDataLimitRaw: Long? = null,
    val todaysTotalUsageRaw: Long? = null,
    val limitMethodPresent: Boolean = false,
    val usageMethodPresent: Boolean = false,
    val setMethodPresent: Boolean = false,
    val setMethodSignature: String = "Not found",
    val detailsSummary: String = "",
    val error: String? = null,
  )

  private val callbackTelemetryByMac = ConcurrentHashMap<String, ClientTelemetryRecord>()
  private var registeredTrafficCallbackProxy: Any? = null
  private var registeredTrafficCallbackMethodName: String? = null
  private var callbackRegistrationStatus: String = "Not attempted"

  fun getCallbackStatus(): String = callbackRegistrationStatus

  fun inspectTrackedMethodMetadata(semWifi: Any?, iSemWifi: Any?): List<JSONObject> {
    val trackedNames =
      listOf(
        // Scope A: Per-client Pause Sharing & Details
        "setWifiApClientDataPaused",
        "getWifiApClientDetails",
        "getMHSClientTrafficDetails",
        // Scope B: Per-client Limits & Callbacks
        "setWifiApClientMobileDataLimit",
        "setWifiApClientTimeLimit",
        "registerClientDataUsageCallback",
        "registerClientListDataUsageCallback",
        "unregisterClientDataUsageCallback",
        "unregisterClientListDataUsageCallback",
        // Scope C: Global Hotspot Data Quota
        "getWifiApDailyDataLimit",
        "setWifiApDailyDataLimit",
        "getWifiApTodaysTotalDataUsage",
        // Excluded legacy disconnect API (never used for Pause Sharing)
        "wifiApDisassocSta",
      )
    val results = mutableListOf<JSONObject>()
    val owners =
      buildList {
        if (semWifi != null) add("SemWifiManager" to semWifi)
        if (iSemWifi != null) add("ISemWifiManager" to iSemWifi)
      }

    for (name in trackedNames) {
      var foundAny = false
      for ((ownerLabel, instance) in owners) {
        val matches = instance.javaClass.methods.filter { it.name == name }
        for (m in matches) {
          foundAny = true
          val params = m.parameterTypes.joinToString(", ") { it.simpleName }
          val cbMethodsNote =
            m.parameterTypes
              .firstOrNull { it.isInterface && !it.name.startsWith("java.") }
              ?.let { iface ->
                val ifaceMethods = iface.methods.filter { it.declaringClass != Any::class.java }
                  .joinToString("; ") { "${it.name}(${it.parameterTypes.joinToString(",") { p -> p.simpleName }})" }
                " | cb=${iface.simpleName}[$ifaceMethods]"
              }.orEmpty()
          val note =
            when (name) {
              "setWifiApClientDataPaused" ->
                "Scope A: Primary native Samsung Pause/Resume target"
              "getWifiApClientDetails", "getMHSClientTrafficDetails" ->
                "Scope A/B: Client state & usage reader"
              "setWifiApClientMobileDataLimit", "setWifiApClientTimeLimit" ->
                "Scope B: Per-client limit setter (probe explicitly to verify raw units & reset semantics)"
              "registerClientDataUsageCallback", "registerClientListDataUsageCallback",
              "unregisterClientDataUsageCallback", "unregisterClientListDataUsageCallback" ->
                "Scope B: Usage callback ($callbackRegistrationStatus)$cbMethodsNote"
              "getWifiApDailyDataLimit", "setWifiApDailyDataLimit", "getWifiApTodaysTotalDataUsage" ->
                "Scope C: Global entire-hotspot quota API (kept independent from per-client controls)"
              "wifiApDisassocSta" ->
                "EXCLUDED: Legacy STA disassociation (must NOT be used for Pause Sharing)"
              else -> "Samsung SoftAP method"
            }
          results.add(
            JSONObject()
              .put("owner", ownerLabel)
              .put("method", name)
              .put("signature", "$ownerLabel.$name($params) -> ${m.returnType.simpleName}")
              .put("present", true)
              .put("note", note)
          )
        }
      }
      if (!foundAny) {
        results.add(
          JSONObject()
            .put("owner", "SemWifiManager")
            .put("method", name)
            .put("signature", "Not present")
            .put("present", false)
            .put("note", "Method not found on inspected SemWifiManager/ISemWifiManager")
        )
      }
    }
    return results
  }

  fun tryRegisterTrafficCallbacks(semWifi: Any?): String {
    if (semWifi == null) {
      callbackRegistrationStatus = "SemWifiManager unavailable"
      return callbackRegistrationStatus
    }
    if (registeredTrafficCallbackProxy != null) {
      return callbackRegistrationStatus
    }

    val targetMethods =
      semWifi.javaClass.methods
        .filter {
          it.name == "registerClientListDataUsageCallback" ||
            it.name == "registerClientDataUsageCallback"
        }
        .sortedBy { if (it.name == "registerClientListDataUsageCallback") 0 else 1 }

    if (targetMethods.isEmpty()) {
      callbackRegistrationStatus = "No registerClient*DataUsageCallback exposed"
      return callbackRegistrationStatus
    }

    val errors = mutableListOf<String>()
    for (method in targetMethods) {
      val args = buildTrafficCallbackArgs(method) ?: run {
        errors.add("${method.name}(${method.parameterTypes.joinToString { it.simpleName }}): unsupported param shape")
        continue
      }
      try {
        method.invoke(semWifi, *args)
        registeredTrafficCallbackProxy = args.firstOrNull { Proxy.isProxyClass(it.javaClass) }
        registeredTrafficCallbackMethodName = method.name
        callbackRegistrationStatus = "Registered ${method.name} successfully"
        return callbackRegistrationStatus
      } catch (t: Throwable) {
        val cause = unwrap(t)
        errors.add("${method.name} failed: ${cause.javaClass.simpleName}: ${cause.message}")
      }
    }
    callbackRegistrationStatus = errors.joinToString(" | ")
    return callbackRegistrationStatus
  }

  /**
   * Scope C: Reads global entire-hotspot daily limit and today's total data usage without modifying anything.
   */
  fun readGlobalQuotaSnapshot(semWifi: Any?): GlobalQuotaSnapshot {
    if (semWifi == null) {
      return GlobalQuotaSnapshot(readable = false, error = "SemWifiManager unavailable")
    }
    val limitMethod =
      semWifi.javaClass.methods.firstOrNull { it.name == "getWifiApDailyDataLimit" && it.parameterCount == 0 }
    val usageMethod =
      semWifi.javaClass.methods.firstOrNull { it.name == "getWifiApTodaysTotalDataUsage" && it.parameterCount == 0 }
    val setMethod =
      semWifi.javaClass.methods.firstOrNull { it.name == "setWifiApDailyDataLimit" && it.parameterCount == 1 }

    val errors = mutableListOf<String>()
    var limitRaw: Long? = null
    var usageRaw: Long? = null

    if (limitMethod != null) {
      try {
        limitRaw = toLongValue(limitMethod.invoke(semWifi))
      } catch (t: Throwable) {
        val cause = unwrap(t)
        errors.add("getWifiApDailyDataLimit: ${cause.javaClass.simpleName}: ${cause.message}")
      }
    }
    if (usageMethod != null) {
      try {
        usageRaw = toLongValue(usageMethod.invoke(semWifi))
      } catch (t: Throwable) {
        val cause = unwrap(t)
        errors.add("getWifiApTodaysTotalDataUsage: ${cause.javaClass.simpleName}: ${cause.message}")
      }
    }

    val setSig =
      setMethod?.let { m ->
        "SemWifiManager.${m.name}(${m.parameterTypes.joinToString(", ") { it.simpleName }}) -> ${m.returnType.simpleName}"
      } ?: "Not found"

    val details = buildString {
      append("dailyLimitRaw=${limitRaw ?: "unread"} (${limitMethod?.returnType?.simpleName ?: "missing"})")
      append(", todaysUsageRaw=${usageRaw ?: "unread"} (${usageMethod?.returnType?.simpleName ?: "missing"})")
      if (errors.isNotEmpty()) append(" | errors=${errors.joinToString("; ")}")
    }

    return GlobalQuotaSnapshot(
      readable = limitRaw != null || usageRaw != null,
      dailyDataLimitRaw = limitRaw,
      todaysTotalUsageRaw = usageRaw,
      limitMethodPresent = limitMethod != null,
      usageMethodPresent = usageMethod != null,
      setMethodPresent = setMethod != null,
      setMethodSignature = setSig,
      detailsSummary = details,
      error = errors.takeIf { it.isNotEmpty() }?.joinToString("; "),
    )
  }

  fun readAllClientTelemetry(
    semWifi: Any?,
    macs: Collection<String>,
    dumpsysFallbackLines: List<String> = emptyList(),
  ): Map<String, ClientTelemetryRecord> {
    val nowMs = System.currentTimeMillis()
    val maxCallbackAgeMs = 10_000L
    val normalizedMacs = macs.mapNotNull { normalizeMac(it) }.distinct()
    val result = LinkedHashMap<String, ClientTelemetryRecord>()

    for (mac in normalizedMacs) {
      callbackTelemetryByMac[mac]
        ?.takeIf { nowMs - it.observedAtMs <= maxCallbackAgeMs }
        ?.let { result[mac] = it }
    }

    if (semWifi != null) {
      val trafficMap = readMhsClientTrafficDetails(semWifi)
      for ((mac, rec) in trafficMap) {
        result[mac] = mergeRecords(result[mac], rec)
      }

      for (mac in normalizedMacs) {
        val detailRec = readWifiApClientDetails(semWifi, mac)
        if (detailRec != null) {
          result[mac] = mergeRecords(result[mac], detailRec)
        }
      }
    }

    // Fallback: multi-line bottom-up dumpsys sem_wifi scan when pausedByPlatform is still missing
    if (dumpsysFallbackLines.isNotEmpty()) {
      for (mac in normalizedMacs) {
        val existing = result[mac]
        if (existing?.pausedByPlatform == null) {
          val parsedPause = parsePauseFlagFromLines(mac, dumpsysFallbackLines)
          if (parsedPause != null) {
            result[mac] =
              mergeRecords(
                existing,
                ClientTelemetryRecord(
                  mac = mac,
                  pausedByPlatform = parsedPause,
                  detailsSummary = "dumpsys sem_wifi pause=$parsedPause",
                  rawDetailsDump = existing?.rawDetailsDump ?: "dumpsys sem_wifi pause=$parsedPause",
                  source = existing?.source?.takeIf { it != "Unavailable" }?.let { "$it + dumpsys" }
                    ?: "dumpsys sem_wifi",
                  pausePropertyName = "dumpsys_line",
                  pauseReadSource = "dumpsys sem_wifi",
                  observedAtMs = nowMs,
                ),
              )
          }
        }
      }
    }

    return result
  }

  fun readMhsClientTrafficDetails(semWifi: Any): Map<String, ClientTelemetryRecord> {
    val out = LinkedHashMap<String, ClientTelemetryRecord>()
    val method =
      semWifi.javaClass.methods.firstOrNull {
        it.name == "getMHSClientTrafficDetails" && it.parameterCount == 0
      } ?: return out

    val raw =
      runCatching { method.invoke(semWifi) }.getOrElse {
        return out
      } ?: return out

    when (raw) {
      is Collection<*> -> {
        raw.filterNotNull().forEach { item ->
          parseDynamicClientObject(item, knownMac = null, source = "SemWifiManager.getMHSClientTrafficDetails")
            ?.let { rec -> out[rec.mac] = mergeRecords(out[rec.mac], rec) }
        }
      }
      is Map<*, *> -> {
        raw.forEach { (k, v) ->
          val mac = normalizeMac(k?.toString().orEmpty())
          if (v != null) {
            parseDynamicClientObject(v, knownMac = mac, source = "SemWifiManager.getMHSClientTrafficDetails")
              ?.let { rec -> out[rec.mac] = mergeRecords(out[rec.mac], rec) }
          }
        }
      }
      is String -> {
        raw.lineSequence().forEach { line ->
          val foundMac = MAC_REGEX.find(line)?.value?.let { normalizeMac(it) }
          if (foundMac != null) {
            parseKeyValueString(foundMac, line, "SemWifiManager.getMHSClientTrafficDetails")
              ?.let { rec -> out[foundMac] = mergeRecords(out[foundMac], rec) }
          }
        }
      }
    }
    return out
  }

  /**
   * Probes `SemWifiManager.getWifiApClientDetails(String)` trying both lowercase and uppercase MACs
   * so One UI case-sensitive internal maps are never silently missed.
   */
  fun readWifiApClientDetails(semWifi: Any, macInput: String): ClientTelemetryRecord? {
    val norm = normalizeMac(macInput) ?: return null
    val method =
      semWifi.javaClass.methods.firstOrNull {
        it.name == "getWifiApClientDetails" &&
          it.parameterCount == 1 &&
          it.parameterTypes[0] == String::class.java
      } ?: return null

    val candidates = listOf(macInput.trim(), norm, norm.uppercase(Locale.US)).distinct()
    for (macArg in candidates) {
      val raw = runCatching { method.invoke(semWifi, macArg) }.getOrNull() ?: continue
      val parsed =
        parseDynamicClientObject(
          obj = raw,
          knownMac = norm,
          source = "SemWifiManager.getWifiApClientDetails($macArg)",
        )
      if (parsed != null) {
        return parsed.copy(matchedMacFormat = macArg)
      }
    }
    return null
  }

  fun parseDynamicClientObject(
    obj: Any,
    knownMac: String?,
    source: String,
  ): ClientTelemetryRecord? {
    if (obj is String) {
      val mac = knownMac ?: MAC_REGEX.find(obj)?.value?.let { normalizeMac(it) } ?: return null
      return parseKeyValueString(mac, obj, source)
    }
    if (obj is Bundle) {
      val mac =
        knownMac
          ?: normalizeMac(obj.getString("mac") ?: obj.getString("macAddress") ?: "")
          ?: return null
      val ip = obj.getString("ip") ?: obj.getString("ipAddress")
      val devName =
        listOf("deviceName", "hostName", "clientName", "name", "mDeviceName", "dhcpName")
          .firstNotNullOfOrNull { k -> obj.getString(k)?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", true) } }
      val paused = readBundlePausedBoolean(obj)
      val tx = readBundleLong(obj, listOf("txBytes", "tx", "mTxBytes"))
      val rx = readBundleLong(obj, listOf("rxBytes", "rx", "mRxBytes"))
      val total = readBundleLong(obj, listOf("totalBytes", "dataUsage", "usageBytes")) ?: sumNullable(tx, rx)
      val dataLimit = readBundleLong(obj, listOf("dataLimit", "mobileDataLimit", "mMobileDataLimit"))
      val timeLimit = readBundleLong(obj, listOf("timeLimit", "mTimeLimit", "durationLimit"))
      val remainTime = readBundleLong(obj, listOf("remainTime", "remainingTime", "mRemainTime"))
      val rawDump =
        obj.keySet().sorted().joinToString(", ") { k ->
          @Suppress("DEPRECATION")
          "$k=${obj.get(k)}"
        }.take(420)
      return ClientTelemetryRecord(
        mac = mac,
        detectedName = devName,
        ipAddress = ip,
        txBytes = tx,
        rxBytes = rx,
        totalBytes = total,
        pausedByPlatform = paused,
        dataLimitRaw = dataLimit,
        timeLimitRaw = timeLimit,
        remainingTimeRaw = remainTime,
        detailsSummary = "Bundle(${obj.keySet().joinToString(",")})",
        rawDetailsDump = rawDump,
        source = source,
      )
    }

    val cls = obj.javaClass
    val props = LinkedHashMap<String, Any?>()

    // Extract safe zero-arg getters first (excluding Object methods & credential getters)
    cls.methods
      .filter {
        it.parameterCount == 0 &&
          it.declaringClass != Any::class.java &&
          it.returnType != Void.TYPE &&
          !it.name.contains("Class", ignoreCase = true) &&
          !it.name.contains("Password", ignoreCase = true) &&
          !it.name.contains("Passphrase", ignoreCase = true) &&
          !it.name.contains("Psk", ignoreCase = true) &&
          (it.name.startsWith("get") || it.name.startsWith("is") || it.name.startsWith("has") ||
            it.name.contains("pause", ignoreCase = true) || it.name.contains("limit", ignoreCase = true))
      }
      .sortedBy { it.name }
      .forEach { m ->
        runCatching { props[m.name] = m.invoke(obj) }
      }

    // Extract declared fields across hierarchy
    var cur: Class<*>? = cls
    while (cur != null && cur != Any::class.java) {
      cur.declaredFields
        .filter { f ->
          val n = f.name.lowercase()
          !n.contains("password") && !n.contains("passphrase") && !n.contains("psk")
        }
        .forEach { f ->
          runCatching {
            f.isAccessible = true
            props.putIfAbsent(f.name, f.get(obj))
          }
        }
      cur = cur.superclass
    }

    val embeddedMac =
      findStringProp(props, listOf("mac", "macaddress", "stamac", "deviceaddress"))
        ?.let { normalizeMac(it) }
        ?: MAC_REGEX.find(obj.toString())?.value?.let { normalizeMac(it) }
    if (knownMac != null && embeddedMac != null && !embeddedMac.equals(knownMac, ignoreCase = true)) {
      // Reject mismatched client record so another client's pause bit can never bleed across MACs
      return null
    }
    val macCandidate = knownMac ?: embeddedMac ?: return null

    val ip = findStringProp(props, listOf("ip", "ipaddress", "clientip"))
    val devName =
      findStringProp(props, listOf("devicename", "hostname", "clientname", "mdevicename", "dhcpname", "getname"))
        ?.trim()
        ?.takeIf { it.isNotEmpty() && !it.equals("null", true) && !it.equals(macCandidate, true) }
    val pausedMatch = findPausedBooleanPropWithName(props)
    val tx = findLongProp(props, listOf("txbytes", "txdata", "sentbytes", "uploadbytes"))
    val rx = findLongProp(props, listOf("rxbytes", "rxdata", "recvbytes", "receivedbytes", "downloadbytes"))
    val explicitTotal =
      findLongProp(props, listOf("totalbytes", "datausage", "useddata", "mobiledatausage", "usage"))
    val total = explicitTotal ?: sumNullable(tx, rx)
    val dataLimit = findLongProp(props, listOf("mobiledatalimit", "datalimit", "quota"))
    val timeLimit = findLongProp(props, listOf("timelimit", "durationlimit"))
    val remainTime = findLongProp(props, listOf("remaintime", "remainingtime", "timeleft"))

    val toStrParsed = parseKeyValueString(macCandidate, obj.toString(), source)
    val finalPaused = pausedMatch?.second ?: toStrParsed?.pausedByPlatform
    val finalPauseProp = if (pausedMatch != null) pausedMatch.first else toStrParsed?.pausePropertyName
    val summary =
      props.entries.take(12).joinToString(", ") { "${it.key}=${it.value}" }
        .ifBlank { obj.toString().take(200) }
    val rawDump =
      "${cls.simpleName}{" +
        props.entries.joinToString(", ") { "${it.key}=${it.value}" }.take(460) +
        "}"

    return ClientTelemetryRecord(
      mac = macCandidate,
      detectedName = devName ?: toStrParsed?.detectedName,
      ipAddress = ip ?: toStrParsed?.ipAddress,
      txBytes = tx ?: toStrParsed?.txBytes,
      rxBytes = rx ?: toStrParsed?.rxBytes,
      totalBytes = total ?: toStrParsed?.totalBytes,
      pausedByPlatform = finalPaused,
      dataLimitRaw = dataLimit ?: toStrParsed?.dataLimitRaw,
      timeLimitRaw = timeLimit ?: toStrParsed?.timeLimitRaw,
      remainingTimeRaw = remainTime ?: toStrParsed?.remainingTimeRaw,
      detailsSummary = summary.take(200),
      rawDetailsDump = rawDump,
      source = source,
      pausePropertyName = finalPauseProp,
      pauseReadSource = if (finalPaused != null) source else null,
      observedAtMs = System.currentTimeMillis(),
    )
  }

  private fun buildTrafficCallbackArgs(method: Method): Array<Any>? {
    val paramTypes = method.parameterTypes
    val args = ArrayList<Any>(paramTypes.size)
    for (pType in paramTypes) {
      when {
        pType == Executor::class.java -> args.add(Executor { it.run() })
        pType == Handler::class.java -> args.add(Handler(Looper.getMainLooper()))
        pType == Long::class.javaPrimitiveType || pType == Long::class.javaObjectType -> args.add(2_000L)
        pType == Int::class.javaPrimitiveType || pType == Int::class.javaObjectType -> args.add(2_000)
        pType.isInterface -> {
          val proxy =
            Proxy.newProxyInstance(pType.classLoader, arrayOf(pType)) { p, m, cbArgs ->
              when (m.name) {
                "equals" -> p === cbArgs?.firstOrNull()
                "hashCode" -> System.identityHashCode(p)
                "toString" -> "SemTrafficCbProxy@${System.identityHashCode(p)}"
                else -> {
                  handleTrafficCallbackPayload(cbArgs)
                  null
                }
              }
            }
          args.add(proxy)
        }
        else -> return null
      }
    }
    return args.toTypedArray()
  }

  private fun handleTrafficCallbackPayload(cbArgs: Array<out Any?>?) {
    if (cbArgs.isNullOrEmpty()) return
    for (arg in cbArgs) {
      when (arg) {
        is Collection<*> ->
          arg.filterNotNull().forEach { item ->
            parseDynamicClientObject(item, null, registeredTrafficCallbackMethodName ?: "SemTrafficCallback")
              ?.let { rec -> callbackTelemetryByMac[rec.mac] = mergeRecords(callbackTelemetryByMac[rec.mac], rec) }
          }
        is Map<*, *> ->
          arg.forEach { (k, v) ->
            val mac = normalizeMac(k?.toString().orEmpty())
            if (v != null) {
              parseDynamicClientObject(v, mac, registeredTrafficCallbackMethodName ?: "SemTrafficCallback")
                ?.let { rec -> callbackTelemetryByMac[rec.mac] = mergeRecords(callbackTelemetryByMac[rec.mac], rec) }
            }
          }
        is String -> {
          val mac = MAC_REGEX.find(arg)?.value?.let { normalizeMac(it) }
          if (mac != null) {
            parseKeyValueString(mac, arg, registeredTrafficCallbackMethodName ?: "SemTrafficCallback")
              ?.let { rec -> callbackTelemetryByMac[mac] = mergeRecords(callbackTelemetryByMac[mac], rec) }
          }
        }
        else -> if (arg != null) {
          parseDynamicClientObject(arg, null, registeredTrafficCallbackMethodName ?: "SemTrafficCallback")
            ?.let { rec -> callbackTelemetryByMac[rec.mac] = mergeRecords(callbackTelemetryByMac[rec.mac], rec) }
        }
      }
    }
  }

  /**
   * Bottom-up & multi-line block parser for `dumpsys sem_wifi` so historical log entries earlier
   * in the dump do not override active client state near the bottom, and multi-line client objects
   * (MAC on line i, pause state on i..i+6) are accurately captured.
   */
  fun parsePauseFlagFromLines(mac: String, lines: List<String>): Boolean? {
    val norm = normalizeMac(mac) ?: return null
    for (idx in lines.indices.reversed()) {
      val lineLower = lines[idx].lowercase()
      if (!lineLower.contains(norm)) continue

      // Check inline first
      extractPauseBoolFromText(lineLower)?.let { return it }

      // Check indented block window lines immediately following the MAC header
      val windowEnd = (idx + 6).coerceAtMost(lines.lastIndex)
      for (j in (idx + 1)..windowEnd) {
        val subLower = lines[j].lowercase()
        val otherMac = MAC_REGEX.find(subLower)?.value?.lowercase()
        if (otherMac != null && otherMac != norm) break
        extractPauseBoolFromText(subLower)?.let { return it }
      }
    }
    return null
  }

  private fun extractPauseBoolFromText(lower: String): Boolean? {
    if (lower.contains("autopause")) return null
    val patternsTrue =
      listOf(
        "isdatapaused=true",
        "isdatapaused: true",
        "misdatapaused=true",
        "datapaused=true",
        "datapaused: true",
        "clientdatapaused=true",
        "ispaused=true",
        "ispaused: true",
        "pause=true",
        "pause: true",
        "paused=true",
        "paused: true",
        "paused=1",
        "datapaused=1",
        "isdatapaused=1",
        "sharing=paused",
        "pausestate=paused",
      )
    val patternsFalse =
      listOf(
        "isdatapaused=false",
        "isdatapaused: false",
        "misdatapaused=false",
        "datapaused=false",
        "datapaused: false",
        "clientdatapaused=false",
        "ispaused=false",
        "ispaused: false",
        "pause=false",
        "pause: false",
        "paused=false",
        "paused: false",
        "paused=0",
        "datapaused=0",
        "isdatapaused=0",
        "sharing=active",
        "pausestate=active",
      )
    if (patternsTrue.any { lower.contains(it) }) return true
    if (patternsFalse.any { lower.contains(it) }) return false
    return null
  }

  private fun parseKeyValueString(
    mac: String,
    raw: String,
    source: String,
  ): ClientTelemetryRecord? {
    val lower = raw.lowercase()
    val paused = extractPauseBoolFromText(lower)
    val ip = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3})\b""").find(raw)?.groupValues?.getOrNull(1)
    val devName =
      Regex("""(?i)\b(?:deviceName|hostName|clientName|mDeviceName|name)\s*[=:]\s*([^\s,};]+)""")
        .find(raw)
        ?.groupValues
        ?.getOrNull(1)
        ?.trim('"', '\'', ' ')
        ?.takeIf { it.isNotEmpty() && !it.equals("null", true) && normalizeMac(it) == null }
    val tx = extractNamedNumber(raw, listOf("txBytes", "tx_bytes", "tx", "upload"))
    val rx = extractNamedNumber(raw, listOf("rxBytes", "rx_bytes", "rx", "download"))
    val total =
      extractNamedNumber(raw, listOf("totalBytes", "total_bytes", "usageBytes", "dataUsage", "usage"))
        ?: sumNullable(tx, rx)
    val dataLimit = extractNamedNumber(raw, listOf("mobileDataLimit", "dataLimit", "limitBytes"))
    val timeLimit = extractNamedNumber(raw, listOf("timeLimit", "durationLimit"))
    val remainTime = extractNamedNumber(raw, listOf("remainTime", "remainingTime"))

    if (paused == null && ip == null && total == null && dataLimit == null && timeLimit == null && devName == null) {
      return null
    }

    return ClientTelemetryRecord(
      mac = mac,
      detectedName = devName,
      ipAddress = ip,
      txBytes = tx,
      rxBytes = rx,
      totalBytes = total,
      pausedByPlatform = paused,
      dataLimitRaw = dataLimit,
      timeLimitRaw = timeLimit,
      remainingTimeRaw = remainTime,
      detailsSummary = raw.take(200),
      rawDetailsDump = raw.take(420),
      source = source,
    )
  }

  private fun mergeRecords(
    base: ClientTelemetryRecord?,
    incoming: ClientTelemetryRecord,
  ): ClientTelemetryRecord {
    if (base == null) return incoming
    val tx = incoming.txBytes ?: base.txBytes
    val rx = incoming.rxBytes ?: base.rxBytes
    val total = incoming.totalBytes ?: base.totalBytes ?: sumNullable(tx, rx)
    return base.copy(
      detectedName = incoming.detectedName ?: base.detectedName,
      matchedMacFormat = incoming.matchedMacFormat ?: base.matchedMacFormat,
      ipAddress = incoming.ipAddress ?: base.ipAddress,
      txBytes = tx,
      rxBytes = rx,
      totalBytes = total,
      pausedByPlatform = incoming.pausedByPlatform ?: base.pausedByPlatform,
      dataLimitRaw = incoming.dataLimitRaw ?: base.dataLimitRaw,
      timeLimitRaw = incoming.timeLimitRaw ?: base.timeLimitRaw,
      remainingTimeRaw = incoming.remainingTimeRaw ?: base.remainingTimeRaw,
      detailsSummary =
        if (incoming.detailsSummary.isNotBlank()) incoming.detailsSummary else base.detailsSummary,
      rawDetailsDump =
        if (incoming.rawDetailsDump.isNotBlank()) incoming.rawDetailsDump else base.rawDetailsDump,
      source = if (incoming.source != "Unavailable") incoming.source else base.source,
      pausePropertyName = if (incoming.pausedByPlatform != null) incoming.pausePropertyName else base.pausePropertyName,
      pauseReadSource = if (incoming.pausedByPlatform != null) incoming.pauseReadSource else base.pauseReadSource,
      observedAtMs = maxOf(incoming.observedAtMs, base.observedAtMs),
    )
  }

  private fun readBundlePausedBoolean(bundle: Bundle): Boolean? {
    val keys =
      listOf(
        "isDataPaused",
        "dataPaused",
        "mIsDataPaused",
        "mDataPaused",
        "isClientDataPaused",
        "isPaused",
        "paused",
        "sharingPaused",
        "pause",
      )
    for (k in keys) {
      if (bundle.containsKey(k)) {
        @Suppress("DEPRECATION")
        parseFlexBoolean(bundle.get(k))?.let { return it }
      }
    }
    return null
  }

  private fun readBundleLong(bundle: Bundle, keys: List<String>): Long? {
    for (k in keys) {
      if (bundle.containsKey(k)) {
        val v = bundle.getLong(k, -1L)
        if (v >= 0L) return v
      }
    }
    return null
  }

  private fun findStringProp(props: Map<String, Any?>, keys: List<String>): String? {
    for ((k, v) in props) {
      val kl = k.lowercase()
      if (keys.any { kl.contains(it) } && v is String && v.isNotBlank()) {
        return v
      }
    }
    return null
  }

  private fun findPausedBooleanProp(props: Map<String, Any?>): Boolean? =
    findPausedBooleanPropWithName(props)?.second

  private fun findPausedBooleanPropWithName(props: Map<String, Any?>): Pair<String, Boolean>? {
    val priorityGroups =
      listOf(
        listOf("isdatapaused", "isclientdatapaused", "getdatapaused", "getdatapausestatus"),
        listOf("misdatapaused", "mdatapaused", "datapaused", "clientdatapaused"),
        listOf("sharingpaused", "pausesharing", "getpausestate", "ispausesharing"),
        listOf("ispaused", "mispaused", "paused", "isclientpaused"),
      )
    val excludedTokens = listOf("autopause", "support", "capable", "history", "count", "reason", "allow", "can", "enable")
    for (group in priorityGroups) {
      for ((k, v) in props) {
        val kl = k.lowercase()
        if (excludedTokens.any { kl.contains(it) }) continue
        if (group.any { kl == it }) {
          parseFlexBoolean(v)?.let { return k to it }
        }
      }
    }
    return null
  }

  private fun parseFlexBoolean(value: Any?): Boolean? =
    when (value) {
      is Boolean -> value
      is Number -> value.toInt() != 0
      is String ->
        when (value.trim().lowercase()) {
          "true", "1", "paused", "yes" -> true
          "false", "0", "active", "resumed", "no" -> false
          else -> null
        }
      else -> null
    }

  private fun findLongProp(props: Map<String, Any?>, keys: List<String>): Long? {
    for ((k, v) in props) {
      val kl = k.lowercase()
      if (keys.any { kl.contains(it) }) {
        val lv = toLongValue(v)
        if (lv != null && lv >= 0L) return lv
      }
    }
    return null
  }

  private fun toLongValue(v: Any?): Long? =
    when (v) {
      is Number -> v.toLong()
      is String -> v.trim().toLongOrNull()
      else -> null
    }

  private fun extractNamedNumber(raw: String, names: List<String>): Long? {
    for (n in names) {
      val m = Regex("""(?i)\b$n\s*[=:]\s*(\d+)""").find(raw)
      val num = m?.groupValues?.getOrNull(1)?.toLongOrNull()
      if (num != null) return num
    }
    return null
  }

  private fun sumNullable(a: Long?, b: Long?): Long? =
    if (a != null && b != null) a + b else a ?: b

  private fun normalizeMac(mac: String): String? {
    val trimmed = mac.trim().lowercase()
    return if (Regex("^([0-9a-f]{2}:){5}[0-9a-f]{2}$").matches(trimmed)) trimmed else null
  }

  private fun unwrap(t: Throwable): Throwable =
    if (t is InvocationTargetException && t.targetException != null) t.targetException else t

  companion object {
    private val MAC_REGEX = Regex("([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
  }
}
