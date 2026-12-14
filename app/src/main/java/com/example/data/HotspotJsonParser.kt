package com.example.data

import com.example.model.ApiInventoryRow
import com.example.model.CapabilityName
import com.example.model.CapabilityProbeEntry
import com.example.model.CapabilityStatus
import com.example.model.DeviceEnvironment
import com.example.model.GlobalQuotaState
import com.example.model.HotspotRuntimeState
import com.example.model.NativePauseInvestigationState
import com.example.model.PauseCapabilityVerdict
import com.example.model.PauseMethodCandidate
import com.example.model.ShellCommandProbe
import com.example.model.SoftApConfigSummary
import com.example.model.UpstreamMode
import org.json.JSONArray
import org.json.JSONObject

internal data class ParsedProbe(
  val environment: DeviceEnvironment,
  val capabilities: List<CapabilityProbeEntry>,
  val inventory: List<ApiInventoryRow>,
  val hotspotState: HotspotRuntimeState,
  val upstreamMode: UpstreamMode,
  val configSummary: SoftApConfigSummary,
  val globalQuota: GlobalQuotaState,
)

internal data class LiveClientJson(
  val mac: String,
  val detectedName: String? = null,
  val discoverySource: String,
  val apInstance: String?,
  val lastSeenAtMs: Long,
  val isPaused: Boolean? = null,
  val matchedMacFormat: String? = null,
  val ipAddress: String? = null,
  val txBytes: Long? = null,
  val rxBytes: Long? = null,
  val totalBytes: Long? = null,
  val dataLimitRaw: Long? = null,
  val timeLimitRaw: Long? = null,
  val remainingTimeRaw: Long? = null,
  val telemetrySource: String = "Unavailable",
  val rawDetailsDump: String = "",
)

internal data class SnapshotEventJson(
  val timestampMs: Long,
  val category: String,
  val message: String,
)

internal data class ParsedSnapshot(
  val hotspotState: HotspotRuntimeState,
  val upstreamMode: UpstreamMode,
  val lastCallbackAtMs: Long,
  val forceDisconnectSupported: Boolean?,
  val maxSupportedClients: Int?,
  val configSummary: SoftApConfigSummary,
  val globalQuota: GlobalQuotaState,
  val liveClients: List<LiveClientJson>,
  val blockedAttempts: Map<String, Long>,
  val events: List<SnapshotEventJson>,
  val trafficCallbackStatus: String = "",
)

internal object HotspotJsonParser {

  fun parseProbeResponse(rawJson: String): ParsedProbe {
    val root = runCatching { JSONObject(rawJson) }.getOrElse { JSONObject() }
    val envObj = root.optJSONObject("env") ?: JSONObject()
    val env =
      DeviceEnvironment(
        manufacturer = envObj.optString("manufacturer", android.os.Build.MANUFACTURER),
        model = envObj.optString("model", android.os.Build.MODEL),
        androidApi = envObj.optInt("androidApi", android.os.Build.VERSION.SDK_INT),
        androidRelease = envObj.optString("androidRelease", android.os.Build.VERSION.RELEASE),
        buildIncremental = envObj.optString("buildIncremental", android.os.Build.VERSION.INCREMENTAL),
        buildDisplay = envObj.optString("buildDisplay", android.os.Build.DISPLAY),
        oneUiVersion = envObj.optString("oneUiVersion", "Unknown"),
        appUid = android.os.Process.myUid(),
        executionUid = envObj.optInt("executionUid", android.os.Process.myUid()),
        executionPackage = envObj.optString("executionPackage", "unknown"),
        executionPid = envObj.optInt("executionPid", android.os.Process.myPid()),
        selinuxContext = envObj.optString("selinuxContext", "Unknown"),
      )

    val capArr = root.optJSONArray("capabilities") ?: JSONArray()
    val caps = mutableListOf<CapabilityProbeEntry>()
    for (i in 0 until capArr.length()) {
      val o = capArr.getJSONObject(i)
      val name =
        CapabilityName.entries.firstOrNull { it.wireName == o.optString("name") } ?: continue
      val status =
        CapabilityStatus.entries.firstOrNull { it.wireName == o.optString("status") }
          ?: CapabilityStatus.UNKNOWN
      val exc = o.optString("exceptionSummary", "").takeIf { it.isNotBlank() && it != "null" }
      val stack = o.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }
      caps.add(
        CapabilityProbeEntry(
          name = name,
          status = status,
          executionUid = o.optInt("executionUid", env.executionUid),
          apiSurface = o.optString("apiSurface", ""),
          detail = o.optString("detail", ""),
          exceptionSummary = exc,
          stackTrace = stack,
        )
      )
    }

    val invArr = root.optJSONArray("apiInventory") ?: JSONArray()
    val inv = mutableListOf<ApiInventoryRow>()
    for (i in 0 until invArr.length()) {
      val o = invArr.getJSONObject(i)
      val stack = o.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" }
      inv.add(
        ApiInventoryRow(
          apiName = o.optString("apiName"),
          executionUid = o.optInt("executionUid", env.executionUid),
          outcome = o.optString("outcome"),
          permissionOrException = o.optString("permissionOrException"),
          notes = o.optString("notes"),
          stackTrace = stack,
        )
      )
    }

    val stateStr = root.optString("hotspotState", "UNKNOWN")
    val hotspotState =
      HotspotRuntimeState.entries.firstOrNull { it.name == stateStr } ?: HotspotRuntimeState.UNKNOWN
    val upStr = root.optString("upstreamMode", "UNKNOWN")
    val upstream = UpstreamMode.entries.firstOrNull { it.name == upStr } ?: UpstreamMode.UNKNOWN
    val cfg = parseConfigSummary(root.optJSONObject("configSummary"))
    val gq = parseGlobalQuotaJson(root.optJSONObject("globalQuota"))

    return ParsedProbe(env, caps, inv, hotspotState, upstream, cfg, gq)
  }

  fun parseSnapshotJson(rawJson: String): ParsedSnapshot {
    val root = runCatching { JSONObject(rawJson) }.getOrElse { JSONObject() }
    val stateStr = root.optString("hotspotState", "UNKNOWN")
    val hotspotState =
      HotspotRuntimeState.entries.firstOrNull { it.name == stateStr } ?: HotspotRuntimeState.UNKNOWN
    val upStr = root.optString("upstreamMode", "UNKNOWN")
    val upstream = UpstreamMode.entries.firstOrNull { it.name == upStr } ?: UpstreamMode.UNKNOWN
    val lastCb = root.optLong("lastCallbackAtMs", 0L)
    val forceDisconnectSupported =
      if (root.has("forceDisconnectSupported") && !root.isNull("forceDisconnectSupported")) {
        root.optBoolean("forceDisconnectSupported")
      } else null
    val maxSupportedClients =
      if (root.has("maxSupportedClients") && !root.isNull("maxSupportedClients")) {
        root.optInt("maxSupportedClients")
      } else null
    val cfg = parseConfigSummary(root.optJSONObject("configSummary"))
    val gq = parseGlobalQuotaJson(root.optJSONObject("globalQuota"))

    val clientsArr = root.optJSONArray("clients") ?: JSONArray()
    val clients = mutableListOf<LiveClientJson>()
    for (i in 0 until clientsArr.length()) {
      val o = clientsArr.getJSONObject(i)
      val mac = o.optString("mac").lowercase()
      if (mac.isNotBlank()) {
        val detName = o.optString("detectedName", "").takeIf { it.isNotBlank() && it != "null" }
        val apInst = o.optString("apInstance", "").takeIf { it.isNotBlank() && it != "null" }
        val isPaused = if (o.has("isPaused") && !o.isNull("isPaused")) o.optBoolean("isPaused") else null
        val macFmt = o.optString("matchedMacFormat", "").takeIf { it.isNotBlank() && it != "null" }
        val ipAddr = o.optString("ipAddress", "").takeIf { it.isNotBlank() && it != "null" }
        val tx = if (o.has("txBytes") && !o.isNull("txBytes")) o.optLong("txBytes") else null
        val rx = if (o.has("rxBytes") && !o.isNull("rxBytes")) o.optLong("rxBytes") else null
        val total = if (o.has("totalBytes") && !o.isNull("totalBytes")) o.optLong("totalBytes") else null
        val dLim = if (o.has("dataLimitRaw") && !o.isNull("dataLimitRaw")) o.optLong("dataLimitRaw") else null
        val tLim = if (o.has("timeLimitRaw") && !o.isNull("timeLimitRaw")) o.optLong("timeLimitRaw") else null
        val rTime = if (o.has("remainingTimeRaw") && !o.isNull("remainingTimeRaw")) o.optLong("remainingTimeRaw") else null
        clients.add(
          LiveClientJson(
            mac = mac,
            detectedName = detName,
            discoverySource = o.optString("discoverySource", "Unknown"),
            apInstance = apInst,
            lastSeenAtMs = o.optLong("lastSeenAtMs", System.currentTimeMillis()),
            isPaused = isPaused,
            matchedMacFormat = macFmt,
            ipAddress = ipAddr,
            txBytes = tx,
            rxBytes = rx,
            totalBytes = total,
            dataLimitRaw = dLim,
            timeLimitRaw = tLim,
            remainingTimeRaw = rTime,
            telemetrySource = o.optString("telemetrySource", "Unavailable"),
            rawDetailsDump = o.optString("rawDetailsDump", ""),
          )
        )
      }
    }

    val blockedArr = root.optJSONArray("blockedAttempts") ?: JSONArray()
    val blockedMap = mutableMapOf<String, Long>()
    for (i in 0 until blockedArr.length()) {
      val o = blockedArr.getJSONObject(i)
      val mac = o.optString("mac").lowercase()
      if (mac.isNotBlank()) blockedMap[mac] = o.optLong("timestampMs", 0L)
    }

    val eventsArr = root.optJSONArray("events") ?: JSONArray()
    val events = mutableListOf<SnapshotEventJson>()
    for (i in 0 until eventsArr.length()) {
      val o = eventsArr.getJSONObject(i)
      events.add(
        SnapshotEventJson(
          timestampMs = o.optLong("timestampMs", System.currentTimeMillis()),
          category = o.optString("category", "CALLBACK"),
          message = o.optString("message", ""),
        )
      )
    }

    return ParsedSnapshot(
      hotspotState = hotspotState,
      upstreamMode = upstream,
      lastCallbackAtMs = lastCb,
      forceDisconnectSupported = forceDisconnectSupported,
      maxSupportedClients = maxSupportedClients,
      configSummary = cfg,
      globalQuota = gq,
      liveClients = clients,
      blockedAttempts = blockedMap,
      events = events,
      trafficCallbackStatus = root.optString("trafficCallbackStatus", ""),
    )
  }

  fun parseGlobalQuotaJson(obj: JSONObject?): GlobalQuotaState {
    if (obj == null) return GlobalQuotaState()
    return GlobalQuotaState(
      readable = obj.optBoolean("readable", false),
      dailyDataLimitRaw = if (obj.has("dailyDataLimitRaw") && !obj.isNull("dailyDataLimitRaw")) obj.optLong("dailyDataLimitRaw") else null,
      todaysTotalUsageRaw = if (obj.has("todaysTotalUsageRaw") && !obj.isNull("todaysTotalUsageRaw")) obj.optLong("todaysTotalUsageRaw") else null,
      setMethodPresent = obj.optBoolean("setMethodPresent", false),
      setMethodSignature = obj.optString("setMethodSignature", "Not found"),
      detailsSummary = obj.optString("detailsSummary", ""),
      error = obj.optString("error", "").takeIf { it.isNotBlank() && it != "null" },
    )
  }

  fun parseConfigSummary(obj: JSONObject?): SoftApConfigSummary {
    if (obj == null || !obj.optBoolean("readable", false)) {
      return SoftApConfigSummary()
    }
    val allowed = mutableListOf<String>()
    val allowedArr = obj.optJSONArray("allowedMacs") ?: JSONArray()
    for (i in 0 until allowedArr.length()) allowed.add(allowedArr.getString(i).lowercase())

    val blocked = mutableListOf<String>()
    val blockedArr = obj.optJSONArray("blockedMacs") ?: JSONArray()
    for (i in 0 until blockedArr.length()) blocked.add(blockedArr.getString(i).lowercase())

    return SoftApConfigSummary(
      ssidRedacted = obj.optString("ssidRedacted", "Unavailable"),
      securityTypeLabel = obj.optString("securityTypeLabel", "Unknown"),
      bandSummary = obj.optString("bandSummary", "Unknown"),
      maxClients = if (obj.isNull("maxClients")) null else obj.optInt("maxClients"),
      clientControlByUserEnabled =
        if (obj.isNull("clientControlByUserEnabled")) null
        else obj.optBoolean("clientControlByUserEnabled"),
      allowedMacs = allowed,
      blockedMacs = blocked,
      configHash = obj.optString("configHash", "none"),
    )
  }

  fun parsePauseInvestigation(rawJson: String): NativePauseInvestigationState {
    val root = runCatching { JSONObject(rawJson) }.getOrElse { JSONObject() }
    val verdictStr = root.optString("verdict", "UNKNOWN")
    val verdict =
      PauseCapabilityVerdict.entries.firstOrNull { it.name == verdictStr }
        ?: PauseCapabilityVerdict.NO_USABLE_API_FOUND

    val binderArr = root.optJSONArray("binderServices") ?: JSONArray()
    val binders = (0 until binderArr.length()).map { binderArr.optString(it) }.filter { it.isNotBlank() }

    val methodsArr = root.optJSONArray("methodCandidates") ?: JSONArray()
    val methods =
      (0 until methodsArr.length()).map { idx ->
        val o = methodsArr.getJSONObject(idx)
        PauseMethodCandidate(
          owner = o.optString("owner", ""),
          signature = o.optString("signature", ""),
          category = o.optString("category", ""),
          returnType = o.optString("returnType", ""),
          authStatus = o.optString("authStatus", ""),
          detail = o.optString("detail", ""),
          exceptionSummary = o.optString("exceptionSummary", "").takeIf { it.isNotBlank() && it != "null" },
          stackTrace = o.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" },
        )
      }

    val shellsArr = root.optJSONArray("shellProbes") ?: JSONArray()
    val shellProbes =
      (0 until shellsArr.length()).map { idx ->
        val o = shellsArr.getJSONObject(idx)
        ShellCommandProbe(
          command = o.optString("command", ""),
          exitCode = o.optInt("exitCode", -1),
          stdoutExcerpt = o.optString("stdoutExcerpt", ""),
          stderrExcerpt = o.optString("stderrExcerpt", ""),
          supported = o.optBoolean("supported", false),
        )
      }

    val permArr = root.optJSONArray("permissionMatrix") ?: JSONArray()
    val permRows =
      (0 until permArr.length()).map { idx ->
        val o = permArr.getJSONObject(idx)
        ApiInventoryRow(
          apiName = o.optString("apiName", ""),
          executionUid = o.optInt("executionUid", -1),
          outcome = o.optString("outcome", ""),
          permissionOrException = o.optString("permissionOrException", ""),
          notes = o.optString("notes", ""),
          stackTrace = o.optString("stackTrace", "").takeIf { it.isNotBlank() && it != "null" },
        )
      }

    return NativePauseInvestigationState(
      verdict = verdict,
      summary = root.optString("summary", "Inspection complete."),
      canInvokePauseResume = root.optBoolean("canInvokePauseResume", false),
      preferredMethodLabel = root.optString("preferredMethodLabel", "None"),
      binderServices = binders,
      methodCandidates = methods,
      shellProbes = shellProbes,
      permissionMatrix = permRows,
      trafficCallbackStatus = root.optString("trafficCallbackStatus", "Not attempted"),
    )
  }
}
