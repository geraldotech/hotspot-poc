package com.example.device

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject

data class HostHistorySample(
  val bucketStartMs: Long,
  val batteryPercent: Int? = null,
  val batteryTemperatureCelsius: Double? = null,
) {
  fun toJson(): JSONObject =
    JSONObject()
      .put("bucket_start_ms", bucketStartMs)
      .put("battery_percent", batteryPercent ?: JSONObject.NULL)
      .put("battery_temperature_celsius", batteryTemperatureCelsius ?: JSONObject.NULL)
}

data class HostAlert(
  val code: String,
  val severity: String, // "warn" | "err" | "info"
  val title: String,
  val message: String,
  val raisedAtMs: Long,
) {
  fun toJson(): JSONObject =
    JSONObject()
      .put("code", code)
      .put("severity", severity)
      .put("title", title)
      .put("message", message)
      .put("raised_at_ms", raisedAtMs)
}

data class HostDeviceDiagnostics(
  val batteryPercent: Int? = null,
  val batteryPercentLabel: String = "Unknown",
  val chargingState: String = "Unknown",
  val isCharging: Boolean? = null,
  val pluggedSource: String = "Unknown",
  val batteryTemperatureCelsius: Double? = null,
  val batteryTemperatureLabel: String = "Unknown",
  val observedAtMs: Long = 0L,
  val telemetryNote: String = "Battery status unavailable",
  // v0.15 extended host diagnostics (all nullable & honest)
  val deviceUptimeMs: Long? = null,
  val deviceBootApproxMs: Long? = null,
  val manufacturer: String? = null,
  val model: String? = null,
  val androidRelease: String? = null,
  val androidApi: Int? = null,
  val oneUiVersion: String? = null,
  val ramAvailableBytes: Long? = null,
  val ramTotalBytes: Long? = null,
  val storageAvailableBytes: Long? = null,
  val storageTotalBytes: Long? = null,
  val thermalStatus: Int? = null,
  val thermalStatusLabel: String = "Unavailable",
  val powerSaveMode: Boolean? = null,
  val interactiveState: Boolean? = null,
  val availabilityReasons: Map<String, String> = emptyMap(),
) {
  fun toJson(): JSONObject {
    val reasonsObj = JSONObject()
    availabilityReasons.forEach { (k, v) -> reasonsObj.put(k, v) }
    return JSONObject()
      .put("battery_percent", batteryPercent ?: JSONObject.NULL)
      .put("battery_percent_label", batteryPercentLabel)
      .put("charging_state", chargingState)
      .put("is_charging", isCharging ?: JSONObject.NULL)
      .put("plugged_source", pluggedSource)
      .put("battery_temperature_celsius", batteryTemperatureCelsius ?: JSONObject.NULL)
      .put("battery_temperature_label", batteryTemperatureLabel)
      .put("observed_at_ms", observedAtMs)
      .put("note", telemetryNote)
      .put("device_uptime_ms", deviceUptimeMs ?: JSONObject.NULL)
      .put("device_boot_approx_ms", deviceBootApproxMs ?: JSONObject.NULL)
      .put("manufacturer", manufacturer ?: JSONObject.NULL)
      .put("model", model ?: JSONObject.NULL)
      .put("android_release", androidRelease ?: JSONObject.NULL)
      .put("android_api", androidApi ?: JSONObject.NULL)
      .put("one_ui_version", oneUiVersion ?: JSONObject.NULL)
      .put("ram_available_bytes", ramAvailableBytes ?: JSONObject.NULL)
      .put("ram_total_bytes", ramTotalBytes ?: JSONObject.NULL)
      .put("storage_available_bytes", storageAvailableBytes ?: JSONObject.NULL)
      .put("storage_total_bytes", storageTotalBytes ?: JSONObject.NULL)
      .put("thermal_status", thermalStatus ?: JSONObject.NULL)
      .put("thermal_status_label", thermalStatusLabel)
      .put("power_save_mode", powerSaveMode ?: JSONObject.NULL)
      .put("interactive_state", interactiveState ?: JSONObject.NULL)
      .put("availability_reasons", reasonsObj)
  }
}

/**
 * Bounded 24-hour rolling series of 5-minute buckets (at most 288 buckets).
 * Gaps remain absent rather than interpolated or invented.
 */
class HostHistoryRingBuffer(
  private val maxBuckets: Int = MAX_BUCKETS,
  private val bucketSizeMs: Long = BUCKET_SIZE_MS,
) {
  private val samples = LinkedHashMap<Long, HostHistorySample>()

  @Synchronized
  fun record(nowMs: Long, batteryPercent: Int?, batteryTempCelsius: Double?) {
    if (batteryPercent == null && batteryTempCelsius == null) return
    val bucketKey = (nowMs / bucketSizeMs) * bucketSizeMs
    if (!samples.containsKey(bucketKey)) {
      samples[bucketKey] =
        HostHistorySample(
          bucketStartMs = bucketKey,
          batteryPercent = batteryPercent,
          batteryTemperatureCelsius = batteryTempCelsius,
        )
    }
    // Prune anything older than 24h or exceeding maxBuckets
    val cutoff = bucketKey - (maxBuckets - 1L) * bucketSizeMs
    val iter = samples.entries.iterator()
    while (iter.hasNext()) {
      val e = iter.next()
      if (e.key < cutoff || samples.size > maxBuckets) {
        iter.remove()
      } else {
        break
      }
    }
  }

  @Synchronized
  fun snapshot(): List<HostHistorySample> = samples.values.toList()

  @Synchronized
  fun toJson(): JSONObject {
    val arr = JSONArray()
    samples.values.forEach { arr.put(it.toJson()) }
    return JSONObject()
      .put("bucket_size_ms", bucketSizeMs)
      .put("max_buckets", maxBuckets)
      .put("count", arr.length())
      .put("samples", arr)
  }

  companion object {
    const val BUCKET_SIZE_MS = 5 * 60_000L
    const val MAX_BUCKETS = 288 // 24h * 12 buckets/hour
  }
}

/**
 * Deduplicated, non-blocking host alert evaluator with documented thresholds, hysteresis recovery,
 * and cooldown periods. Never pauses clients, restarts services, or alters power settings.
 */
class HostAlertEvaluator {
  private data class ActiveAlertState(
    var active: Boolean = false,
    var lastRaisedAtMs: Long = 0L,
    var alert: HostAlert? = null,
  )

  private val states = mutableMapOf<String, ActiveAlertState>()

  @Synchronized
  fun evaluate(
    diag: HostDeviceDiagnostics,
    nowMs: Long,
    hotspotSnapshotAgeMs: Long?,
    hotspotRunning: Boolean,
    shizukuConnected: Boolean,
  ): List<HostAlert> {
    val out = mutableListOf<HostAlert>()

    // 1. Low battery: raise <= 15%, recover >= 20%, cooldown 30 min
    val pct = diag.batteryPercent
    val lowBatteryTrigger = pct != null && pct <= LOW_BATTERY_RAISE_PCT && diag.isCharging != true
    val lowBatteryRecover = pct != null && (pct >= LOW_BATTERY_RECOVER_PCT || diag.isCharging == true)
    updateAlert(
      code = "LOW_BATTERY",
      trigger = lowBatteryTrigger,
      recover = lowBatteryRecover,
      cooldownMs = LOW_BATTERY_COOLDOWN_MS,
      nowMs = nowMs,
      severity = "warn",
      title = "Low battery",
      message = "Host battery is at ${pct ?: "?"}% (threshold ≤ ${LOW_BATTERY_RAISE_PCT}%, recovers ≥ ${LOW_BATTERY_RECOVER_PCT}%).",
    )?.let { out.add(it) }

    // 2. Elevated thermal state (API 29+): raise >= MODERATE (2), recover < MODERATE, cooldown 15 min
    val thermal = diag.thermalStatus
    val thermalTrigger = thermal != null && thermal >= THERMAL_RAISE_LEVEL
    val thermalRecover = thermal != null && thermal < THERMAL_RAISE_LEVEL
    updateAlert(
      code = "THERMAL_ELEVATED",
      trigger = thermalTrigger,
      recover = thermalRecover,
      cooldownMs = THERMAL_COOLDOWN_MS,
      nowMs = nowMs,
      severity = if ((thermal ?: 0) >= 3) "err" else "warn",
      title = "Elevated thermal status",
      message = "Device thermal status is ${diag.thermalStatusLabel}.",
    )?.let { out.add(it) }

    // 3. Stale monitoring: raise if running and snapshot age > 60s, recover <= 30s, cooldown 10 min
    val staleTrigger = hotspotRunning && hotspotSnapshotAgeMs != null && hotspotSnapshotAgeMs > STALE_SNAPSHOT_RAISE_MS
    val staleRecover = !hotspotRunning || (hotspotSnapshotAgeMs != null && hotspotSnapshotAgeMs <= STALE_SNAPSHOT_RECOVER_MS)
    updateAlert(
      code = "MONITORING_STALE",
      trigger = staleTrigger,
      recover = staleRecover,
      cooldownMs = STALE_COOLDOWN_MS,
      nowMs = nowMs,
      severity = "warn",
      title = "Monitoring stale",
      message = "Last hotspot snapshot is ${(hotspotSnapshotAgeMs ?: 0L) / 1000L}s old.",
    )?.let { out.add(it) }

    // 4. Shizuku disconnected: raise when disconnected, recover when connected, cooldown 5 min
    updateAlert(
      code = "SHIZUKU_DISCONNECTED",
      trigger = !shizukuConnected,
      recover = shizukuConnected,
      cooldownMs = SHIZUKU_COOLDOWN_MS,
      nowMs = nowMs,
      severity = "err",
      title = "Shizuku disconnected",
      message = "Shizuku UserService is not connected; native controls are paused.",
    )?.let { out.add(it) }

    return out
  }

  private fun updateAlert(
    code: String,
    trigger: Boolean,
    recover: Boolean,
    cooldownMs: Long,
    nowMs: Long,
    severity: String,
    title: String,
    message: String,
  ): HostAlert? {
    val st = states.getOrPut(code) { ActiveAlertState() }
    if (st.active) {
      if (recover) {
        st.active = false
        st.alert = null
        return null
      }
      st.alert = st.alert?.copy(message = message, severity = severity)
      return st.alert
    }
    if (trigger && (st.lastRaisedAtMs == 0L || (nowMs - st.lastRaisedAtMs) >= cooldownMs)) {
      val alert = HostAlert(code = code, severity = severity, title = title, message = message, raisedAtMs = nowMs)
      st.active = true
      st.lastRaisedAtMs = nowMs
      st.alert = alert
      return alert
    }
    return null
  }

  companion object {
    const val LOW_BATTERY_RAISE_PCT = 15
    const val LOW_BATTERY_RECOVER_PCT = 20
    const val LOW_BATTERY_COOLDOWN_MS = 30 * 60_000L

    const val THERMAL_RAISE_LEVEL = 2 // PowerManager.THERMAL_STATUS_MODERATE
    const val THERMAL_COOLDOWN_MS = 15 * 60_000L

    const val STALE_SNAPSHOT_RAISE_MS = 60_000L
    const val STALE_SNAPSHOT_RECOVER_MS = 30_000L
    const val STALE_COOLDOWN_MS = 10 * 60_000L

    const val SHIZUKU_COOLDOWN_MS = 5 * 60_000L
  }
}

/**
 * Lightweight, permission-free Host Device telemetry reader.
 * Collects battery, monotonic uptime, device metadata, RAM, internal data storage,
 * and PowerManager thermal/power-save/interactive state without extra Binder scans or wake locks.
 */
class HostDeviceMonitor(private val context: Context) {
  val historyBuffer = HostHistoryRingBuffer()
  private val alertEvaluator = HostAlertEvaluator()

  fun snapshot(
    nowMs: Long = System.currentTimeMillis(),
    elapsedRealtimeMs: Long = runCatching { SystemClock.elapsedRealtime() }.getOrDefault(-1L),
  ): HostDeviceDiagnostics {
    val stickyIntent =
      runCatching {
        context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
      }.getOrNull()

    val batteryManager =
      runCatching {
        context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
      }.getOrNull()

    val powerManager =
      runCatching {
        context.getSystemService(Context.POWER_SERVICE) as? PowerManager
      }.getOrNull()

    val activityManager =
      runCatching {
        context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
      }.getOrNull()

    val reasons = linkedMapOf<String, String>()

    val memInfo =
      runCatching {
        if (activityManager != null) {
          val mi = ActivityManager.MemoryInfo()
          activityManager.getMemoryInfo(mi)
          mi.availMem.takeIf { it >= 0L } to mi.totalMem.takeIf { it > 0L }
        } else {
          reasons["ram"] = "ActivityManager unavailable"
          null
        }
      }.getOrElse {
        reasons["ram"] = "MemoryInfo unavailable"
        null
      }

    val storageInfo =
      runCatching {
        val dataDir = Environment.getDataDirectory()
        val stat = StatFs(dataDir.path)
        val avail = stat.availableBytes.takeIf { it >= 0L }
        val total = stat.totalBytes.takeIf { it > 0L }
        avail to total
      }.getOrElse {
        reasons["storage"] = "StatFs unavailable"
        null
      }

    val thermalStatus: Int? =
      if (Build.VERSION.SDK_INT >= 29 && powerManager != null) {
        runCatching { powerManager.currentThermalStatus }.getOrElse {
          reasons["thermal"] = "Thermal status API error"
          null
        }
      } else {
        reasons["thermal"] =
          if (Build.VERSION.SDK_INT < 29) "Requires Android 10 (API 29+)"
          else "PowerManager unavailable"
        null
      }

    val powerSaveMode: Boolean? =
      if (powerManager != null) {
        runCatching { powerManager.isPowerSaveMode }.getOrNull()
      } else {
        reasons["power_save"] = "PowerManager unavailable"
        null
      }

    val interactiveState: Boolean? =
      if (powerManager != null) {
        runCatching { powerManager.isInteractive }.getOrNull()
      } else {
        reasons["interactive"] = "PowerManager unavailable"
        null
      }

    val oneUi = readOneUiVersionSafely()
    if (oneUi == null) {
      reasons["one_ui"] = "Not exposed on this firmware"
    }

    val deviceUptimeMs = elapsedRealtimeMs.takeIf { it >= 0L }
    val bootApproxMs = deviceUptimeMs?.let { (nowMs - it).coerceAtLeast(0L) }
    if (deviceUptimeMs == null) {
      reasons["device_uptime"] = "elapsedRealtime unavailable"
    }

    val base = fromTelemetry(stickyIntent, batteryManager, nowMs)
    val enriched =
      base.copy(
        deviceUptimeMs = deviceUptimeMs,
        deviceBootApproxMs = bootApproxMs,
        manufacturer = Build.MANUFACTURER?.takeIf { it.isNotBlank() },
        model = Build.MODEL?.takeIf { it.isNotBlank() },
        androidRelease = Build.VERSION.RELEASE?.takeIf { it.isNotBlank() },
        androidApi = Build.VERSION.SDK_INT,
        oneUiVersion = oneUi,
        ramAvailableBytes = memInfo?.first,
        ramTotalBytes = memInfo?.second,
        storageAvailableBytes = storageInfo?.first,
        storageTotalBytes = storageInfo?.second,
        thermalStatus = thermalStatus,
        thermalStatusLabel = thermalLabel(thermalStatus),
        powerSaveMode = powerSaveMode,
        interactiveState = interactiveState,
        availabilityReasons = reasons,
      )
    historyBuffer.record(nowMs, enriched.batteryPercent, enriched.batteryTemperatureCelsius)
    return enriched
  }

  fun evaluateAlerts(
    diag: HostDeviceDiagnostics,
    nowMs: Long,
    hotspotSnapshotAgeMs: Long?,
    hotspotRunning: Boolean,
    shizukuConnected: Boolean,
  ): List<HostAlert> =
    alertEvaluator.evaluate(diag, nowMs, hotspotSnapshotAgeMs, hotspotRunning, shizukuConnected)

  companion object {
    fun thermalLabel(status: Int?): String =
      when (status) {
        0 -> "None"
        1 -> "Light"
        2 -> "Moderate"
        3 -> "Severe"
        4 -> "Critical"
        5 -> "Emergency"
        6 -> "Shutdown"
        else -> "Unavailable"
      }

    private fun readOneUiVersionSafely(): String? =
      runCatching {
        val sysProps = Class.forName("android.os.SystemProperties")
        val get = sysProps.getMethod("get", String::class.java, String::class.java)
        val raw = (get.invoke(null, "ro.build.version.oneui", "") as? String)?.trim().orEmpty()
        if (raw.isNotEmpty() && raw.all { it.isDigit() }) {
          val n = raw.toIntOrNull()
          if (n != null && n >= 10000) {
            val major = n / 10000
            val minor = (n % 10000) / 100
            "$major.$minor"
          } else {
            null
          }
        } else {
          raw.takeIf { it.isNotEmpty() }
        }
      }.getOrNull()

    fun fromTelemetry(
      stickyIntent: Intent?,
      batteryManager: BatteryManager?,
      nowMs: Long = System.currentTimeMillis(),
    ): HostDeviceDiagnostics {
      val levelFromIntent = stickyIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
      val scaleFromIntent = stickyIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
      val pctFromIntent =
        if (levelFromIntent >= 0 && scaleFromIntent > 0) {
          ((levelFromIntent * 100f) / scaleFromIntent.toFloat()).toInt().coerceIn(0, 100)
        } else {
          null
        }
      val pctFromManager =
        runCatching {
          batteryManager?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)?.takeIf { it in 0..100 }
        }.getOrNull()
      val batteryPercent = pctFromIntent ?: pctFromManager

      val status = stickyIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
      val plugged = stickyIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) ?: -1
      val isChargingFromMgr = runCatching { batteryManager?.isCharging }.getOrNull()

      val pluggedSource =
        when (plugged) {
          BatteryManager.BATTERY_PLUGGED_AC -> "AC"
          BatteryManager.BATTERY_PLUGGED_USB -> "USB"
          BatteryManager.BATTERY_PLUGGED_WIRELESS -> "Wireless"
          BatteryManager.BATTERY_PLUGGED_DOCK -> "Dock"
          0 -> "Unplugged"
          else -> "Unknown"
        }

      val isCharging =
        when (status) {
          BatteryManager.BATTERY_STATUS_CHARGING -> true
          BatteryManager.BATTERY_STATUS_FULL -> true
          BatteryManager.BATTERY_STATUS_DISCHARGING,
          BatteryManager.BATTERY_STATUS_NOT_CHARGING -> false
          else -> isChargingFromMgr
        }

      val chargingState =
        when (status) {
          BatteryManager.BATTERY_STATUS_FULL -> "Full ($pluggedSource)"
          BatteryManager.BATTERY_STATUS_CHARGING -> "Charging ($pluggedSource)"
          BatteryManager.BATTERY_STATUS_DISCHARGING,
          BatteryManager.BATTERY_STATUS_NOT_CHARGING -> "Not charging"
          else ->
            when (isChargingFromMgr) {
              true -> "Charging"
              false -> "Not charging"
              null -> "Unknown"
            }
        }

      val rawTenthsTemp = stickyIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE) ?: Int.MIN_VALUE
      val tempCelsius =
        if (rawTenthsTemp != Int.MIN_VALUE && rawTenthsTemp > -400 && rawTenthsTemp < 1500) {
          rawTenthsTemp / 10.0
        } else {
          null
        }

      val tempLabel =
        tempCelsius?.let { String.format(Locale.US, "%.1f °C", it) } ?: "Unknown"

      val pctLabel = batteryPercent?.let { "$it%" } ?: "Unknown"

      val note =
        if (batteryPercent == null && tempCelsius == null && chargingState == "Unknown") {
          "Battery telemetry unavailable on this host environment."
        } else {
          "Read from Android BatteryManager / ACTION_BATTERY_CHANGED (no extra permissions)."
        }

      return HostDeviceDiagnostics(
        batteryPercent = batteryPercent,
        batteryPercentLabel = pctLabel,
        chargingState = chargingState,
        isCharging = isCharging,
        pluggedSource = pluggedSource,
        batteryTemperatureCelsius = tempCelsius,
        batteryTemperatureLabel = tempLabel,
        observedAtMs = nowMs,
        telemetryNote = note,
      )
    }
  }
}
