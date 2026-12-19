package com.example.device

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import org.json.JSONObject
import java.util.Locale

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
) {
  fun toJson(): JSONObject =
    JSONObject()
      .put("battery_percent", batteryPercent ?: JSONObject.NULL)
      .put("battery_percent_label", batteryPercentLabel)
      .put("charging_state", chargingState)
      .put("is_charging", isCharging ?: JSONObject.NULL)
      .put("plugged_source", pluggedSource)
      .put("battery_temperature_celsius", batteryTemperatureCelsius ?: JSONObject.NULL)
      .put("battery_temperature_label", batteryTemperatureLabel)
      .put("observed_at_ms", observedAtMs)
      .put("note", telemetryNote)
}

/**
 * Lightweight, permission-free Host Device battery & charging telemetry reader.
 * Reads sticky `ACTION_BATTERY_CHANGED` broadcast and `BatteryManager` capacity/charging properties
 * only when polled cleanly by UI/REST observers; returns `Unknown` cleanly if unavailable.
 */
class HostDeviceMonitor(private val context: Context) {

  fun snapshot(nowMs: Long = System.currentTimeMillis()): HostDeviceDiagnostics {
    val stickyIntent =
      runCatching {
        context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
      }.getOrNull()

    val batteryManager =
      runCatching {
        context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
      }.getOrNull()

    return fromTelemetry(stickyIntent, batteryManager, nowMs)
  }

  companion object {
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
