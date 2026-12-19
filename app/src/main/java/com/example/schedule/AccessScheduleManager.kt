package com.example.schedule

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Manages Android AlarmManager scheduling for the earliest upcoming Access Schedule boundary
 * across all configured clients, honestly disclosing `EXACT` vs `INEXACT_FALLBACK` precision
 * on Android 12+/14+ without silently ignoring permission denials.
 */
class AccessScheduleManager(
  private val context: Context,
) {
  companion object {
    const val ACTION_SCHEDULE_BOUNDARY = "com.example.action.SCHEDULE_BOUNDARY"
    const val REQUEST_CODE_BOUNDARY = 41301
  }

  private val appContext = context.applicationContext

  fun canScheduleExactAlarms(): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
    val am = appContext.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return false
    return runCatching { am.canScheduleExactAlarms() }.getOrDefault(false)
  }

  fun precisionMode(): SchedulePrecisionMode =
    if (canScheduleExactAlarms()) SchedulePrecisionMode.EXACT else SchedulePrecisionMode.INEXACT_FALLBACK

  fun scheduleNextGlobalTransition(
    allSchedulesByMac: Map<String, List<ScheduleWindow>>,
    nowMs: Long = System.currentTimeMillis(),
  ): Pair<SchedulePrecisionMode, ScheduleTransition?> {
    val earliest =
      allSchedulesByMac.values
        .mapNotNull { windows -> ScheduleEvaluator.computeNextTransition(windows, nowMs) }
        .minByOrNull { it.atMs }

    val am = appContext.getSystemService(Context.ALARM_SERVICE) as? AlarmManager
    val pi = buildBoundaryPendingIntent()

    if (am == null || earliest == null) {
      am?.cancel(pi)
      return precisionMode() to earliest
    }

    val exactGranted = canScheduleExactAlarms()
    if (exactGranted) {
      val scheduledExact =
        runCatching {
          am.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, earliest.atMs, pi)
        }.isSuccess
      if (scheduledExact) {
        return SchedulePrecisionMode.EXACT to earliest
      }
    }

    runCatching {
      am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, earliest.atMs, pi)
    }
    return SchedulePrecisionMode.INEXACT_FALLBACK to earliest
  }

  fun cancelScheduledBoundary() {
    val am = appContext.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
    am.cancel(buildBoundaryPendingIntent())
  }

  private fun buildBoundaryPendingIntent(): PendingIntent {
    val intent =
      Intent(appContext, ScheduleAlarmReceiver::class.java).apply {
        action = ACTION_SCHEDULE_BOUNDARY
      }
    val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    return PendingIntent.getBroadcast(appContext, REQUEST_CODE_BOUNDARY, intent, flags)
  }
}
