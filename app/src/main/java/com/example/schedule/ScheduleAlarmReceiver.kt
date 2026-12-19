package com.example.schedule

import android.app.AlarmManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.HotspotApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Handles schedule boundary alarms, boot completion, clock/timezone changes, and
 * Android 14 exact-alarm permission changes by recomputing desired Access Schedule
 * states from wall-clock time via the shared HotspotRepository.
 */
class ScheduleAlarmReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent?) {
    val action = intent?.action ?: return
    val supported =
      action == AccessScheduleManager.ACTION_SCHEDULE_BOUNDARY ||
        action == Intent.ACTION_BOOT_COMPLETED ||
        action == Intent.ACTION_TIME_CHANGED ||
        action == Intent.ACTION_TIMEZONE_CHANGED ||
        action == AlarmManager.ACTION_SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED
    if (!supported) return

    val pending = goAsync()
    val app = context.applicationContext as? HotspotApplication
    if (app == null) {
      pending.finish()
      return
    }
    CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
      try {
        app.container.repository.evaluateSchedulesAndCatchUp(trigger = action)
      } finally {
        pending.finish()
      }
    }
  }
}
