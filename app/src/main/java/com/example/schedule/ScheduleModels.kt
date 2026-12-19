package com.example.schedule

import java.util.TimeZone

enum class SchedulePrecisionMode(val wireName: String, val label: String) {
  EXACT("EXACT", "Exact Alarms (Android 14 Granted)"),
  INEXACT_FALLBACK("INEXACT_FALLBACK", "Inexact Fallback (Exact Alarm Not Granted)"),
}

data class ScheduleWindow(
  val id: String,
  val mac: String,
  val enabled: Boolean = true,
  val label: String = "",
  val startTime: String = "22:00",
  val endTime: String = "07:00",
  val fullDay24h: Boolean = false,
  /** ISO-8601 weekday numbers attributed to the START day of the window: 1=Mon .. 7=Sun. */
  val daysOfWeek: Set<Int> = setOf(1, 2, 3, 4, 5, 6, 7),
  val timezoneId: String = TimeZone.getDefault().id,
  val overrideUntilMs: Long? = null,
  val overrideReason: String? = null,
  val createdAtMs: Long = 0L,
  val updatedAtMs: Long = 0L,
)

data class ScheduleTransition(
  val atMs: Long,
  val action: String, // "PAUSE" or "RESUME"
  val windowId: String,
  val windowLabel: String,
  val timezoneId: String,
)

data class ScheduleValidationError(
  val code: String,
  val field: String,
  val message: String,
)

data class ScheduleEvaluationResult(
  val isSchedulePaused: Boolean,
  val activeWindowIds: List<String>,
  val activeLabels: List<String>,
  val activeOverrideUntilMs: Long?,
  val nextTransition: ScheduleTransition?,
  val overlapWarnings: List<String> = emptyList(),
)

data class ClientScheduleSummary(
  val mac: String,
  val totalCount: Int = 0,
  val enabledCount: Int = 0,
  val currentlyPausedBySchedule: Boolean = false,
  val activeWindowIds: List<String> = emptyList(),
  val activeLabels: List<String> = emptyList(),
  val overrideUntilMs: Long? = null,
  val nextTransition: ScheduleTransition? = null,
  val lastExecutionAtMs: Long? = null,
  val lastExecutionOutcome: String? = null,
  val timezoneId: String = TimeZone.getDefault().id,
  val precisionMode: SchedulePrecisionMode = SchedulePrecisionMode.INEXACT_FALLBACK,
)
