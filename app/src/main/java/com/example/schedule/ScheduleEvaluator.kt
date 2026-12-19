package com.example.schedule

import java.util.Calendar
import java.util.GregorianCalendar
import java.util.Locale
import java.util.TimeZone

/**
 * Pure deterministic wall-clock validator and evaluator for per-MAC Access Schedules.
 *
 * Uses `java.util.TimeZone` + `java.util.GregorianCalendar` for full minSdk 24 compatibility
 * without desugaring, handling cross-midnight windows (attributed strictly to the start weekday),
 * multiple overlapping windows (OR semantics), temporary overrides, and DST shifts.
 */
object ScheduleEvaluator {

  private val AVAILABLE_TIMEZONES: Set<String> by lazy { TimeZone.getAvailableIDs().toHashSet() }
  private val HHMM_REGEX = Regex("^(\\d{2}):(\\d{2})$")

  fun parseTimeMinutes(hhmm: String): Int? {
    val m = HHMM_REGEX.matchEntire(hhmm.trim()) ?: return null
    val h = m.groupValues[1].toIntOrNull() ?: return null
    val min = m.groupValues[2].toIntOrNull() ?: return null
    if (h !in 0..23 || min !in 0..59) return null
    return h * 60 + min
  }

  fun isValidTimezoneId(timezoneId: String): Boolean {
    val clean = timezoneId.trim()
    if (clean.isEmpty()) return false
    return clean in AVAILABLE_TIMEZONES
  }

  fun normalizeTimezoneId(timezoneId: String?): String? {
    val clean = timezoneId?.trim().orEmpty()
    if (clean.isEmpty()) return TimeZone.getDefault().id
    return if (clean in AVAILABLE_TIMEZONES) clean else null
  }

  fun isCrossMidnight(startTime: String, endTime: String, fullDay24h: Boolean = false): Boolean {
    if (fullDay24h) return false
    val s = parseTimeMinutes(startTime) ?: return false
    val e = parseTimeMinutes(endTime) ?: return false
    return s > e
  }

  fun validateWindow(window: ScheduleWindow): ScheduleValidationError? {
    if (window.mac.isBlank()) {
      return ScheduleValidationError("INVALID_MAC", "mac", "Schedule target MAC must not be empty.")
    }
    if (window.daysOfWeek.isEmpty() || window.daysOfWeek.any { it !in 1..7 }) {
      return ScheduleValidationError(
        "INVALID_DAYS",
        "days_of_week",
        "Select at least one weekday (1=Mon .. 7=Sun).",
      )
    }
    val startMin =
      parseTimeMinutes(window.startTime)
        ?: return ScheduleValidationError(
          "INVALID_TIME",
          "start_time",
          "Start time '${window.startTime}' must match HH:mm (00:00..23:59).",
        )
    val endMin =
      parseTimeMinutes(window.endTime)
        ?: return ScheduleValidationError(
          "INVALID_TIME",
          "end_time",
          "End time '${window.endTime}' must match HH:mm (00:00..23:59).",
        )
    if (startMin == endMin && !window.fullDay24h) {
      return ScheduleValidationError(
        "EQUAL_START_END",
        "end_time",
        "Start and end times cannot be equal unless full_day_24h is enabled.",
      )
    }
    if (!isValidTimezoneId(window.timezoneId)) {
      return ScheduleValidationError(
        "INVALID_TIMEZONE",
        "timezone",
        "Unknown IANA timezone '${window.timezoneId}'.",
      )
    }
    return null
  }

  fun validateWindows(windows: List<ScheduleWindow>): ScheduleValidationError? {
    val seenIds = HashSet<String>()
    windows.forEach { w ->
      validateWindow(w)?.let { return it }
      if (w.id.isNotBlank() && !seenIds.add(w.id)) {
        return ScheduleValidationError("DUPLICATE_ID", "id", "Duplicate schedule id '${w.id}'.")
      }
    }
    return null
  }

  fun detectOverlappingWindows(windows: List<ScheduleWindow>): List<String> {
    val enabled = windows.filter { it.enabled }
    if (enabled.size < 2) return emptyList()
    val warnings = mutableListOf<String>()
    for (i in enabled.indices) {
      for (j in i + 1 until enabled.size) {
        val a = enabled[i]
        val b = enabled[j]
        if (windowsPotentiallyOverlap(a, b)) {
          val aName = a.label.ifBlank { "${a.startTime}-${a.endTime}" }
          val bName = b.label.ifBlank { "${b.startTime}-${b.endTime}" }
          warnings.add("Overlapping schedules ($aName and $bName) use OR semantics; access stays paused until all active windows end.")
        }
      }
    }
    return warnings
  }

  private fun windowsPotentiallyOverlap(a: ScheduleWindow, b: ScheduleWindow): Boolean {
    val segsA = weeklyMinuteSegments(a)
    val segsB = weeklyMinuteSegments(b)
    return segsA.any { (as0, ae0) ->
      segsB.any { (bs0, be0) -> as0 < be0 && bs0 < ae0 }
    }
  }

  private fun weeklyMinuteSegments(w: ScheduleWindow): List<Pair<Int, Int>> {
    val s = parseTimeMinutes(w.startTime) ?: return emptyList()
    val e = parseTimeMinutes(w.endTime) ?: return emptyList()
    val weekMinutes = 7 * 1440
    val raw = mutableListOf<Pair<Int, Int>>()
    w.daysOfWeek.filter { it in 1..7 }.forEach { day ->
      val dayOffset = (day - 1) * 1440
      when {
        w.fullDay24h || s == e -> raw.add(dayOffset to (dayOffset + 1440))
        s < e -> raw.add((dayOffset + s) to (dayOffset + e))
        else -> {
          val absStart = dayOffset + s
          val absEnd = dayOffset + 1440 + e
          if (absEnd <= weekMinutes) {
            raw.add(absStart to absEnd)
          } else {
            raw.add(absStart to weekMinutes)
            raw.add(0 to (absEnd - weekMinutes))
          }
        }
      }
    }
    return raw
  }

  fun calendarDayToIso(calDayOfWeek: Int): Int =
    when (calDayOfWeek) {
      Calendar.MONDAY -> 1
      Calendar.TUESDAY -> 2
      Calendar.WEDNESDAY -> 3
      Calendar.THURSDAY -> 4
      Calendar.FRIDAY -> 5
      Calendar.SATURDAY -> 6
      Calendar.SUNDAY -> 7
      else -> 1
    }

  fun previousIsoDay(isoDay: Int): Int = if (isoDay <= 1) 7 else isoDay - 1

  fun dayShortName(isoDay: Int): String =
    when (isoDay) {
      1 -> "Mon"
      2 -> "Tue"
      3 -> "Wed"
      4 -> "Thu"
      5 -> "Fri"
      6 -> "Sat"
      7 -> "Sun"
      else -> "?"
    }

  fun isWindowActiveAt(window: ScheduleWindow, nowMs: Long): Boolean {
    if (!window.enabled) return false
    if (window.overrideUntilMs != null && nowMs < window.overrideUntilMs) return false
    val startMin = parseTimeMinutes(window.startTime) ?: return false
    val endMin = parseTimeMinutes(window.endTime) ?: return false
    val tz = TimeZone.getTimeZone(window.timezoneId)
    val cal = GregorianCalendar(tz).apply { timeInMillis = nowMs }
    val todayIso = calendarDayToIso(cal.get(Calendar.DAY_OF_WEEK))
    val minuteOfDay = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)

    return when {
      window.fullDay24h || startMin == endMin -> todayIso in window.daysOfWeek
      startMin < endMin ->
        todayIso in window.daysOfWeek && minuteOfDay >= startMin && minuteOfDay < endMin
      else -> {
        val prevIso = previousIsoDay(todayIso)
        (todayIso in window.daysOfWeek && minuteOfDay >= startMin) ||
          (prevIso in window.daysOfWeek && minuteOfDay < endMin)
      }
    }
  }

  fun evaluate(
    windows: List<ScheduleWindow>,
    nowMs: Long = System.currentTimeMillis(),
  ): ScheduleEvaluationResult {
    val active = windows.filter { isWindowActiveAt(it, nowMs) }
    val activeOverrideUntil =
      windows
        .filter { it.enabled && it.overrideUntilMs != null && it.overrideUntilMs > nowMs }
        .maxOfOrNull { it.overrideUntilMs!! }
    val nextTransition = computeNextTransition(windows, nowMs)
    return ScheduleEvaluationResult(
      isSchedulePaused = active.isNotEmpty(),
      activeWindowIds = active.map { it.id },
      activeLabels = active.map { it.label.ifBlank { "${it.startTime}–${it.endTime}" } },
      activeOverrideUntilMs = activeOverrideUntil,
      nextTransition = nextTransition,
      overlapWarnings = detectOverlappingWindows(windows),
    )
  }

  fun computeNextTransition(
    windows: List<ScheduleWindow>,
    nowMs: Long = System.currentTimeMillis(),
  ): ScheduleTransition? {
    val enabled = windows.filter { it.enabled && validateWindow(it) == null }
    if (enabled.isEmpty()) return null

    val candidates = ArrayList<Pair<Long, ScheduleWindow>>()
    enabled.forEach { w ->
      val startMin = parseTimeMinutes(w.startTime)!!
      val endMin = parseTimeMinutes(w.endTime)!!
      val tz = TimeZone.getTimeZone(w.timezoneId)

      w.overrideUntilMs?.takeIf { it > nowMs }?.let { ov ->
        candidates.add(ov to w)
      }

      val baseCal = GregorianCalendar(tz).apply {
        timeInMillis = nowMs
        set(Calendar.HOUR_OF_DAY, 0)
        set(Calendar.MINUTE, 0)
        set(Calendar.SECOND, 0)
        set(Calendar.MILLISECOND, 0)
        add(Calendar.DAY_OF_MONTH, -1) // Include yesterday to catch today's cross-midnight end boundary
      }

      for (offset in 0..9) {
        val dayCal = baseCal.clone() as GregorianCalendar
        if (offset > 0) dayCal.add(Calendar.DAY_OF_MONTH, offset)
        val startIsoDay = calendarDayToIso(dayCal.get(Calendar.DAY_OF_WEEK))
        if (startIsoDay !in w.daysOfWeek) continue

        if (w.fullDay24h || startMin == endMin) {
          val startAt = dayAtMinutes(tz, dayCal, 0)
          if (startAt > nowMs) candidates.add(startAt to w)
          val endDay = (dayCal.clone() as GregorianCalendar).apply { add(Calendar.DAY_OF_MONTH, 1) }
          val endAt = dayAtMinutes(tz, endDay, 0)
          if (endAt > nowMs) candidates.add(endAt to w)
        } else if (startMin < endMin) {
          val startAt = dayAtMinutes(tz, dayCal, startMin)
          if (startAt > nowMs) candidates.add(startAt to w)
          val endAt = dayAtMinutes(tz, dayCal, endMin)
          if (endAt > nowMs) candidates.add(endAt to w)
        } else {
          val startAt = dayAtMinutes(tz, dayCal, startMin)
          if (startAt > nowMs) candidates.add(startAt to w)
          val endDay = (dayCal.clone() as GregorianCalendar).apply { add(Calendar.DAY_OF_MONTH, 1) }
          val endAt = dayAtMinutes(tz, endDay, endMin)
          if (endAt > nowMs) candidates.add(endAt to w)
        }
      }
    }

    val sortedTimes = candidates.map { it.first }.distinct().sorted()
    val isCurrentlyPaused = enabled.any { isWindowActiveAt(it, nowMs) }
    for (t in sortedTimes) {
      val beforeState = enabled.any { isWindowActiveAt(it, (t - 1000L).coerceAtLeast(nowMs)) }
      val afterState = enabled.any { isWindowActiveAt(it, t) }
      if (beforeState != afterState) {
        val action = if (afterState) "PAUSE" else "RESUME"
        val sourceWin = candidates.firstOrNull { it.first == t }?.second ?: enabled.first()
        return ScheduleTransition(
          atMs = t,
          action = action,
          windowId = sourceWin.id,
          windowLabel = sourceWin.label.ifBlank { "${sourceWin.startTime}–${sourceWin.endTime}" },
          timezoneId = sourceWin.timezoneId,
        )
      }
    }
    // Check if an initial state transition was slightly offset (e.g., exactly at boundary equality)
    if (sortedTimes.isNotEmpty()) {
      val firstT = sortedTimes.first()
      val afterFirst = enabled.any { isWindowActiveAt(it, firstT) }
      if (afterFirst != isCurrentlyPaused) {
        val sourceWin = candidates.first { it.first == firstT }.second
        return ScheduleTransition(
          atMs = firstT,
          action = if (afterFirst) "PAUSE" else "RESUME",
          windowId = sourceWin.id,
          windowLabel = sourceWin.label.ifBlank { "${sourceWin.startTime}–${sourceWin.endTime}" },
          timezoneId = sourceWin.timezoneId,
        )
      }
    }
    return null
  }

  private fun dayAtMinutes(
    tz: TimeZone,
    dayCal: GregorianCalendar,
    minutesOfDay: Int,
  ): Long {
    val c = GregorianCalendar(tz).apply {
      set(Calendar.YEAR, dayCal.get(Calendar.YEAR))
      set(Calendar.MONTH, dayCal.get(Calendar.MONTH))
      set(Calendar.DAY_OF_MONTH, dayCal.get(Calendar.DAY_OF_MONTH))
      set(Calendar.HOUR_OF_DAY, minutesOfDay / 60)
      set(Calendar.MINUTE, minutesOfDay % 60)
      set(Calendar.SECOND, 0)
      set(Calendar.MILLISECOND, 0)
    }
    return c.timeInMillis
  }

  fun formatTransitionLabel(transition: ScheduleTransition?, nowMs: Long = System.currentTimeMillis()): String {
    if (transition == null) return "No upcoming schedule transition"
    val tz = TimeZone.getTimeZone(transition.timezoneId)
    val nowCal = GregorianCalendar(tz).apply { timeInMillis = nowMs }
    val targetCal = GregorianCalendar(tz).apply { timeInMillis = transition.atMs }
    val tomorrowCal = (nowCal.clone() as GregorianCalendar).apply { add(Calendar.DAY_OF_YEAR, 1) }

    val dayPart =
      when {
        nowCal.get(Calendar.YEAR) == targetCal.get(Calendar.YEAR) &&
          nowCal.get(Calendar.DAY_OF_YEAR) == targetCal.get(Calendar.DAY_OF_YEAR) -> "Today"
        tomorrowCal.get(Calendar.YEAR) == targetCal.get(Calendar.YEAR) &&
          tomorrowCal.get(Calendar.DAY_OF_YEAR) == targetCal.get(Calendar.DAY_OF_YEAR) -> "Tomorrow"
        else -> dayShortName(calendarDayToIso(targetCal.get(Calendar.DAY_OF_WEEK)))
      }
    val timePart =
      String.format(
        Locale.US,
        "%02d:%02d",
        targetCal.get(Calendar.HOUR_OF_DAY),
        targetCal.get(Calendar.MINUTE),
      )
    val actionLabel = if (transition.action == "PAUSE") "Pause" else "Resume"
    return "$dayPart $timePart — $actionLabel (${transition.timezoneId})"
  }

  /**
   * Computes exact window duration in minutes and whether end falls on the next calendar day.
   * Examples:
   * - 10:37 -> 10:40 = 3 min (same day)
   * - 22:37 -> 10:40 = 723 min (+1 day)
   * - 23:59 -> 00:01 = 2 min (+1 day)
   */
  fun computeDurationMinutes(startTime: String, endTime: String, fullDay24h: Boolean = false): Int? {
    if (fullDay24h) return 1440
    val s = parseTimeMinutes(startTime) ?: return null
    val e = parseTimeMinutes(endTime) ?: return null
    if (s == e) return null
    return if (e > s) e - s else (1440 - s) + e
  }

  fun formatDurationLabel(durationMinutes: Int): String {
    val h = durationMinutes / 60
    val m = durationMinutes % 60
    return when {
      durationMinutes == 1440 -> "24 h"
      h == 0 -> "$m min"
      m == 0 -> "$h h"
      else -> String.format(Locale.US, "%d h %02d min", h, m)
    }
  }

  fun formatWindowPreview(
    startTime: String,
    endTime: String,
    fullDay24h: Boolean,
    daysOfWeek: List<Int>,
    timezoneId: String,
    nowMs: Long = System.currentTimeMillis(),
  ): String {
    if (daysOfWeek.isEmpty()) return "Select at least one weekday."
    val tzClean = normalizeTimezoneId(timezoneId) ?: return "Invalid timezone: $timezoneId"
    if (fullDay24h) {
      val daysText = daysOfWeek.sorted().joinToString(", ") { dayShortName(it) }
      return "00:00 → 24:00 · 24 h · $daysText · $tzClean"
    }
    val dur = computeDurationMinutes(startTime, endTime, false)
      ?: return "Enter valid 24-hour HH:mm times (start and end must differ)."
    val cross = isCrossMidnight(startTime, endTime, false)
    val daysText = daysOfWeek.sorted().joinToString(", ") { dayShortName(it) }
    val dayOffset = if (cross) " (+1 day)" else ""
    val previewWindow =
      ScheduleWindow(
        id = "preview",
        mac = "00:00:00:00:00:00",
        enabled = true,
        label = "preview",
        startTime = startTime.trim(),
        endTime = endTime.trim(),
        fullDay24h = false,
        daysOfWeek = daysOfWeek.toSet(),
        timezoneId = tzClean,
      )
    val next = computeNextTransition(listOf(previewWindow), nowMs)
    val nextText =
      next?.let {
        val tz = TimeZone.getTimeZone(tzClean)
        val cal = GregorianCalendar(tz).apply { timeInMillis = it.atMs }
        val dateStr =
          String.format(
            Locale.US,
            "%04d-%02d-%02d %02d:%02d",
            cal.get(Calendar.YEAR),
            cal.get(Calendar.MONTH) + 1,
            cal.get(Calendar.DAY_OF_MONTH),
            cal.get(Calendar.HOUR_OF_DAY),
            cal.get(Calendar.MINUTE),
          )
        " · Next ${if (it.action == "PAUSE") "pause" else "resume"}: $dateStr"
      }.orEmpty()
    return "${startTime.trim()} → ${endTime.trim()}$dayOffset · ${formatDurationLabel(dur)} · $daysText · $tzClean$nextText"
  }
}
