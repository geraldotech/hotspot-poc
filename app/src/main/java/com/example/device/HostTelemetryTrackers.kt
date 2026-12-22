package com.example.device

import com.example.model.ApiDayStats
import com.example.model.HotspotRuntimeState
import com.example.model.LiveTrafficRate
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone

/**
 * Pure monotonic Hotspot session uptime tracker.
 * - STOPPED -> RUNNING: exact session start (`EXACT`).
 * - First observation already RUNNING: lower bound (`OBSERVED_FOR`).
 * - STOPPED: clears session start.
 * - UNKNOWN: marks stale without inventing a restart.
 * - Long gap between observations while RUNNING: downgrades `EXACT` to `OBSERVED_FOR` lower bound.
 */
class HotspotUptimeTracker(
  private val maxContinuousGapMs: Long = 120_000L,
) {
  data class Snapshot(
    val uptimeMs: Long?,
    val provenance: String, // "EXACT" | "OBSERVED_FOR" | "UNKNOWN" | "UNAVAILABLE"
    val stale: Boolean,
  )

  private var lastState: HotspotRuntimeState? = null
  private var sessionStartedElapsedMs: Long? = null
  private var lastObservedElapsedMs: Long? = null
  private var provenance: String = "UNAVAILABLE"

  @Synchronized
  fun observe(state: HotspotRuntimeState, elapsedMs: Long): Snapshot {
    val prevState = lastState
    val prevElapsed = lastObservedElapsedMs
    val hadGap = prevElapsed != null && (elapsedMs - prevElapsed) > maxContinuousGapMs

    when (state) {
      HotspotRuntimeState.RUNNING -> {
        if (prevState == HotspotRuntimeState.STOPPED) {
          sessionStartedElapsedMs = elapsedMs
          provenance = "EXACT"
        } else if (sessionStartedElapsedMs == null) {
          sessionStartedElapsedMs = elapsedMs
          provenance = "OBSERVED_FOR"
        } else if (hadGap) {
          // Continuity across long gap cannot be proven — preserve lower bound starting cleanly
          sessionStartedElapsedMs = elapsedMs
          provenance = "OBSERVED_FOR"
        }
        lastState = HotspotRuntimeState.RUNNING
        lastObservedElapsedMs = elapsedMs
        val uptime = sessionStartedElapsedMs?.let { (elapsedMs - it).coerceAtLeast(0L) }
        return Snapshot(uptimeMs = uptime, provenance = provenance, stale = false)
      }
      HotspotRuntimeState.STOPPED -> {
        sessionStartedElapsedMs = null
        provenance = "UNAVAILABLE"
        lastState = HotspotRuntimeState.STOPPED
        lastObservedElapsedMs = elapsedMs
        return Snapshot(uptimeMs = null, provenance = "UNAVAILABLE", stale = false)
      }
      HotspotRuntimeState.UNKNOWN -> {
        lastState = HotspotRuntimeState.UNKNOWN
        // Do not invent a restart or wipe an earlier session start; mark stale.
        val uptime = sessionStartedElapsedMs?.let { (elapsedMs - it).coerceAtLeast(0L) }
        val prov = if (sessionStartedElapsedMs != null) provenance else "UNKNOWN"
        return Snapshot(uptimeMs = uptime, provenance = prov, stale = true)
      }
    }
  }

  @Synchronized
  fun current(elapsedMs: Long): Snapshot {
    if (lastState == HotspotRuntimeState.STOPPED || sessionStartedElapsedMs == null) {
      return Snapshot(
        uptimeMs = null,
        provenance = if (lastState == HotspotRuntimeState.UNKNOWN) "UNKNOWN" else "UNAVAILABLE",
        stale = lastState == HotspotRuntimeState.UNKNOWN,
      )
    }
    val stale =
      lastState == HotspotRuntimeState.UNKNOWN ||
        (lastObservedElapsedMs != null && (elapsedMs - lastObservedElapsedMs!!) > maxContinuousGapMs)
    return Snapshot(
      uptimeMs = (elapsedMs - sessionStartedElapsedMs!!).coerceAtLeast(0L),
      provenance = provenance,
      stale = stale,
    )
  }
}

/**
 * Pure client-perspective live traffic rate calculator derived strictly from trustworthy
 * directional per-client deltas over monotonic elapsed time.
 * Rebaselines cleanly on source change, counter reset, gap > 60s, or unknown direction.
 */
class LiveTrafficRateTracker(
  private val maxSampleGapMs: Long = 60_000L,
  private val minSampleWindowMs: Long = 500L,
) {
  data class ClientCounterSample(
    val mac: String,
    val rxBytes: Long?,
    val txBytes: Long?,
    val totalBytes: Long?,
    val source: String?,
  )

  private data class StoredCounter(
    val rxBytes: Long?,
    val txBytes: Long?,
    val totalBytes: Long?,
    val source: String,
  )

  private var lastElapsedMs: Long? = null
  private val lastByMac = mutableMapOf<String, StoredCounter>()

  @Synchronized
  fun observe(samples: List<ClientCounterSample>, elapsedMs: Long): LiveTrafficRate {
    val trustworthy =
      samples.filter { s ->
        val src = s.source?.trim().orEmpty()
        src.isNotEmpty() && !src.equals("Unavailable", ignoreCase = true)
      }
    if (trustworthy.isEmpty()) {
      lastByMac.clear()
      lastElapsedMs = elapsedMs
      return LiveTrafficRate(
        status = "UNAVAILABLE",
        note = "No trustworthy per-client counters available.",
      )
    }

    val prevElapsed = lastElapsedMs
    val dtMs = if (prevElapsed != null) elapsedMs - prevElapsed else -1L
    if (prevElapsed == null || dtMs < minSampleWindowMs || dtMs > maxSampleGapMs) {
      val reason =
        when {
          prevElapsed == null -> "Initial baseline captured."
          dtMs > maxSampleGapMs -> "Rebaselined after sampling gap (${dtMs / 1000L}s)."
          else -> "Waiting for next sample interval."
        }
      lastByMac.clear()
      trustworthy.forEach { s ->
        lastByMac[s.mac] = StoredCounter(s.rxBytes, s.txBytes, s.totalBytes, s.source!!)
      }
      lastElapsedMs = elapsedMs
      return LiveTrafficRate(
        status = if (prevElapsed != null && dtMs > maxSampleGapMs) "REBASELINED" else "UNAVAILABLE",
        source = trustworthy.mapNotNull { it.source }.distinct().joinToString(", "),
        note = reason,
      )
    }

    var rxSum = 0L
    var txSum = 0L
    var totalSum = 0L
    var hasDirectional = false
    var hasTotal = false
    var rebaselinedAny = false

    val nextMap = mutableMapOf<String, StoredCounter>()
    for (s in trustworthy) {
      val src = s.source!!
      nextMap[s.mac] = StoredCounter(s.rxBytes, s.txBytes, s.totalBytes, src)
      val prev = lastByMac[s.mac] ?: continue
      if (prev.source != src) {
        rebaselinedAny = true
        continue
      }
      if (s.rxBytes != null && s.txBytes != null && prev.rxBytes != null && prev.txBytes != null) {
        val dRx = s.rxBytes - prev.rxBytes
        val dTx = s.txBytes - prev.txBytes
        if (dRx < 0L || dTx < 0L) {
          rebaselinedAny = true
          continue
        }
        rxSum += dRx
        txSum += dTx
        totalSum += (dRx + dTx)
        hasDirectional = true
        hasTotal = true
      } else if (s.totalBytes != null && prev.totalBytes != null) {
        val dTot = s.totalBytes - prev.totalBytes
        if (dTot < 0L) {
          rebaselinedAny = true
          continue
        }
        totalSum += dTot
        hasTotal = true
      }
    }

    lastByMac.clear()
    lastByMac.putAll(nextMap)
    lastElapsedMs = elapsedMs

    val srcLabel = trustworthy.mapNotNull { it.source }.distinct().joinToString(", ")
    if (!hasTotal) {
      return LiveTrafficRate(
        status = if (rebaselinedAny) "REBASELINED" else "UNAVAILABLE",
        source = srcLabel,
        sampleWindowMs = dtMs,
        note = if (rebaselinedAny) "Rebaselined after counter reset or source change." else "Waiting for matching client counter deltas.",
      )
    }

    val secFactor = 1000.0 / dtMs.toDouble()
    return if (hasDirectional) {
      LiveTrafficRate(
        rxBytesPerSec = (rxSum * secFactor).toLong().coerceAtLeast(0L),
        txBytesPerSec = (txSum * secFactor).toLong().coerceAtLeast(0L),
        totalBytesPerSec = (totalSum * secFactor).toLong().coerceAtLeast(0L),
        status = "LIVE",
        source = srcLabel,
        sampleWindowMs = dtMs,
        note = "Derived from trustworthy per-client directional deltas.",
      )
    } else {
      LiveTrafficRate(
        rxBytesPerSec = null,
        txBytesPerSec = null,
        totalBytesPerSec = (totalSum * secFactor).toLong().coerceAtLeast(0L),
        directionLabel = "Total client traffic (direction unavailable)",
        status = "TOTAL_ONLY",
        source = srcLabel,
        sampleWindowMs = dtMs,
        note = "Direction unavailable from current counter source.",
      )
    }
  }
}

/**
 * Local-calendar-day API v1 request aggregator (API 24 compatible using Calendar).
 * Counts completed `/api/v1/` requests only (excludes static web assets).
 * Distinguishes 4xx from 5xx, rolls over cleanly at local midnight, and flags partial coverage
 * when collection began mid-day.
 */
class ApiDayAggregator(
  private val timeZoneProvider: () -> TimeZone = { TimeZone.getDefault() },
) {
  private var currentDayKey: String = ""
  private var currentTimezoneId: String = ""
  private var totalCount: Long = 0L
  private var count4xx: Long = 0L
  private var count5xx: Long = 0L
  private var partialCoverage: Boolean = false

  @Synchronized
  fun recordCompletedRequest(path: String, statusCode: Int, nowMs: Long): ApiDayStats {
    val cleanPath = path.substringBefore('?')
    val tz = timeZoneProvider()
    val cal = Calendar.getInstance(tz).apply { timeInMillis = nowMs }
    val dayKey = formatDayKey(cal)
    rolloverIfNeeded(cal, dayKey, tz.id)

    if (cleanPath.startsWith("/api/v1/")) {
      totalCount += 1L
      when (statusCode) {
        in 400..499 -> count4xx += 1L
        in 500..599 -> count5xx += 1L
      }
    }
    return snapshotLocked()
  }

  @Synchronized
  fun current(nowMs: Long): ApiDayStats {
    val tz = timeZoneProvider()
    val cal = Calendar.getInstance(tz).apply { timeInMillis = nowMs }
    val dayKey = formatDayKey(cal)
    rolloverIfNeeded(cal, dayKey, tz.id)
    return snapshotLocked()
  }

  private fun rolloverIfNeeded(cal: Calendar, dayKey: String, tzId: String) {
    if (currentDayKey != dayKey || currentTimezoneId != tzId) {
      val firstInit = currentDayKey.isEmpty()
      currentDayKey = dayKey
      currentTimezoneId = tzId
      totalCount = 0L
      count4xx = 0L
      count5xx = 0L
      val hour = cal.get(Calendar.HOUR_OF_DAY)
      val minute = cal.get(Calendar.MINUTE)
      partialCoverage = firstInit && (hour > 0 || minute > 0)
    }
  }

  private fun snapshotLocked(): ApiDayStats =
    ApiDayStats(
      dayKey = currentDayKey,
      timezoneId = currentTimezoneId,
      requestsToday = totalCount,
      errors4xxToday = count4xx,
      errors5xxToday = count5xx,
      partialCoverage = partialCoverage,
    )

  private fun formatDayKey(cal: Calendar): String =
    String.format(
      Locale.US,
      "%04d-%02d-%02d",
      cal.get(Calendar.YEAR),
      cal.get(Calendar.MONTH) + 1,
      cal.get(Calendar.DAY_OF_MONTH),
    )
}
