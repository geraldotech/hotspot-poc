package com.example.reporting

import android.content.Context
import androidx.room.withTransaction
import com.example.model.TestClient
import com.example.model.UpstreamMode
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

data class UsageDateWindow(
  val fromDate: String,
  val toDate: String,
  val days: Int,
  val fromMs: Long,
  val toMs: Long,
)

data class ClientDailyUsagePoint(
  val date: String,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
  val unattributedBytes: Long = 0L,
)

data class ClientUsageEventItem(
  val id: Long,
  val mac: String,
  val eventType: String,
  val deltaBytes: Long?,
  val upstreamMode: String,
  val note: String,
  val timestampMs: Long,
)

data class ClientUsageReport(
  val mac: String,
  val deviceName: String,
  val window: UsageDateWindow,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
  val hasRecordedData: Boolean,
  val dailySeries: List<ClientDailyUsagePoint>,
  val events: List<ClientUsageEventItem>,
  val unattributedBytes: Long = 0L,
  val discontinuityCount: Int = 0,
  val telemetryStatus: String = "CONFIRMED",
)

data class ClientSummaryUsageEntry(
  val mac: String,
  val deviceName: String,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
  val unattributedBytes: Long = 0L,
)

data class UsageSummaryReport(
  val window: UsageDateWindow,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
  val hasRecordedData: Boolean,
  val dailySeries: List<ClientDailyUsagePoint>,
  val clients: List<ClientSummaryUsageEntry>,
  val unattributedBytes: Long = 0L,
  val discontinuityCount: Int = 0,
  val telemetryStatus: String = "CONFIRMED",
)

class UsageReportRepository(
  private val database: HotspotUsageDatabase,
  private val timeZone: TimeZone = TimeZone.getDefault(),
) {
  private val dao = database.usageReportDao()
  private val mutex = Mutex()
  private val unavailableNotifiedKeyByMac = ConcurrentHashMap<String, String>()

  /**
   * Atomically observes raw per-client counters without inflating Day-1 preexisting bytes or
   * fabricating consumption on ambiguous counter drops or counter-source switches.
   */
  suspend fun observeClientCounters(
    clients: List<TestClient>,
    upstreamMode: UpstreamMode,
    nowMs: Long = System.currentTimeMillis(),
    epochId: String = DEFAULT_EPOCH_ID,
    confirmedReset: Boolean = false,
  ) {
    if (clients.isEmpty()) return
    val dateStr = formatDate(nowMs)
    val cleanEpoch = epochId.ifBlank { DEFAULT_EPOCH_ID }
    withContext(Dispatchers.IO) {
      mutex.withLock {
        database.withTransaction {
          for (client in clients) {
            val mac = client.associationMac.trim().lowercase(Locale.US)
            if (mac.isBlank()) continue
            val raw = client.totalBytes
            val source = client.telemetrySource.trim().ifBlank { "Unavailable" }

            // Honest telemetry unavailable path (e.g., Wi-Fi Sharing without per-client byte stats)
            if (raw == null || raw < 0L || source.equals("Unavailable", ignoreCase = true)) {
              val noticeKey = "$cleanEpoch|${upstreamMode.name}|$source"
              if (unavailableNotifiedKeyByMac[mac] != noticeKey) {
                unavailableNotifiedKeyByMac[mac] = noticeKey
                dao.insertEvent(
                  ClientUsageEventEntity(
                    mac = mac,
                    eventType = EVENT_COUNTER_UNAVAILABLE,
                    deltaBytes = null,
                    upstreamMode = upstreamMode.name,
                    note =
                      "Per-client byte counters unavailable (source=$source, upstream=${upstreamMode.name}); not recorded as zero confirmed traffic.",
                    timestampMs = nowMs,
                  )
                )
              }
              continue
            }

            unavailableNotifiedKeyByMac.remove(mac)
            val checkpoint = dao.getCheckpoint(mac)

            if (checkpoint == null) {
              // First sighting: establish baseline only; NEVER count preexisting session/lifetime bytes.
              dao.upsertCheckpoint(
                UsageAccountingCheckpointEntity(
                  mac = mac,
                  lastRawCounterBytes = raw,
                  lastObservedAtMs = nowMs,
                  lastUpstreamMode = upstreamMode.name,
                  counterSource = source,
                  epochId = cleanEpoch,
                  lastConfirmedResetAtMs = null,
                )
              )
              continue
            }

            val sameRaw = checkpoint.lastRawCounterBytes == raw
            val sameSource =
              checkpoint.counterSource.isBlank() || checkpoint.counterSource == source
            val sameEpoch = checkpoint.epochId.isBlank() || checkpoint.epochId == cleanEpoch

            // Idempotent duplicate poll: no delta, no write unless metadata changed meaningfully
            if (sameRaw && sameSource && sameEpoch && checkpoint.lastUpstreamMode == upstreamMode.name) {
              continue
            }

            val sourceChanged =
              checkpoint.counterSource.isNotBlank() && checkpoint.counterSource != source
            val epochChanged = checkpoint.epochId.isNotBlank() && checkpoint.epochId != cleanEpoch

            var delta = 0L
            var eventType: String? = null
            var eventNote = ""
            var confirmedResetTs = checkpoint.lastConfirmedResetAtMs

            when {
              sourceChanged -> {
                delta = 0L
                eventType = EVENT_COUNTER_DISCONTINUITY
                eventNote =
                  "Counter source changed from '${checkpoint.counterSource}' to '$source' (prev=${checkpoint.lastRawCounterBytes}, now=$raw); re-baselined without fabricating bytes."
              }
              confirmedReset && epochChanged -> {
                // Hotspot session genuinely restarted and platform counter zeroed; treat new raw as session traffic.
                delta = raw
                confirmedResetTs = nowMs
                eventType = EVENT_COUNTER_RESET
                eventNote =
                  "Confirmed counter reset on new hotspot epoch '$cleanEpoch' (prev=${checkpoint.lastRawCounterBytes}, new=$raw)."
              }
              raw >= checkpoint.lastRawCounterBytes -> {
                delta = raw - checkpoint.lastRawCounterBytes
              }
              else -> {
                // Ambiguous drop without confirmed reset: never assume 0..raw; re-baseline cleanly.
                delta = 0L
                eventType = EVENT_COUNTER_DISCONTINUITY
                eventNote =
                  "Counter dropped from ${checkpoint.lastRawCounterBytes} to $raw without confirmed reset (epoch=$cleanEpoch); re-baselined with 0 fabricated bytes."
              }
            }

            if (delta > 0L) {
              val cellDelta = if (upstreamMode == UpstreamMode.CELLULAR) delta else 0L
              val wifiDelta = if (upstreamMode == UpstreamMode.WIFI_SHARING) delta else 0L
              val unknownDelta = if (upstreamMode == UpstreamMode.UNKNOWN) delta else 0L
              dao.addDailyUsageDelta(
                date = dateStr,
                mac = mac,
                deltaTotalBytes = delta,
                deltaCellularBytes = cellDelta,
                deltaWifiSharingBytes = wifiDelta,
                deltaUnattributedBytes = unknownDelta,
                nowMs = nowMs,
              )
            }

            if (eventType != null) {
              dao.insertEvent(
                ClientUsageEventEntity(
                  mac = mac,
                  eventType = eventType,
                  deltaBytes = delta,
                  upstreamMode = upstreamMode.name,
                  note = eventNote.take(240),
                  timestampMs = nowMs,
                )
              )
            }

            dao.upsertCheckpoint(
              UsageAccountingCheckpointEntity(
                mac = mac,
                lastRawCounterBytes = raw,
                lastObservedAtMs = nowMs,
                lastUpstreamMode = upstreamMode.name,
                counterSource = source,
                epochId = cleanEpoch,
                lastConfirmedResetAtMs = confirmedResetTs,
              )
            )
          }
        }
      }
    }
  }

  suspend fun recordLifecycleEvent(
    mac: String,
    eventType: String,
    deltaBytes: Long? = null,
    upstreamMode: UpstreamMode = UpstreamMode.UNKNOWN,
    note: String = "",
    timestampMs: Long = System.currentTimeMillis(),
  ) {
    val cleanMac = mac.trim().lowercase(Locale.US)
    if (cleanMac.isBlank()) return
    withContext(Dispatchers.IO) {
      mutex.withLock {
        dao.insertEvent(
          ClientUsageEventEntity(
            mac = cleanMac,
            eventType = eventType,
            deltaBytes = deltaBytes,
            upstreamMode = upstreamMode.name,
            note = note.take(240),
            timestampMs = timestampMs,
          )
        )
      }
    }
  }

  fun resolveDateWindow(
    days: Int? = null,
    fromDate: String? = null,
    toDate: String? = null,
    nowMs: Long = System.currentTimeMillis(),
  ): UsageDateWindow {
    if (!fromDate.isNullOrBlank() || !toDate.isNullOrBlank()) {
      val cleanTo = parseYyyyMmDdOrNull(toDate) ?: formatDate(nowMs)
      val cleanFrom = parseYyyyMmDdOrNull(fromDate) ?: shiftDate(cleanTo, -29)
      val orderedFrom = if (cleanFrom <= cleanTo) cleanFrom else cleanTo
      val orderedTo = if (cleanFrom <= cleanTo) cleanTo else cleanFrom
      val spanDays = daysBetweenInclusive(orderedFrom, orderedTo).coerceIn(1, 366)
      return UsageDateWindow(
        fromDate = orderedFrom,
        toDate = orderedTo,
        days = spanDays,
        fromMs = startOfDayMs(orderedFrom),
        toMs = endOfDayMs(orderedTo),
      )
    }
    val effectiveDays = (days ?: 30).coerceIn(1, 365)
    val to = formatDate(nowMs)
    val from = shiftDate(to, -(effectiveDays - 1))
    return UsageDateWindow(
      fromDate = from,
      toDate = to,
      days = effectiveDays,
      fromMs = startOfDayMs(from),
      toMs = endOfDayMs(to),
    )
  }

  suspend fun getClientReport(
    mac: String,
    deviceName: String,
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
    nowMs: Long = System.currentTimeMillis(),
  ): ClientUsageReport {
    val cleanMac = mac.trim().lowercase(Locale.US)
    val window = resolveDateWindow(days = days, fromDate = fromDate, toDate = toDate, nowMs = nowMs)
    return withContext(Dispatchers.IO) {
      mutex.withLock {
        val rows = dao.queryClientDailyRange(cleanMac, window.fromDate, window.toDate)
        val events =
          dao.queryClientEventsRange(cleanMac, window.fromMs, window.toMs).map {
            ClientUsageEventItem(
              id = it.id,
              mac = it.mac,
              eventType = it.eventType,
              deltaBytes = it.deltaBytes,
              upstreamMode = it.upstreamMode,
              note = it.note,
              timestampMs = it.timestampMs,
            )
          }
        val byDate = rows.associateBy { it.dateYyyyMmDd }
        val series =
          enumerateDates(window.fromDate, window.toDate).map { date ->
            val row = byDate[date]
            ClientDailyUsagePoint(
              date = date,
              totalBytes = row?.totalBytes ?: 0L,
              cellularBytes = row?.cellularBytes ?: 0L,
              wifiSharingBytes = row?.wifiSharingBytes ?: 0L,
              unattributedBytes = row?.unattributedBytes ?: 0L,
            )
          }
        val total = rows.sumOf { it.totalBytes }
        val cell = rows.sumOf { it.cellularBytes }
        val wifi = rows.sumOf { it.wifiSharingBytes }
        val unattributed = rows.sumOf { it.unattributedBytes }
        val discontinuities = events.count { it.eventType == EVENT_COUNTER_DISCONTINUITY }
        val hadUnavailable =
          unavailableNotifiedKeyByMac.containsKey(cleanMac) ||
            events.any { it.eventType == EVENT_COUNTER_UNAVAILABLE }
        val telemetryStatus =
          when {
            hadUnavailable && total == 0L -> "UNAVAILABLE"
            hadUnavailable || discontinuities > 0 -> "PARTIAL"
            else -> "CONFIRMED"
          }
        ClientUsageReport(
          mac = cleanMac,
          deviceName = deviceName,
          window = window,
          totalBytes = total,
          cellularBytes = cell,
          wifiSharingBytes = wifi,
          hasRecordedData = rows.any { it.totalBytes > 0L } || events.isNotEmpty(),
          dailySeries = series,
          events = events,
          unattributedBytes = unattributed,
          discontinuityCount = discontinuities,
          telemetryStatus = telemetryStatus,
        )
      }
    }
  }

  suspend fun getSummaryReport(
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
    nameResolver: (String) -> String,
    nowMs: Long = System.currentTimeMillis(),
  ): UsageSummaryReport {
    val window = resolveDateWindow(days = days, fromDate = fromDate, toDate = toDate, nowMs = nowMs)
    return withContext(Dispatchers.IO) {
      mutex.withLock {
        val dailyBuckets = dao.querySummaryDailyTotals(window.fromDate, window.toDate)
        val clientBuckets = dao.querySummaryByClient(window.fromDate, window.toDate)
        val rangeEvents = dao.queryEventsInRange(window.fromMs, window.toMs)
        val byDate = dailyBuckets.associateBy { it.dateYyyyMmDd }
        val series =
          enumerateDates(window.fromDate, window.toDate).map { date ->
            val bucket = byDate[date]
            ClientDailyUsagePoint(
              date = date,
              totalBytes = bucket?.totalBytes ?: 0L,
              cellularBytes = bucket?.cellularBytes ?: 0L,
              wifiSharingBytes = bucket?.wifiSharingBytes ?: 0L,
              unattributedBytes = bucket?.unattributedBytes ?: 0L,
            )
          }
        val clients =
          clientBuckets.map { bucket ->
            ClientSummaryUsageEntry(
              mac = bucket.mac,
              deviceName = nameResolver(bucket.mac),
              totalBytes = bucket.totalBytes,
              cellularBytes = bucket.cellularBytes,
              wifiSharingBytes = bucket.wifiSharingBytes,
              unattributedBytes = bucket.unattributedBytes,
            )
          }
        val total = dailyBuckets.sumOf { it.totalBytes }
        val cell = dailyBuckets.sumOf { it.cellularBytes }
        val wifi = dailyBuckets.sumOf { it.wifiSharingBytes }
        val unattributed = dailyBuckets.sumOf { it.unattributedBytes }
        val discontinuities = rangeEvents.count { it.eventType == EVENT_COUNTER_DISCONTINUITY }
        val hadUnavailable =
          unavailableNotifiedKeyByMac.isNotEmpty() ||
            rangeEvents.any { it.eventType == EVENT_COUNTER_UNAVAILABLE }
        val telemetryStatus =
          when {
            hadUnavailable && total == 0L -> "UNAVAILABLE"
            hadUnavailable || discontinuities > 0 -> "PARTIAL"
            else -> "CONFIRMED"
          }
        UsageSummaryReport(
          window = window,
          totalBytes = total,
          cellularBytes = cell,
          wifiSharingBytes = wifi,
          hasRecordedData = total > 0L || clients.isNotEmpty() || rangeEvents.isNotEmpty(),
          dailySeries = series,
          clients = clients,
          unattributedBytes = unattributed,
          discontinuityCount = discontinuities,
          telemetryStatus = telemetryStatus,
        )
      }
    }
  }

  fun clientReportToJson(report: ClientUsageReport): JSONObject =
    Companion.clientReportToJson(report)

  fun summaryReportToJson(report: UsageSummaryReport): JSONObject =
    Companion.summaryReportToJson(report)

  fun exportClientReportCsv(report: ClientUsageReport): String =
    Companion.exportClientReportCsv(report)

  fun exportClientReportJson(report: ClientUsageReport): String =
    Companion.exportClientReportJson(report)

  suspend fun clearAll() {
    withContext(Dispatchers.IO) {
      mutex.withLock {
        unavailableNotifiedKeyByMac.clear()
        database.withTransaction {
          dao.clearDailyUsage()
          dao.clearEvents()
          dao.clearCheckpoints()
        }
      }
    }
  }

  fun formatDate(timestampMs: Long): String {
    val fmt =
      SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    return fmt.format(Date(timestampMs))
  }

  fun isValidDateString(value: String?): Boolean = parseYyyyMmDdOrNull(value, timeZone) != null

  private fun parseYyyyMmDdOrNull(value: String?): String? = parseYyyyMmDdOrNull(value, timeZone)

  private fun shiftDate(dateStr: String, deltaDays: Int): String {
    val cal = calendarForDate(dateStr)
    cal.add(Calendar.DAY_OF_MONTH, deltaDays)
    val fmt =
      SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    return fmt.format(cal.time)
  }

  private fun enumerateDates(fromDate: String, toDate: String): List<String> {
    val result = mutableListOf<String>()
    val cal = calendarForDate(fromDate)
    val endCal = calendarForDate(toDate)
    val fmt =
      SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    var guard = 0
    while (!cal.after(endCal) && guard < 366) {
      result.add(fmt.format(cal.time))
      cal.add(Calendar.DAY_OF_MONTH, 1)
      guard++
    }
    return result
  }

  private fun daysBetweenInclusive(fromDate: String, toDate: String): Int {
    val diffMs = calendarForDate(toDate).timeInMillis - calendarForDate(fromDate).timeInMillis
    return ((diffMs / 86_400_000L).toInt() + 1).coerceAtLeast(1)
  }

  private fun startOfDayMs(dateStr: String): Long = calendarForDate(dateStr).timeInMillis

  private fun endOfDayMs(dateStr: String): Long =
    calendarForDate(dateStr)
      .apply {
        set(Calendar.HOUR_OF_DAY, 23)
        set(Calendar.MINUTE, 59)
        set(Calendar.SECOND, 59)
        set(Calendar.MILLISECOND, 999)
      }
      .timeInMillis

  private fun calendarForDate(dateStr: String): Calendar {
    val fmt =
      SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    val date = fmt.parse(dateStr) ?: Date()
    return Calendar.getInstance(timeZone, Locale.US).apply {
      time = date
      set(Calendar.HOUR_OF_DAY, 0)
      set(Calendar.MINUTE, 0)
      set(Calendar.SECOND, 0)
      set(Calendar.MILLISECOND, 0)
    }
  }

  companion object {
    const val DEFAULT_EPOCH_ID = "default_epoch"
    const val EVENT_COUNTER_DISCONTINUITY = "COUNTER_DISCONTINUITY"
    const val EVENT_COUNTER_RESET = "COUNTER_RESET"
    const val EVENT_COUNTER_UNAVAILABLE = "COUNTER_UNAVAILABLE"

    private val DATE_REGEX = Regex("""^\d{4}-\d{2}-\d{2}$""")
    @Volatile private var sharedInstance: UsageReportRepository? = null

    fun getOrCreate(context: Context): UsageReportRepository =
      sharedInstance
        ?: synchronized(this) {
          sharedInstance
            ?: UsageReportRepository(HotspotUsageDatabase.getInstance(context)).also {
              sharedInstance = it
            }
        }

    fun isValidDateString(value: String?, tz: TimeZone = TimeZone.getDefault()): Boolean =
      parseYyyyMmDdOrNull(value, tz) != null

    fun parseYyyyMmDdOrNull(value: String?, tz: TimeZone = TimeZone.getDefault()): String? {
      val trimmed = value?.trim().orEmpty()
      if (!DATE_REGEX.matches(trimmed)) return null
      val fmt =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).apply {
          timeZone = tz
          isLenient = false
        }
      return runCatching {
        val parsed = fmt.parse(trimmed) ?: return null
        fmt.format(parsed)
      }.getOrNull()
    }

    fun clientReportToJson(report: ClientUsageReport): JSONObject =
      JSONObject().apply {
        put("mac", report.mac)
        put("device_name", report.deviceName)
        put("from", report.window.fromDate)
        put("to", report.window.toDate)
        put("days", report.window.days)
        put("has_recorded_data", report.hasRecordedData)
        put("total_bytes", report.totalBytes)
        put("cellular_bytes", report.cellularBytes)
        put("wifi_sharing_bytes", report.wifiSharingBytes)
        put("unattributed_bytes", report.unattributedBytes)
        put("discontinuity_count", report.discontinuityCount)
        put("telemetry_status", report.telemetryStatus)
        put(
          "daily",
          JSONArray().apply {
            report.dailySeries.forEach { pt ->
              put(
                JSONObject()
                  .put("date", pt.date)
                  .put("total_bytes", pt.totalBytes)
                  .put("cellular_bytes", pt.cellularBytes)
                  .put("wifi_sharing_bytes", pt.wifiSharingBytes)
                  .put("unattributed_bytes", pt.unattributedBytes)
              )
            }
          },
        )
        put(
          "events",
          JSONArray().apply {
            report.events.forEach { ev ->
              put(
                JSONObject()
                  .put("id", ev.id)
                  .put("mac", ev.mac)
                  .put("event_type", ev.eventType)
                  .put("delta_bytes", ev.deltaBytes ?: JSONObject.NULL)
                  .put("upstream_mode", ev.upstreamMode)
                  .put("note", ev.note)
                  .put("timestamp_ms", ev.timestampMs)
              )
            }
          },
        )
      }

    fun summaryReportToJson(report: UsageSummaryReport): JSONObject =
      JSONObject().apply {
        put("from", report.window.fromDate)
        put("to", report.window.toDate)
        put("days", report.window.days)
        put("has_recorded_data", report.hasRecordedData)
        put("total_bytes", report.totalBytes)
        put("cellular_bytes", report.cellularBytes)
        put("wifi_sharing_bytes", report.wifiSharingBytes)
        put("unattributed_bytes", report.unattributedBytes)
        put("discontinuity_count", report.discontinuityCount)
        put("telemetry_status", report.telemetryStatus)
        put(
          "daily",
          JSONArray().apply {
            report.dailySeries.forEach { pt ->
              put(
                JSONObject()
                  .put("date", pt.date)
                  .put("total_bytes", pt.totalBytes)
                  .put("cellular_bytes", pt.cellularBytes)
                  .put("wifi_sharing_bytes", pt.wifiSharingBytes)
                  .put("unattributed_bytes", pt.unattributedBytes)
              )
            }
          },
        )
        put(
          "clients",
          JSONArray().apply {
            report.clients.forEach { entry ->
              put(
                JSONObject()
                  .put("mac", entry.mac)
                  .put("device_name", entry.deviceName)
                  .put("total_bytes", entry.totalBytes)
                  .put("cellular_bytes", entry.cellularBytes)
                  .put("wifi_sharing_bytes", entry.wifiSharingBytes)
                  .put("unattributed_bytes", entry.unattributedBytes)
              )
            }
          },
        )
      }

    fun exportClientReportCsv(report: ClientUsageReport): String {
      val sb = StringBuilder()
      sb.appendLine("date,mac,device_name,total_bytes,cellular_bytes,wifi_sharing_bytes,unattributed_bytes")
      report.dailySeries.forEach { pt ->
        sb.append(csvCell(pt.date)).append(',')
        sb.append(csvCell(report.mac)).append(',')
        sb.append(csvCell(report.deviceName)).append(',')
        sb.append(pt.totalBytes).append(',')
        sb.append(pt.cellularBytes).append(',')
        sb.append(pt.wifiSharingBytes).append(',')
        sb.append(pt.unattributedBytes).append('\n')
      }
      return sb.toString()
    }

    fun exportClientReportJson(report: ClientUsageReport): String =
      clientReportToJson(report).toString(2)

    fun csvCell(raw: String): String {
      val noNewlines = raw.replace('\r', ' ').replace('\n', ' ')
      val safe =
        if (noNewlines.isNotEmpty() && noNewlines[0] in charArrayOf('=', '+', '-', '@', '\t')) {
          "'$noNewlines"
        } else {
          noNewlines
        }
      return if (safe.contains(',') || safe.contains('"')) {
        "\"${safe.replace("\"", "\"\"")}\""
      } else {
        safe
      }
    }
  }
}
