package com.example.reporting

import android.content.Context
import com.example.model.TestClient
import com.example.model.UpstreamMode
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone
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
)

data class ClientSummaryUsageEntry(
  val mac: String,
  val deviceName: String,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
)

data class UsageSummaryReport(
  val window: UsageDateWindow,
  val totalBytes: Long,
  val cellularBytes: Long,
  val wifiSharingBytes: Long,
  val hasRecordedData: Boolean,
  val dailySeries: List<ClientDailyUsagePoint>,
  val clients: List<ClientSummaryUsageEntry>,
)

class UsageReportRepository(
  private val database: HotspotUsageDatabase,
  private val timeZone: TimeZone = TimeZone.getDefault(),
) {
  private val dao = database.usageReportDao()
  private val lock = Any()

  fun observeClientCounters(
    clients: List<TestClient>,
    upstreamMode: UpstreamMode,
    nowMs: Long = System.currentTimeMillis(),
  ) {
    if (clients.isEmpty()) return
    val dateStr = formatDate(nowMs)
    synchronized(lock) {
      clients.forEach { client ->
        val raw = client.totalBytes ?: return@forEach
        if (raw < 0L) return@forEach
        val mac = client.associationMac.lowercase(Locale.US)
        val checkpoint = dao.getCheckpoint(mac)
        val delta =
          when {
            checkpoint == null -> raw
            raw >= checkpoint.lastRawCounterBytes -> raw - checkpoint.lastRawCounterBytes
            else -> raw // Counter reset detected across reconnect/hotspot toggle
          }
        if (delta > 0L) {
          val cellDelta = if (upstreamMode == UpstreamMode.CELLULAR) delta else 0L
          val wifiDelta = if (upstreamMode == UpstreamMode.WIFI_SHARING) delta else 0L
          dao.addDailyUsageDelta(
            date = dateStr,
            mac = mac,
            deltaTotalBytes = delta,
            deltaCellularBytes = cellDelta,
            deltaWifiSharingBytes = wifiDelta,
            nowMs = nowMs,
          )
        }
        if (checkpoint == null || checkpoint.lastRawCounterBytes != raw) {
          dao.upsertCheckpoint(
            UsageAccountingCheckpointEntity(
              mac = mac,
              lastRawCounterBytes = raw,
              lastObservedAtMs = nowMs,
            )
          )
        }
      }
    }
  }

  fun recordLifecycleEvent(
    mac: String,
    eventType: String,
    deltaBytes: Long? = null,
    upstreamMode: UpstreamMode = UpstreamMode.UNKNOWN,
    note: String = "",
    timestampMs: Long = System.currentTimeMillis(),
  ) {
    val cleanMac = mac.trim().lowercase(Locale.US)
    if (cleanMac.isBlank()) return
    synchronized(lock) {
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

  fun getClientReport(
    mac: String,
    deviceName: String,
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
    nowMs: Long = System.currentTimeMillis(),
  ): ClientUsageReport {
    val cleanMac = mac.trim().lowercase(Locale.US)
    val window = resolveDateWindow(days = days, fromDate = fromDate, toDate = toDate, nowMs = nowMs)
    val rows = synchronized(lock) { dao.queryClientDailyRange(cleanMac, window.fromDate, window.toDate) }
    val events =
      synchronized(lock) { dao.queryClientEventsRange(cleanMac, window.fromMs, window.toMs) }
        .map {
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
        )
      }
    val total = rows.sumOf { it.totalBytes }
    val cell = rows.sumOf { it.cellularBytes }
    val wifi = rows.sumOf { it.wifiSharingBytes }
    return ClientUsageReport(
      mac = cleanMac,
      deviceName = deviceName,
      window = window,
      totalBytes = total,
      cellularBytes = cell,
      wifiSharingBytes = wifi,
      hasRecordedData = rows.any { it.totalBytes > 0L } || events.isNotEmpty(),
      dailySeries = series,
      events = events,
    )
  }

  fun getSummaryReport(
    days: Int? = 30,
    fromDate: String? = null,
    toDate: String? = null,
    nameResolver: (String) -> String,
    nowMs: Long = System.currentTimeMillis(),
  ): UsageSummaryReport {
    val window = resolveDateWindow(days = days, fromDate = fromDate, toDate = toDate, nowMs = nowMs)
    val dailyBuckets =
      synchronized(lock) { dao.querySummaryDailyTotals(window.fromDate, window.toDate) }
    val clientBuckets =
      synchronized(lock) { dao.querySummaryByClient(window.fromDate, window.toDate) }
    val byDate = dailyBuckets.associateBy { it.dateYyyyMmDd }
    val series =
      enumerateDates(window.fromDate, window.toDate).map { date ->
        val bucket = byDate[date]
        ClientDailyUsagePoint(
          date = date,
          totalBytes = bucket?.totalBytes ?: 0L,
          cellularBytes = bucket?.cellularBytes ?: 0L,
          wifiSharingBytes = bucket?.wifiSharingBytes ?: 0L,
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
        )
      }
    val total = dailyBuckets.sumOf { it.totalBytes }
    val cell = dailyBuckets.sumOf { it.cellularBytes }
    val wifi = dailyBuckets.sumOf { it.wifiSharingBytes }
    return UsageSummaryReport(
      window = window,
      totalBytes = total,
      cellularBytes = cell,
      wifiSharingBytes = wifi,
      hasRecordedData = total > 0L || clients.isNotEmpty(),
      dailySeries = series,
      clients = clients,
    )
  }

  fun clientReportToJson(report: ClientUsageReport): JSONObject =
    Companion.clientReportToJson(report)

  fun summaryReportToJson(report: UsageSummaryReport): JSONObject =
    Companion.summaryReportToJson(report)

  fun exportClientReportCsv(report: ClientUsageReport): String =
    Companion.exportClientReportCsv(report)

  fun exportClientReportJson(report: ClientUsageReport): String =
    Companion.exportClientReportJson(report)

  fun clearAll() {
    synchronized(lock) {
      dao.clearDailyUsage()
      dao.clearEvents()
      dao.clearCheckpoints()
    }
  }

  fun formatDate(timestampMs: Long): String {
    val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    return fmt.format(Date(timestampMs))
  }

  fun isValidDateString(value: String?): Boolean = parseYyyyMmDdOrNull(value, timeZone) != null

  private fun parseYyyyMmDdOrNull(value: String?): String? = parseYyyyMmDdOrNull(value, timeZone)

  private fun shiftDate(dateStr: String, deltaDays: Int): String {
    val cal = calendarForDate(dateStr)
    cal.add(Calendar.DAY_OF_MONTH, deltaDays)
    val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
    return fmt.format(cal.time)
  }

  private fun enumerateDates(fromDate: String, toDate: String): List<String> {
    val result = mutableListOf<String>()
    val cal = calendarForDate(fromDate)
    val endCal = calendarForDate(toDate)
    val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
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
    calendarForDate(dateStr).apply {
      set(Calendar.HOUR_OF_DAY, 23)
      set(Calendar.MINUTE, 59)
      set(Calendar.SECOND, 59)
      set(Calendar.MILLISECOND, 999)
    }.timeInMillis

  private fun calendarForDate(dateStr: String): Calendar {
    val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { timeZone = this@UsageReportRepository.timeZone }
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
              )
            }
          },
        )
      }

    fun exportClientReportCsv(report: ClientUsageReport): String {
      val sb = StringBuilder()
      sb.appendLine("date,mac,device_name,total_bytes,cellular_bytes,wifi_sharing_bytes")
      report.dailySeries.forEach { pt ->
        sb.append(csvCell(pt.date)).append(',')
        sb.append(csvCell(report.mac)).append(',')
        sb.append(csvCell(report.deviceName)).append(',')
        sb.append(pt.totalBytes).append(',')
        sb.append(pt.cellularBytes).append(',')
        sb.append(pt.wifiSharingBytes).append('\n')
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
