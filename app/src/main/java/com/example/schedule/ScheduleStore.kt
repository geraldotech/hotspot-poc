package com.example.schedule

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject

private val Context.scheduleDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_client_schedules"
)

data class ScheduleExecutionRecord(
  val lastExecutionAtMs: Long? = null,
  val lastExecutionOutcome: String? = null,
)

class ScheduleStore(private val context: Context) {

  private val keySchedulesJson = stringPreferencesKey("schedules_by_mac_json")
  private val keyExecutionMetaJson = stringPreferencesKey("schedule_execution_meta_json")

  suspend fun getAllSchedules(): Map<String, List<ScheduleWindow>> {
    val prefs = context.scheduleDataStore.data.first()
    val raw = prefs[keySchedulesJson] ?: return emptyMap()
    return parseSchedulesJson(raw)
  }

  suspend fun getSchedulesForMac(mac: String): List<ScheduleWindow> =
    getAllSchedules()[mac.trim().lowercase(Locale.US)].orEmpty()

  suspend fun setSchedulesForMac(
    mac: String,
    windows: List<ScheduleWindow>,
    nowMs: Long = System.currentTimeMillis(),
  ): List<ScheduleWindow> {
    val norm = mac.trim().lowercase(Locale.US)
    val cleanList =
      windows.map { w ->
        val cleanId = w.id.trim().ifBlank { UUID.randomUUID().toString().take(12) }
        val tz = ScheduleEvaluator.normalizeTimezoneId(w.timezoneId) ?: TimeZone.getDefault().id
        w.copy(
          id = cleanId,
          mac = norm,
          label = w.label.replace(Regex("[\\r\\n\\t]+"), " ").trim().take(48),
          daysOfWeek = w.daysOfWeek.filter { it in 1..7 }.toSortedSet(),
          timezoneId = tz,
          createdAtMs = if (w.createdAtMs > 0L) w.createdAtMs else nowMs,
          updatedAtMs = nowMs,
        )
      }
    context.scheduleDataStore.edit { prefs ->
      val current = parseSchedulesJson(prefs[keySchedulesJson] ?: "{}").toMutableMap()
      if (cleanList.isEmpty()) {
        current.remove(norm)
      } else {
        current[norm] = cleanList
      }
      prefs[keySchedulesJson] = serializeSchedulesJson(current)
    }
    return cleanList
  }

  suspend fun setOverrideForMac(
    mac: String,
    overrideUntilMs: Long?,
    overrideReason: String?,
    nowMs: Long = System.currentTimeMillis(),
  ): List<ScheduleWindow> {
    val norm = mac.trim().lowercase(Locale.US)
    var updatedList: List<ScheduleWindow> = emptyList()
    context.scheduleDataStore.edit { prefs ->
      val current = parseSchedulesJson(prefs[keySchedulesJson] ?: "{}").toMutableMap()
      val existing = current[norm].orEmpty()
      if (existing.isNotEmpty()) {
        val next =
          existing.map {
            it.copy(
              overrideUntilMs = overrideUntilMs,
              overrideReason = overrideReason?.take(80),
              updatedAtMs = nowMs,
            )
          }
        current[norm] = next
        updatedList = next
        prefs[keySchedulesJson] = serializeSchedulesJson(current)
      }
    }
    return updatedList
  }

  suspend fun deleteSchedulesForMac(mac: String) {
    val norm = mac.trim().lowercase(Locale.US)
    context.scheduleDataStore.edit { prefs ->
      val current = parseSchedulesJson(prefs[keySchedulesJson] ?: "{}").toMutableMap()
      current.remove(norm)
      prefs[keySchedulesJson] = serializeSchedulesJson(current)
    }
  }

  suspend fun getExecutionMetadata(): Map<String, ScheduleExecutionRecord> {
    val prefs = context.scheduleDataStore.data.first()
    val raw = prefs[keyExecutionMetaJson] ?: return emptyMap()
    val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
    val out = LinkedHashMap<String, ScheduleExecutionRecord>()
    obj.keys().forEach { key ->
      val entry = obj.optJSONObject(key) ?: return@forEach
      val norm = key.trim().lowercase(Locale.US)
      val atMs = if (entry.isNull("lastExecutionAtMs")) null else entry.optLong("lastExecutionAtMs")
      val outcome = entry.optString("lastExecutionOutcome", "").takeIf { it.isNotBlank() && it != "null" }
      out[norm] = ScheduleExecutionRecord(atMs, outcome)
    }
    return out
  }

  suspend fun recordExecution(
    mac: String,
    atMs: Long,
    outcome: String,
  ) {
    val norm = mac.trim().lowercase(Locale.US)
    context.scheduleDataStore.edit { prefs ->
      val root =
        runCatching { JSONObject(prefs[keyExecutionMetaJson] ?: "{}") }.getOrNull() ?: JSONObject()
      root.put(
        norm,
        JSONObject()
          .put("lastExecutionAtMs", atMs)
          .put("lastExecutionOutcome", outcome.take(160)),
      )
      prefs[keyExecutionMetaJson] = root.toString()
    }
  }

  suspend fun clearAll() {
    context.scheduleDataStore.edit { prefs ->
      prefs.remove(keySchedulesJson)
      prefs.remove(keyExecutionMetaJson)
    }
  }

  companion object {
    internal fun parseSchedulesJson(raw: String): Map<String, List<ScheduleWindow>> {
      val root = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
      val map = LinkedHashMap<String, List<ScheduleWindow>>()
      root.keys().forEach { macKey ->
        val norm = macKey.trim().lowercase(Locale.US)
        val arr = root.optJSONArray(macKey) ?: return@forEach
        val list = ArrayList<ScheduleWindow>(arr.length())
        for (i in 0 until arr.length()) {
          val o = arr.optJSONObject(i) ?: continue
          val daysArr = o.optJSONArray("daysOfWeek")
          val days = linkedSetOf<Int>()
          if (daysArr != null) {
            for (d in 0 until daysArr.length()) {
              val v = daysArr.optInt(d, -1)
              if (v in 1..7) days.add(v)
            }
          }
          if (days.isEmpty()) {
            days.addAll(listOf(1, 2, 3, 4, 5, 6, 7))
          }
          val tzRaw = o.optString("timezoneId", TimeZone.getDefault().id)
          val tz = ScheduleEvaluator.normalizeTimezoneId(tzRaw) ?: TimeZone.getDefault().id
          list.add(
            ScheduleWindow(
              id = o.optString("id", UUID.randomUUID().toString().take(12)),
              mac = norm,
              enabled = o.optBoolean("enabled", true),
              label = o.optString("label", ""),
              startTime = o.optString("startTime", "22:00"),
              endTime = o.optString("endTime", "07:00"),
              fullDay24h = o.optBoolean("fullDay24h", false),
              daysOfWeek = days,
              timezoneId = tz,
              overrideUntilMs = if (o.isNull("overrideUntilMs")) null else o.optLong("overrideUntilMs"),
              overrideReason = o.optString("overrideReason", "").takeIf { it.isNotBlank() && it != "null" },
              createdAtMs = o.optLong("createdAtMs", 0L),
              updatedAtMs = o.optLong("updatedAtMs", 0L),
            )
          )
        }
        if (list.isNotEmpty()) {
          map[norm] = list
        }
      }
      return map
    }

    internal fun serializeSchedulesJson(map: Map<String, List<ScheduleWindow>>): String {
      val root = JSONObject()
      map.forEach { (mac, list) ->
        val arr = JSONArray()
        list.forEach { w ->
          arr.put(
            JSONObject()
              .put("id", w.id)
              .put("mac", w.mac)
              .put("enabled", w.enabled)
              .put("label", w.label)
              .put("startTime", w.startTime)
              .put("endTime", w.endTime)
              .put("fullDay24h", w.fullDay24h)
              .put("daysOfWeek", JSONArray(w.daysOfWeek.sorted()))
              .put("timezoneId", w.timezoneId)
              .put("overrideUntilMs", w.overrideUntilMs ?: JSONObject.NULL)
              .put("overrideReason", w.overrideReason ?: JSONObject.NULL)
              .put("createdAtMs", w.createdAtMs)
              .put("updatedAtMs", w.updatedAtMs)
          )
        }
        root.put(mac, arr)
      }
      return root.toString()
    }
  }
}
