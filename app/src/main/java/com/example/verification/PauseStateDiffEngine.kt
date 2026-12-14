package com.example.verification

import com.example.model.PauseStateDiffEntry
import com.example.model.PauseStateSnapshot
import org.json.JSONArray
import org.json.JSONObject

object PauseStateDiffEngine {

  fun parseSnapshot(rawJson: String, associatedMacs: Set<String> = emptySet()): PauseStateSnapshot? {
    val root = runCatching { JSONObject(rawJson) }.getOrNull() ?: return null
    if (root.has("ok") && !root.optBoolean("ok", true)) return null

    return PauseStateSnapshot(
      tag = root.optString("tag", "snapshot"),
      capturedAtMs = root.optLong("capturedAtMs", System.currentTimeMillis()),
      executionUid = root.optInt("executionUid", -1),
      softApConfigHash = root.optString("softApConfigHash", "unreadable"),
      associatedMacs = associatedMacs,
      semGetters = jsonObjectToMap(root.optJSONObject("semGetters")),
      settingsKeys = jsonObjectToMap(root.optJSONObject("settingsKeys")),
      dumpsysSemWifiLines = jsonArrayToList(root.optJSONArray("dumpsysSemWifiLines")),
      dumpsysTetherLines = jsonArrayToList(root.optJSONArray("dumpsysTetherLines")),
      dumpsysNetMgmtLines = jsonArrayToList(root.optJSONArray("dumpsysNetMgmtLines")),
      ipNeighLines = jsonArrayToList(root.optJSONArray("ipNeighLines")),
      ipRuleLines = jsonArrayToList(root.optJSONArray("ipRuleLines")),
    )
  }

  fun computeDiff(
    before: PauseStateSnapshot,
    after: PauseStateSnapshot,
  ): List<PauseStateDiffEntry> {
    val diffs = mutableListOf<PauseStateDiffEntry>()

    if (before.softApConfigHash != after.softApConfigHash) {
      diffs.add(
        PauseStateDiffEntry(
          section = "SoftApConfiguration",
          key = "configSummary",
          beforeValue = before.softApConfigHash,
          afterValue = after.softApConfigHash,
        )
      )
    }

    if (before.associatedMacs != after.associatedMacs) {
      diffs.add(
        PauseStateDiffEntry(
          section = "SoftApCallback",
          key = "associatedMacs",
          beforeValue = before.associatedMacs.sorted().joinToString(", ").ifEmpty { "none" },
          afterValue = after.associatedMacs.sorted().joinToString(", ").ifEmpty { "none" },
        )
      )
    }

    diffMaps("SemWifiGetters", before.semGetters, after.semGetters, diffs)
    diffMaps("Settings", before.settingsKeys, after.settingsKeys, diffs)
    diffLineSets("dumpsys_sem_wifi", before.dumpsysSemWifiLines, after.dumpsysSemWifiLines, diffs)
    diffLineSets("dumpsys_tethering", before.dumpsysTetherLines, after.dumpsysTetherLines, diffs)
    diffLineSets("dumpsys_net_mgmt", before.dumpsysNetMgmtLines, after.dumpsysNetMgmtLines, diffs)
    diffLineSets("ip_neigh", before.ipNeighLines, after.ipNeighLines, diffs)
    diffLineSets("ip_rule", before.ipRuleLines, after.ipRuleLines, diffs)

    return diffs
  }

  private fun diffMaps(
    section: String,
    before: Map<String, String>,
    after: Map<String, String>,
    out: MutableList<PauseStateDiffEntry>,
  ) {
    val allKeys = (before.keys + after.keys).toSortedSet()
    allKeys.forEach { key ->
      val b = before[key] ?: "<absent>"
      val a = after[key] ?: "<absent>"
      if (b != a) {
        out.add(PauseStateDiffEntry(section = section, key = key, beforeValue = b, afterValue = a))
      }
    }
  }

  private fun diffLineSets(
    section: String,
    before: List<String>,
    after: List<String>,
    out: MutableList<PauseStateDiffEntry>,
  ) {
    val beforeSet = before.toSet()
    val afterSet = after.toSet()
    val removed = (beforeSet - afterSet).take(25)
    val added = (afterSet - beforeSet).take(25)
    removed.forEach { line ->
      out.add(PauseStateDiffEntry(section = section, key = "REMOVED", beforeValue = line, afterValue = "<removed>"))
    }
    added.forEach { line ->
      out.add(PauseStateDiffEntry(section = section, key = "ADDED", beforeValue = "<absent>", afterValue = line))
    }
  }

  private fun jsonObjectToMap(obj: JSONObject?): Map<String, String> {
    if (obj == null) return emptyMap()
    val map = LinkedHashMap<String, String>()
    val keys = obj.keys()
    while (keys.hasNext()) {
      val k = keys.next()
      map[k] = obj.optString(k, "")
    }
    return map
  }

  private fun jsonArrayToList(arr: JSONArray?): List<String> {
    if (arr == null) return emptyList()
    val list = ArrayList<String>(arr.length())
    for (i in 0 until arr.length()) {
      val s = arr.optString(i, "")
      if (s.isNotBlank()) list.add(s)
    }
    return list
  }
}
