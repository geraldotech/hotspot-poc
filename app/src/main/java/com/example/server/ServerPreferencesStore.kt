package com.example.server

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.DefaultPolicySettings
import com.example.model.LimitEnforcementMode
import com.example.model.RestBindMode
import java.net.URI
import java.util.Locale
import kotlinx.coroutines.flow.first

private val Context.serverPrefsDataStore: DataStore<Preferences> by preferencesDataStore(
  name = "hotspot_server_settings"
)

data class StoredServerConfig(
  val port: Int = 5050,
  val bindMode: RestBindMode = RestBindMode.HOTSPOT_ONLY,
  val selectedInterfaceName: String? = null,
  val selectedInterfaceAddresses: List<String> = emptyList(),
  val customBindIp: String? = null,
  val allowedCorsOrigins: List<String> = emptyList(),
)

data class ParsedCorsOrigins(
  val validOrigins: List<String>,
  val rejectedEntries: List<String>,
)

/**
 * Strict validator for optional CORS allowed origins.
 * Wildcard (`*`) and `null` origins are always rejected; CORS remains disabled when empty.
 */
object CorsOriginValidator {

  fun normalizeOrigin(raw: String?): String? {
    val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    if (trimmed.contains('*') || trimmed.equals("null", ignoreCase = true)) return null
    if (trimmed.contains('\r') || trimmed.contains('\n')) return null
    val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
    val scheme = uri.scheme?.lowercase(Locale.US) ?: return null
    if (scheme != "http" && scheme != "https") return null
    val host = uri.host?.lowercase(Locale.US)?.takeIf { it.isNotBlank() } ?: return null
    if (!uri.userInfo.isNullOrBlank()) return null
    if (!uri.rawQuery.isNullOrBlank() || !uri.rawFragment.isNullOrBlank()) return null
    val path = uri.rawPath.orEmpty()
    if (path.isNotEmpty() && path != "/") return null
    val port = uri.port
    if (port != -1 && port !in 1..65535) return null
    return if (port == -1) "$scheme://$host" else "$scheme://$host:$port"
  }

  fun parseAndValidateList(rawInput: String): ParsedCorsOrigins {
    val valid = LinkedHashSet<String>()
    val rejected = mutableListOf<String>()
    rawInput
      .split(',', '\n', ';')
      .map { it.trim() }
      .filter { it.isNotEmpty() }
      .forEach { entry ->
        val normalized = normalizeOrigin(entry)
        if (normalized != null) valid.add(normalized) else rejected.add(entry)
      }
    return ParsedCorsOrigins(validOrigins = valid.toList(), rejectedEntries = rejected)
  }
}

class ServerPreferencesStore(private val context: Context) {

  private val keyPort = intPreferencesKey("rest_server_port")
  private val keyBindMode = stringPreferencesKey("rest_bind_mode")
  private val keySelectedIface = stringPreferencesKey("rest_selected_iface")
  private val keySelectedIfaceAddrs = stringPreferencesKey("rest_selected_iface_addrs")
  private val keyCustomBindIp = stringPreferencesKey("rest_custom_bind_ip")
  private val keyAllowedCorsOrigins = stringPreferencesKey("rest_allowed_cors_origins")
  private val keyDefaultQuotaMb = longPreferencesKey("default_quota_mb")
  private val keyDefaultTimeMin = intPreferencesKey("default_time_min")
  private val keyLimitEnforcementMode = stringPreferencesKey("limit_enforcement_mode")

  suspend fun getServerConfig(): StoredServerConfig {
    val prefs = context.serverPrefsDataStore.data.first()
    val port = (prefs[keyPort] ?: 5050).coerceIn(1024, 65535)
    val bindMode = parseBindModeOrMigrate(prefs[keyBindMode])
    val iface = prefs[keySelectedIface]?.takeIf { it.isNotBlank() }
    val selectedAddrs =
      prefs[keySelectedIfaceAddrs]
        .orEmpty()
        .split(',', '\n', ';')
        .map { it.trim() }
        .filter { LocalNetworkResolver.isValidIpv4Literal(it) && it != "0.0.0.0" }
        .distinct()
    val customIp = prefs[keyCustomBindIp]?.takeIf { it.isNotBlank() }
    val rawOrigins = prefs[keyAllowedCorsOrigins].orEmpty()
    val allowedOrigins = CorsOriginValidator.parseAndValidateList(rawOrigins).validOrigins
    return StoredServerConfig(
      port = port,
      bindMode = bindMode,
      selectedInterfaceName = iface,
      selectedInterfaceAddresses = selectedAddrs,
      customBindIp = customIp,
      allowedCorsOrigins = allowedOrigins,
    )
  }

  companion object {
    internal fun parseBindModeOrMigrate(bindModeName: String?): RestBindMode =
      when (bindModeName) {
        null, "" -> RestBindMode.HOTSPOT_ONLY
        "SPECIFIC_INTERFACE" -> RestBindMode.CUSTOM_ADDRESS
        else -> RestBindMode.entries.firstOrNull { it.name == bindModeName } ?: RestBindMode.HOTSPOT_ONLY
      }
  }

  suspend fun saveServerConfig(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>? = null,
    customBindIp: String? = null,
    selectedInterfaceAddresses: List<String>? = null,
  ) {
    context.serverPrefsDataStore.edit { prefs ->
      prefs[keyPort] = port.coerceIn(1024, 65535)
      prefs[keyBindMode] = bindMode.name
      if (selectedInterfaceName.isNullOrBlank()) {
        prefs.remove(keySelectedIface)
      } else {
        prefs[keySelectedIface] = selectedInterfaceName.trim()
      }
      if (selectedInterfaceAddresses != null) {
        val cleanAddrs =
          selectedInterfaceAddresses
            .map { it.trim() }
            .filter { LocalNetworkResolver.isValidIpv4Literal(it) && it != "0.0.0.0" }
            .distinct()
        if (cleanAddrs.isEmpty()) {
          prefs.remove(keySelectedIfaceAddrs)
        } else {
          prefs[keySelectedIfaceAddrs] = cleanAddrs.joinToString("\n")
        }
      }
      if (customBindIp.isNullOrBlank()) {
        prefs.remove(keyCustomBindIp)
      } else {
        prefs[keyCustomBindIp] = customBindIp.trim()
      }
      if (allowedCorsOrigins != null) {
        val cleanOrigins = allowedCorsOrigins.mapNotNull(CorsOriginValidator::normalizeOrigin).distinct()
        if (cleanOrigins.isEmpty()) {
          prefs.remove(keyAllowedCorsOrigins)
        } else {
          prefs[keyAllowedCorsOrigins] = cleanOrigins.joinToString("\n")
        }
      }
    }
  }

  suspend fun getDefaultPolicySettings(): DefaultPolicySettings {
    val prefs = context.serverPrefsDataStore.data.first()
    val q = prefs[keyDefaultQuotaMb]?.takeIf { it > 0L }
    val t = prefs[keyDefaultTimeMin]?.takeIf { it > 0 }
    return DefaultPolicySettings(defaultQuotaMb = q, defaultTimeMinutes = t)
  }

  suspend fun saveDefaultPolicySettings(quotaMb: Long?, timeMinutes: Int?) {
    context.serverPrefsDataStore.edit { prefs ->
      if (quotaMb != null && quotaMb > 0L) prefs[keyDefaultQuotaMb] = quotaMb else prefs.remove(keyDefaultQuotaMb)
      if (timeMinutes != null && timeMinutes > 0) prefs[keyDefaultTimeMin] = timeMinutes else prefs.remove(keyDefaultTimeMin)
    }
  }

  suspend fun getLimitEnforcementMode(): LimitEnforcementMode {
    val prefs = context.serverPrefsDataStore.data.first()
    val raw = prefs[keyLimitEnforcementMode]
    return LimitEnforcementMode.entries.firstOrNull { it.name == raw || it.wireName == raw }
      ?: LimitEnforcementMode.AUTO
  }

  suspend fun saveLimitEnforcementMode(mode: LimitEnforcementMode) {
    context.serverPrefsDataStore.edit { prefs ->
      prefs[keyLimitEnforcementMode] = mode.name
    }
  }
}
