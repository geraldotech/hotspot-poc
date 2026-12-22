package com.example.dns

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

enum class DnsPreset(
  val wireName: String,
  val label: String,
  val description: String,
  val primaryIpv4: String?,
  val secondaryIpv4: String?,
  val primaryIpv6: String? = null,
  val secondaryIpv6: String? = null,
) {
  SYSTEM(
    wireName = "SYSTEM",
    label = "System Default",
    description = "Use the upstream network or carrier/router DNS without overrides.",
    primaryIpv4 = null,
    secondaryIpv4 = null,
  ),
  GOOGLE(
    wireName = "GOOGLE",
    label = "Google",
    description = "Google Public DNS (anycast IPv4/IPv6 resolvers).",
    primaryIpv4 = "8.8.8.8",
    secondaryIpv4 = "8.8.4.4",
    primaryIpv6 = "2001:4860:4860::8888",
    secondaryIpv6 = "2001:4860:4860::8844",
  ),
  CLOUDFLARE(
    wireName = "CLOUDFLARE",
    label = "Cloudflare",
    description = "Cloudflare 1.1.1.1 fast privacy-first resolver.",
    primaryIpv4 = "1.1.1.1",
    secondaryIpv4 = "1.0.0.1",
    primaryIpv6 = "2606:4700:4700::1111",
    secondaryIpv6 = "2606:4700:4700::1001",
  ),
  QUAD9(
    wireName = "QUAD9",
    label = "Quad9",
    description = "Quad9 malware & phishing threat-blocking DNS.",
    primaryIpv4 = "9.9.9.9",
    secondaryIpv4 = "149.112.112.112",
    primaryIpv6 = "2620:fe::fe",
    secondaryIpv6 = "2620:fe::9",
  ),
  ADGUARD(
    wireName = "ADGUARD",
    label = "AdGuard",
    description = "AdGuard DNS for ad and tracker filtering.",
    primaryIpv4 = "94.140.14.14",
    secondaryIpv4 = "94.140.15.15",
    primaryIpv6 = "2a10:50c0::ad1:ff",
    secondaryIpv6 = "2a10:50c0::ad2:ff",
  ),
  CUSTOM(
    wireName = "CUSTOM",
    label = "Custom",
    description = "Custom IPv4 (and optional IPv6) IP literals.",
    primaryIpv4 = null,
    secondaryIpv4 = null,
  );

  companion object {
    fun fromWire(value: String?): DnsPreset? =
      entries.firstOrNull { it.wireName.equals(value?.trim(), ignoreCase = true) }
  }
}

object DnsIpValidator {
  private val IPV4_REGEX = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
  private val IPV6_CHARS_REGEX = Regex("""^[0-9a-fA-F:]+$""")

  fun isValidIpv4Literal(raw: String?): Boolean {
    val value = raw?.trim().orEmpty()
    val match = IPV4_REGEX.matchEntire(value) ?: return false
    for (i in 1..4) {
      val octetStr = match.groupValues[i]
      if (octetStr.length > 1 && octetStr.startsWith("0")) return false
      val octet = octetStr.toIntOrNull() ?: return false
      if (octet !in 0..255) return false
    }
    return runCatching { InetAddress.getByName(value) is Inet4Address }.getOrDefault(false)
  }

  fun isValidIpv6Literal(raw: String?): Boolean {
    val value = raw?.trim()?.removePrefix("[")?.removeSuffix("]").orEmpty()
    if (value.isEmpty() || !value.contains(':') || !IPV6_CHARS_REGEX.matches(value)) return false
    return runCatching { InetAddress.getByName(value) is Inet6Address }.getOrDefault(false)
  }

  fun normalizeIpLiteral(raw: String?): String? {
    val value = raw?.trim().orEmpty()
    if (value.isEmpty()) return null
    if (isValidIpv4Literal(value)) return value
    if (isValidIpv6Literal(value)) {
      val clean = value.removePrefix("[").removeSuffix("]")
      return runCatching { InetAddress.getByName(clean).hostAddress }.getOrNull()
    }
    return null
  }
}

data class DnsValidationOutcome(
  val valid: Boolean,
  val normalizedSettings: DnsSettings? = null,
  val errorMessage: String? = null,
)

data class DnsSettings(
  val preset: DnsPreset = DnsPreset.SYSTEM,
  val customPrimaryIpv4: String = "",
  val customSecondaryIpv4: String = "",
  val customPrimaryIpv6: String = "",
  val customSecondaryIpv6: String = "",
  val updatedAtMs: Long = 0L,
) {
  fun effectiveIpv4Servers(): List<String> =
    when (preset) {
      DnsPreset.SYSTEM -> emptyList()
      DnsPreset.CUSTOM ->
        listOfNotNull(
          DnsIpValidator.normalizeIpLiteral(customPrimaryIpv4)?.takeIf { DnsIpValidator.isValidIpv4Literal(it) },
          DnsIpValidator.normalizeIpLiteral(customSecondaryIpv4)?.takeIf { DnsIpValidator.isValidIpv4Literal(it) },
        ).distinct()
      else -> listOfNotNull(preset.primaryIpv4, preset.secondaryIpv4)
    }

  fun effectiveIpv6Servers(): List<String> =
    when (preset) {
      DnsPreset.SYSTEM -> emptyList()
      DnsPreset.CUSTOM ->
        listOfNotNull(
          DnsIpValidator.normalizeIpLiteral(customPrimaryIpv6)?.takeIf { DnsIpValidator.isValidIpv6Literal(it) },
          DnsIpValidator.normalizeIpLiteral(customSecondaryIpv6)?.takeIf { DnsIpValidator.isValidIpv6Literal(it) },
        ).distinct()
      else -> listOfNotNull(preset.primaryIpv6, preset.secondaryIpv6)
    }

  fun displaySummary(): String {
    if (preset == DnsPreset.SYSTEM) return "System Default (no override)"
    val servers = effectiveIpv4Servers()
    return if (servers.isEmpty()) {
      "${preset.label} (no servers set)"
    } else {
      "${preset.label} (${servers.joinToString(" / ")})"
    }
  }

  fun validate(): DnsValidationOutcome {
    if (preset != DnsPreset.CUSTOM) {
      return DnsValidationOutcome(valid = true, normalizedSettings = this)
    }
    val p4 = customPrimaryIpv4.trim()
    val s4 = customSecondaryIpv4.trim()
    val p6 = customPrimaryIpv6.trim()
    val s6 = customSecondaryIpv6.trim()
    if (p4.isEmpty()) {
      return DnsValidationOutcome(false, errorMessage = "Primary IPv4 DNS literal is required for Custom preset.")
    }
    if (!DnsIpValidator.isValidIpv4Literal(p4)) {
      return DnsValidationOutcome(false, errorMessage = "Invalid primary IPv4 address '$p4'. Hostnames and ports are not allowed.")
    }
    if (s4.isNotEmpty() && !DnsIpValidator.isValidIpv4Literal(s4)) {
      return DnsValidationOutcome(false, errorMessage = "Invalid secondary IPv4 address '$s4'.")
    }
    if (p6.isNotEmpty() && !DnsIpValidator.isValidIpv6Literal(p6)) {
      return DnsValidationOutcome(false, errorMessage = "Invalid primary IPv6 address '$p6'.")
    }
    if (s6.isNotEmpty() && !DnsIpValidator.isValidIpv6Literal(s6)) {
      return DnsValidationOutcome(false, errorMessage = "Invalid secondary IPv6 address '$s6'.")
    }
    val normalized =
      copy(
        customPrimaryIpv4 = p4,
        customSecondaryIpv4 = if (s4 == p4) "" else s4,
        customPrimaryIpv6 = DnsIpValidator.normalizeIpLiteral(p6).orEmpty(),
        customSecondaryIpv6 = DnsIpValidator.normalizeIpLiteral(s6).orEmpty(),
      )
    return DnsValidationOutcome(valid = true, normalizedSettings = normalized)
  }
}

enum class DnsTestTarget(val wireName: String, val label: String) {
  HOST_RESOLVER("HOST_RESOLVER", "Host Device Resolver"),
  HOTSPOT_CLIENT_DNS("HOTSPOT_CLIENT_DNS", "Hotspot Client DNS Verification"),
}

data class DnsTestResult(
  val ok: Boolean,
  val target: DnsTestTarget,
  val targetLabel: String,
  val testedServers: List<String>,
  val hostname: String,
  val resolvedAddresses: List<String> = emptyList(),
  val latencyMs: Long = 0L,
  val scopeNote: String,
  val errorMessage: String? = null,
  val checkedAtMs: Long = System.currentTimeMillis(),
)

enum class DomainEnforcementMode(val wireName: String, val label: String) {
  AUTO("AUTO", "Auto (Least Invasive Verified)"),
  SAMSUNG_NATIVE_DNS("SAMSUNG_NATIVE_DNS", "Samsung Native"),
  TEST_TUN_SHIZZY_PORT("TEST_TUN_SHIZZY_PORT", "Test Network TUN (Experimental)"),
  CONFIG_ONLY("CONFIG_ONLY", "Config Only (Not Enforced)"),
  ;

  companion object {
    fun fromWire(value: String?): DomainEnforcementMode? =
      entries.firstOrNull { it.wireName.equals(value?.trim(), ignoreCase = true) }
  }
}

enum class DomainEnforcementState(val wireName: String, val label: String) {
  SAVED("SAVED", "Saved"),
  APPLIED_TO_HOTSPOT("APPLIED_TO_HOTSPOT", "Applied to hotspot"),
  VERIFIED_FROM_CLIENT("VERIFIED_FROM_CLIENT", "Verified from client"),
  UNSUPPORTED("UNSUPPORTED", "Unsupported"),
  DEGRADED("DEGRADED", "Degraded"),
  NOT_ENFORCED("NOT_ENFORCED", "Not enforced"),
}

data class DomainCapabilityProbeResult(
  val probedAtMs: Long = 0L,
  val executionUid: Int = android.os.Process.myUid(),
  val semWifiDnsMethods: List<String> = emptyList(),
  val tetherResolverMethods: List<String> = emptyList(),
  val samsungNativeDnsSupported: Boolean = false,
  val testNetworkSupported: Boolean = false,
  val setPreferTestNetworksSupported: Boolean = false,
  val startStopTetheringSupported: Boolean = false,
  val pauseReadbackAvailableInTestMode: Boolean = false,
  val canReceiveTetheredQueries: Boolean = false,
  val canReplyToClients: Boolean = false,
  val canForwardAllowedQueries: Boolean = false,
  val canAttributeClients: Boolean = false,
  val canSafelyTearDown: Boolean = false,
  val missingPrerequisite: String? = null,
  val checkedLocation: String? = null,
  val upstreamMode: String = "UNKNOWN",
  val upstreamInterfaces: List<String> = emptyList(),
  val downstreamInterface: String? = null,
  val tailscaleActive: Boolean = false,
  val tailscaleInterfaces: List<String> = emptyList(),
  val recommendedBackend: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY,
  val summary: String = "Read-only capability probe not executed yet.",
  val notes: List<String> = emptyList(),
)

data class DomainEnforcementStatus(
  val configuredMode: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY,
  val effectiveBackend: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY,
  val state: DomainEnforcementState = DomainEnforcementState.NOT_ENFORCED,
  val active: Boolean = false,
  val partialCoverage: Boolean = false,
  val tailscaleConflictDetected: Boolean = false,
  val rollbackPending: Boolean = false,
  val appliedGenerationId: Long? = null,
  val backendSessionId: String? = null,
  val reasonCode: String = "CONFIG_ONLY_DEFAULT",
  val summary: String = "Configured — not enforced. No packet-capture backend active.",
  val limitations: List<String> =
    listOf(
      "Plaintext UDP/53 & TCP/53 filtering only applies when an active enforcement backend intercepts hotspot packets.",
      "DoH (DNS-over-HTTPS), DoT (DNS-over-TLS), ECH, direct IP access, and client-side VPNs bypass DNS/SNI inspection.",
    ),
  val testedClientLabel: String? = null,
  val lastCheckedAtMs: Long? = null,
  val inspectedPackets: Long = 0L,
  val blockedPackets: Long = 0L,
  val skippedPackets: Long = 0L,
  val lastReasonCode: String = "NONE",
) {
  val effectiveBackendLabel: String
    get() =
      when (effectiveBackend) {
        DomainEnforcementMode.SAMSUNG_NATIVE_DNS -> "Samsung Native"
        DomainEnforcementMode.TEST_TUN_SHIZZY_PORT -> "Test Network TUN"
        DomainEnforcementMode.CONFIG_ONLY,
        DomainEnforcementMode.AUTO -> "Config Only"
      }
}

data class DnsDomainUiState(
  val dnsSettings: DnsSettings = DnsSettings(),
  val globalBlockingEnabled: Boolean = false,
  val rules: List<DomainRule> = emptyList(),
  val ruleGenerationId: Long = 0L,
  val enforcementMode: DomainEnforcementMode = DomainEnforcementMode.CONFIG_ONLY,
  val testTunOptInConfirmed: Boolean = false,
  val eventLoggingOptIn: Boolean = false,
  val capabilityProbe: DomainCapabilityProbeResult = DomainCapabilityProbeResult(),
  val enforcementStatus: DomainEnforcementStatus = DomainEnforcementStatus(),
  val lastDnsTest: DnsTestResult? = null,
  val recentEvents: List<DomainAuditEvent> = emptyList(),
  val pendingTestTunStartConfirm: Boolean = false,
  val lastValidationError: String? = null,
)
