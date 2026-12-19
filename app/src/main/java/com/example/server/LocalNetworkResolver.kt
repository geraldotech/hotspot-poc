package com.example.server

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.example.model.DetectedNetworkInterface
import com.example.model.ListenerBindOutcome
import com.example.model.RestBindMode
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Locale

data class NetworkDiscoverySnapshot(
  val interfaces: List<DetectedNetworkInterface>,
  val vpnTransportDetected: Boolean = false,
)

data class BindTarget(
  val interfaceName: String,
  val ipAddress: String,
  val inetAddress: InetAddress,
)

data class BindResolution(
  val ok: Boolean,
  val interfaceName: String? = null,
  val ipAddress: String? = null,
  val inetAddress: InetAddress? = null,
  val targets: List<BindTarget> = emptyList(),
  val resolutionErrors: List<String> = emptyList(),
  val hotspotIp: String? = null,
  val hotspotInterfaceName: String? = null,
  val tailscaleIp: String? = null,
  val tailscaleInterfaceName: String? = null,
  val vpnTransportDetected: Boolean = false,
  val availableInterfaces: List<DetectedNetworkInterface> = emptyList(),
  val error: String? = null,
)

data class AccessEndpointsSummary(
  val primaryBaseUrl: String?,
  val localhostUrl: String?,
  val hotspotUrl: String?,
  val tailscaleUrl: String?,
  val tailscaleIp: String?,
  val tailscaleInterfaceName: String?,
  val tailscaleActiveWithoutKernelIp: Boolean,
  val tailscaleStatusNote: String,
  val activeListeners: List<String>,
)

/**
 * Discovers active local IPv4 network interfaces (including Hotspot, Loopback, LAN, and Tailscale/VPN
 * overlay interfaces when present) and resolves explicit IPv4 bind targets.
 *
 * Security & accuracy invariants:
 * - Never invents a static gateway or Tailscale IP; reads OS-assigned IPv4 addresses only.
 * - Excludes carrier cellular interfaces (`rmnet*`, `ccmni*`, `pdp*`, `wwan*`, `ppp*`) from
 *   Hotspot/Selected/Custom selection; `ALL_IPV4_INTERFACES` (`0.0.0.0`) requires explicit user selection
 *   and carries an explicit security warning.
 * - Never binds IPv6 wildcard (`::`).
 */
object LocalNetworkResolver {

  private val HOTSPOT_IFACE_PREFIXES = listOf("swlan", "ap", "softap", "wlan1")
  private val CELLULAR_OR_WAN_PREFIXES = listOf("rmnet", "ccmni", "pdp", "wwan", "v4-rmnet", "ppp")
  private val VPN_TUNNEL_PREFIXES = listOf("tun", "tailscale", "utun", "wg")

  fun discoverNetworkSnapshot(context: Context? = null): NetworkDiscoverySnapshot {
    val result = mutableListOf<DetectedNetworkInterface>()
    val seenPairs = HashSet<String>()

    val ifaces = runCatching { NetworkInterface.getNetworkInterfaces()?.toList().orEmpty() }.getOrDefault(emptyList())
    for (iface in ifaces) {
      val up = runCatching { iface.isUp }.getOrDefault(false)
      if (!up) continue
      val name = iface.name.orEmpty()
      val addrs = runCatching { iface.inetAddresses?.toList().orEmpty() }.getOrDefault(emptyList())
      for (addr in addrs) {
        if (addr !is Inet4Address) continue
        val ip = addr.hostAddress ?: continue
        val key = "$name|$ip"
        if (seenPairs.add(key)) {
          result.add(classifyInterface(name, ip, addr.isLoopbackAddress))
        }
      }
    }

    var vpnDetected = result.any { it.category == "TAILSCALE_VPN" || it.category == "VPN_TUNNEL" }

    if (context != null) {
      runCatching {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        @Suppress("DEPRECATION")
        val networks = cm?.allNetworks.orEmpty()
        for (net in networks) {
          val caps = cm?.getNetworkCapabilities(net) ?: continue
          if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
          vpnDetected = true
          val lp = cm.getLinkProperties(net) ?: continue
          val vpnIface = lp.interfaceName?.takeIf { it.isNotBlank() } ?: "tun_vpn"
          for (linkAddr in lp.linkAddresses) {
            val addr = linkAddr.address
            if (addr !is Inet4Address) continue
            val ip = addr.hostAddress ?: continue
            val key = "$vpnIface|$ip"
            if (seenPairs.add(key)) {
              result.add(classifyInterface(vpnIface, ip, addr.isLoopbackAddress, isVpnTransport = true))
            }
          }
        }
      }
    }

    val sorted =
      result.sortedWith(
        compareBy<DetectedNetworkInterface>(
          { categorySortOrder(it.category) },
          { it.name },
          { it.ipv4Address },
        )
      )
    return NetworkDiscoverySnapshot(interfaces = sorted, vpnTransportDetected = vpnDetected)
  }

  fun discoverLocalInterfaces(context: Context? = null): List<DetectedNetworkInterface> =
    discoverNetworkSnapshot(context).interfaces

  fun classifyInterface(
    name: String,
    ipv4Address: String,
    isLoopbackFlag: Boolean = ipv4Address == "127.0.0.1",
    isVpnTransport: Boolean = false,
  ): DetectedNetworkInterface {
    val lower = name.lowercase(Locale.US)
    val isCellular = CELLULAR_OR_WAN_PREFIXES.any { lower.startsWith(it) }
    val isVpnIface = isVpnTransport || VPN_TUNNEL_PREFIXES.any { lower.startsWith(it) }
    val isRfc1918 = isRfc1918Ipv4(ipv4Address)
    val isTailscaleRange = isCgnatTailscaleIpv4(ipv4Address)
    val isLoopback = isLoopbackFlag || lower == "lo" || ipv4Address.startsWith("127.")

    return when {
      isCellular ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "CELLULAR_WAN_EXCLUDED",
          isEligible = false,
          note = "Carrier cellular/WAN interface (excluded from Hotspot/Selected/Custom bind)",
        )
      isLoopback ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "LOOPBACK",
          isEligible = true,
          note = "On-device loopback only",
        )
      isVpnIface && isTailscaleRange ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "TAILSCALE_VPN",
          isEligible = true,
          note = "Tailscale / CGNAT VPN overlay interface (100.64.0.0/10)",
        )
      isVpnIface && isRfc1918 ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "VPN_TUNNEL",
          isEligible = true,
          note = "VPN tunnel interface (RFC1918)",
        )
      !isRfc1918 ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "PUBLIC_OR_LINKLOCAL_EXCLUDED",
          isEligible = false,
          note = "Non-RFC1918 address (excluded from Hotspot/Selected/Custom bind)",
        )
      HOTSPOT_IFACE_PREFIXES.any { lower.startsWith(it) } ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "HOTSPOT_DOWNSTREAM",
          isEligible = true,
          note = "Samsung Hotspot downstream interface",
        )
      lower.startsWith("wlan") ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "WIFI_LOCAL",
          isEligible = true,
          note = "Local Wi-Fi LAN interface",
        )
      lower.startsWith("rndis") || lower.startsWith("usb") ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "USB_TETHER",
          isEligible = true,
          note = "USB tethering LAN interface",
        )
      else ->
        DetectedNetworkInterface(
          name = name,
          ipv4Address = ipv4Address,
          category = "PRIVATE_LAN",
          isEligible = true,
          note = "Private RFC1918 interface",
        )
    }
  }

  fun resolveBindTarget(
    bindMode: RestBindMode,
    selectedInterfaceName: String? = null,
    customBindIp: String? = null,
    discovered: List<DetectedNetworkInterface> = discoverLocalInterfaces(),
    vpnTransportDetected: Boolean = discovered.any { it.category == "TAILSCALE_VPN" || it.category == "VPN_TUNNEL" },
    selectedInterfaceAddresses: List<String> = emptyList(),
  ): BindResolution {
    val hotspotIface = discovered.firstOrNull { it.category == "HOTSPOT_DOWNSTREAM" && it.isEligible }
    val tailscaleIface = discovered.firstOrNull { it.category == "TAILSCALE_VPN" && it.isEligible }
    val eligible = discovered.filter { it.isEligible }

    fun singleResolution(iface: String, ip: String, inet: InetAddress?): BindResolution =
      if (inet == null) {
        BindResolution(
          ok = false,
          hotspotIp = hotspotIface?.ipv4Address,
          hotspotInterfaceName = hotspotIface?.name,
          tailscaleIp = tailscaleIface?.ipv4Address,
          tailscaleInterfaceName = tailscaleIface?.name,
          vpnTransportDetected = vpnTransportDetected,
          availableInterfaces = discovered,
          error = "Failed to resolve $ip",
        )
      } else {
        val target = BindTarget(interfaceName = iface, ipAddress = ip, inetAddress = inet)
        BindResolution(
          ok = true,
          interfaceName = iface,
          ipAddress = ip,
          inetAddress = inet,
          targets = listOf(target),
          hotspotIp = hotspotIface?.ipv4Address,
          hotspotInterfaceName = hotspotIface?.name,
          tailscaleIp = tailscaleIface?.ipv4Address,
          tailscaleInterfaceName = tailscaleIface?.name,
          vpnTransportDetected = vpnTransportDetected,
          availableInterfaces = discovered,
        )
      }

    return when (bindMode) {
      RestBindMode.LOCALHOST_ONLY -> {
        val lo = eligible.firstOrNull { it.category == "LOOPBACK" }
        val ip = lo?.ipv4Address ?: "127.0.0.1"
        val inet = runCatching { InetAddress.getByName(ip) }.getOrNull()
        singleResolution(lo?.name ?: "lo", ip, inet)
      }

      RestBindMode.HOTSPOT_ONLY -> {
        if (hotspotIface == null) {
          BindResolution(
            ok = false,
            hotspotIp = null,
            hotspotInterfaceName = null,
            tailscaleIp = tailscaleIface?.ipv4Address,
            tailscaleInterfaceName = tailscaleIface?.name,
            vpnTransportDetected = vpnTransportDetected,
            availableInterfaces = discovered,
            error = "Hotspot downstream interface (e.g. swlan0) has no active IPv4 address. Turn on Mobile Hotspot or choose Localhost / Selected Interfaces / All IPv4 / Custom Address.",
          )
        } else {
          val inet = runCatching { InetAddress.getByName(hotspotIface.ipv4Address) }.getOrNull()
          singleResolution(hotspotIface.name, hotspotIface.ipv4Address, inet)
        }
      }

      RestBindMode.SELECTED_INTERFACES -> {
        val requestedIps = selectedInterfaceAddresses.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (requestedIps.isEmpty()) {
          return BindResolution(
            ok = false,
            hotspotIp = hotspotIface?.ipv4Address,
            hotspotInterfaceName = hotspotIface?.name,
            tailscaleIp = tailscaleIface?.ipv4Address,
            tailscaleInterfaceName = tailscaleIface?.name,
            vpnTransportDetected = vpnTransportDetected,
            availableInterfaces = discovered,
            error = "Select at least one eligible IPv4 interface to bind.",
          )
        }
        val resolvedTargets = mutableListOf<BindTarget>()
        val errors = mutableListOf<String>()
        for (ip in requestedIps) {
          if (!isValidIpv4Literal(ip)) {
            errors.add("Invalid IPv4 address '$ip'.")
            continue
          }
          if (ip == "0.0.0.0") {
            errors.add("0.0.0.0 cannot be added to Selected Interfaces; use All IPv4 Interfaces mode instead.")
            continue
          }
          val excluded = discovered.firstOrNull { it.ipv4Address == ip && !it.isEligible }
          if (excluded != null) {
            errors.add("Excluded interface ${excluded.name} ($ip): ${excluded.note}.")
            continue
          }
          val matched = eligible.firstOrNull { it.ipv4Address == ip }
          if (matched == null) {
            errors.add("Interface for $ip is not currently active or eligible.")
            continue
          }
          val inet = runCatching { InetAddress.getByName(matched.ipv4Address) }.getOrNull()
          if (inet == null) {
            errors.add("Failed to resolve InetAddress for ${matched.name} (${matched.ipv4Address}).")
            continue
          }
          resolvedTargets.add(BindTarget(matched.name, matched.ipv4Address, inet))
        }
        if (resolvedTargets.isEmpty()) {
          BindResolution(
            ok = false,
            targets = emptyList(),
            resolutionErrors = errors,
            hotspotIp = hotspotIface?.ipv4Address,
            hotspotInterfaceName = hotspotIface?.name,
            tailscaleIp = tailscaleIface?.ipv4Address,
            tailscaleInterfaceName = tailscaleIface?.name,
            vpnTransportDetected = vpnTransportDetected,
            availableInterfaces = discovered,
            error = errors.firstOrNull() ?: "No selected interfaces could be resolved.",
          )
        } else {
          val primary = resolvedTargets.first()
          BindResolution(
            ok = true,
            interfaceName = primary.interfaceName,
            ipAddress = primary.ipAddress,
            inetAddress = primary.inetAddress,
            targets = resolvedTargets,
            resolutionErrors = errors,
            hotspotIp = hotspotIface?.ipv4Address,
            hotspotInterfaceName = hotspotIface?.name,
            tailscaleIp = tailscaleIface?.ipv4Address,
            tailscaleInterfaceName = tailscaleIface?.name,
            vpnTransportDetected = vpnTransportDetected,
            availableInterfaces = discovered,
            error = errors.takeIf { it.isNotEmpty() }?.joinToString("; "),
          )
        }
      }

      RestBindMode.ALL_IPV4_INTERFACES -> {
        val wildcardInet = runCatching { InetAddress.getByAddress(byteArrayOf(0, 0, 0, 0)) }.getOrNull()
        singleResolution("all_ipv4", "0.0.0.0", wildcardInet)
      }

      RestBindMode.CUSTOM_ADDRESS -> {
        val trimmedCustomIp = customBindIp?.trim()?.takeIf { it.isNotEmpty() }
        if (trimmedCustomIp != null) {
          if (!isValidIpv4Literal(trimmedCustomIp)) {
            return BindResolution(
              ok = false,
              hotspotIp = hotspotIface?.ipv4Address,
              hotspotInterfaceName = hotspotIface?.name,
              tailscaleIp = tailscaleIface?.ipv4Address,
              tailscaleInterfaceName = tailscaleIface?.name,
              vpnTransportDetected = vpnTransportDetected,
              availableInterfaces = discovered,
              error = "Invalid custom IPv4 address '$trimmedCustomIp'. Enter a dotted IPv4 address such as 192.168.131.16 or 127.0.0.1.",
            )
          }
          if (trimmedCustomIp == "0.0.0.0") {
            return BindResolution(
              ok = false,
              hotspotIp = hotspotIface?.ipv4Address,
              hotspotInterfaceName = hotspotIface?.name,
              tailscaleIp = tailscaleIface?.ipv4Address,
              tailscaleInterfaceName = tailscaleIface?.name,
              vpnTransportDetected = vpnTransportDetected,
              availableInterfaces = discovered,
              error = "Use the explicit 'All IPv4 Interfaces (0.0.0.0)' mode instead of entering 0.0.0.0 as a custom address.",
            )
          }
          val matchingExcluded = discovered.firstOrNull { it.ipv4Address == trimmedCustomIp && !it.isEligible }
          if (matchingExcluded != null) {
            return BindResolution(
              ok = false,
              hotspotIp = hotspotIface?.ipv4Address,
              hotspotInterfaceName = hotspotIface?.name,
              tailscaleIp = tailscaleIface?.ipv4Address,
              tailscaleInterfaceName = tailscaleIface?.name,
              vpnTransportDetected = vpnTransportDetected,
              availableInterfaces = discovered,
              error = "Address $trimmedCustomIp belongs to excluded interface ${matchingExcluded.name} (${matchingExcluded.note}).",
            )
          }
          if (!isAllowedCustomBindIpv4(trimmedCustomIp)) {
            return BindResolution(
              ok = false,
              hotspotIp = hotspotIface?.ipv4Address,
              hotspotInterfaceName = hotspotIface?.name,
              tailscaleIp = tailscaleIface?.ipv4Address,
              tailscaleInterfaceName = tailscaleIface?.name,
              vpnTransportDetected = vpnTransportDetected,
              availableInterfaces = discovered,
              error = "Custom address $trimmedCustomIp must be loopback (127.0.0.1), private RFC1918 LAN, or Tailscale CGNAT (100.64.0.0/10).",
            )
          }
          val matchedEligible = eligible.firstOrNull { it.ipv4Address == trimmedCustomIp }
          val inet = runCatching { InetAddress.getByName(trimmedCustomIp) }.getOrNull()
          singleResolution(matchedEligible?.name ?: "custom_ipv4", trimmedCustomIp, inet)
        } else {
          val chosen =
            if (!selectedInterfaceName.isNullOrBlank()) {
              eligible.firstOrNull { it.name.equals(selectedInterfaceName, ignoreCase = true) }
            } else {
              hotspotIface ?: tailscaleIface ?: eligible.firstOrNull { it.category != "LOOPBACK" } ?: eligible.firstOrNull()
            }
          if (chosen == null) {
            val rejected =
              discovered.firstOrNull { it.name.equals(selectedInterfaceName, ignoreCase = true) && !it.isEligible }
            BindResolution(
              ok = false,
              hotspotIp = hotspotIface?.ipv4Address,
              hotspotInterfaceName = hotspotIface?.name,
              tailscaleIp = tailscaleIface?.ipv4Address,
              tailscaleInterfaceName = tailscaleIface?.name,
              vpnTransportDetected = vpnTransportDetected,
              availableInterfaces = discovered,
              error =
                if (rejected != null) {
                  "Interface ${rejected.name} (${rejected.ipv4Address}) is not eligible: ${rejected.note}."
                } else {
                  "Specify a valid local IPv4 address or tap an eligible interface."
                },
            )
          } else {
            val inet = runCatching { InetAddress.getByName(chosen.ipv4Address) }.getOrNull()
            singleResolution(chosen.name, chosen.ipv4Address, inet)
          }
        }
      }
    }
  }

  fun computeAccessSummary(
    isRunning: Boolean,
    port: Int,
    bindMode: RestBindMode,
    boundIp: String?,
    boundInterface: String?,
    discovered: List<DetectedNetworkInterface>,
    vpnTransportDetected: Boolean,
    boundTargets: List<ListenerBindOutcome> = emptyList(),
  ): AccessEndpointsSummary {
    val hotspot = discovered.firstOrNull { it.category == "HOTSPOT_DOWNSTREAM" && it.isEligible }
    val tailscale = discovered.firstOrNull { it.category == "TAILSCALE_VPN" && it.isEligible }
    val tailscaleIp = tailscale?.ipv4Address
    val tailscaleIface = tailscale?.name
    val activeWithoutKernelIp = vpnTransportDetected && tailscaleIp == null

    val activeOutcomes = boundTargets.filter { it.bound }
    val effectiveBoundIps =
      if (activeOutcomes.isNotEmpty()) activeOutcomes.map { it.ipv4Address }.toSet()
      else listOfNotNull(boundIp?.takeIf { it.isNotBlank() }).toSet()

    if (!isRunning || effectiveBoundIps.isEmpty()) {
      val note =
        when {
          tailscaleIp != null ->
            "Tailscale IP $tailscaleIp ($tailscaleIface) detected. Start server in Selected Interfaces, All IPv4 (0.0.0.0), or Custom Address to accept Tailscale traffic."
          activeWithoutKernelIp ->
            "VPN transport active without a visible 100.64.0.0/10 kernel IPv4 address (Tailscale may use userspace netstack). Use 0.0.0.0 to accept local/loopback forwarding, then verify from a peer."
          else ->
            "No active Tailscale/VPN interface detected on this device."
        }
      return AccessEndpointsSummary(
        primaryBaseUrl = null,
        localhostUrl = null,
        hotspotUrl = null,
        tailscaleUrl = null,
        tailscaleIp = tailscaleIp,
        tailscaleInterfaceName = tailscaleIface,
        tailscaleActiveWithoutKernelIp = activeWithoutKernelIp,
        tailscaleStatusNote = note,
        activeListeners = emptyList(),
      )
    }

    val isWildcard = "0.0.0.0" in effectiveBoundIps
    val localhostUrl =
      if (isWildcard || effectiveBoundIps.any { it == "127.0.0.1" || it.startsWith("127.") }) {
        "http://127.0.0.1:$port/"
      } else null

    val hotspotUrl =
      if (hotspot != null && (isWildcard || hotspot.ipv4Address in effectiveBoundIps)) {
        "http://${hotspot.ipv4Address}:$port/"
      } else null

    val tailscaleUrl =
      if (tailscaleIp != null && (isWildcard || tailscaleIp in effectiveBoundIps)) {
        "http://$tailscaleIp:$port/"
      } else null

    val primaryBase =
      when {
        isWildcard ->
          hotspot?.ipv4Address?.let { "http://$it:$port" }
            ?: tailscaleIp?.let { "http://$it:$port" }
            ?: "http://127.0.0.1:$port"
        hotspotUrl != null -> hotspotUrl.removeSuffix("/")
        tailscaleUrl != null -> tailscaleUrl.removeSuffix("/")
        localhostUrl != null -> localhostUrl.removeSuffix("/")
        else -> "http://${effectiveBoundIps.first()}:$port"
      }

    val listeners =
      if (activeOutcomes.isNotEmpty()) {
        activeOutcomes.map { outcome ->
          if (outcome.ipv4Address == "0.0.0.0") {
            "IPv4 0.0.0.0:${outcome.port} (AF_INET wildcard · IPv6 disabled)"
          } else {
            "IPv4 ${outcome.ipv4Address}:${outcome.port} (${outcome.interfaceName} · IPv6 disabled)"
          }
        }
      } else if (isWildcard) {
        listOf("IPv4 0.0.0.0:$port (AF_INET wildcard · IPv6 disabled)")
      } else {
        listOf("IPv4 ${boundIp!!}:$port (${boundInterface ?: bindMode.name} · IPv6 disabled)")
      }

    val boundDesc = effectiveBoundIps.joinToString(", ")
    val tsNote =
      when {
        tailscaleUrl != null ->
          "Tailscale $tailscaleIp ($tailscaleIface) is covered by $boundDesc:$port. Actual peer reachability still requires active Tailscale VPN routing & ACLs (verify from another peer)."
        activeWithoutKernelIp && isWildcard ->
          "Android VPN transport detected without a 100.64.0.0/10 kernel interface (possible Tailscale userspace forwarding). 0.0.0.0:$port accepts 127.0.0.1 forwarding, but peer reachability is UNVERIFIED until tested from a peer."
        tailscaleIp != null ->
          "Tailscale $tailscaleIp detected, but server is bound strictly to $boundDesc:$port ($bindMode). Switch to Selected Interfaces, All IPv4 (0.0.0.0), or Custom Address ($tailscaleIp) and Restart."
        activeWithoutKernelIp ->
          "VPN transport active, but server is bound strictly to $boundDesc:$port ($bindMode). Switch to All IPv4 Interfaces (0.0.0.0) and Restart to allow 127.0.0.1/VPN paths."
        else ->
          "No active Tailscale/VPN interface detected on kernel or ConnectivityManager."
      }

    return AccessEndpointsSummary(
      primaryBaseUrl = primaryBase,
      localhostUrl = localhostUrl,
      hotspotUrl = hotspotUrl,
      tailscaleUrl = tailscaleUrl,
      tailscaleIp = tailscaleIp,
      tailscaleInterfaceName = tailscaleIface,
      tailscaleActiveWithoutKernelIp = activeWithoutKernelIp,
      tailscaleStatusNote = tsNote,
      activeListeners = listeners,
    )
  }

  fun isValidIpv4Literal(ip: String): Boolean {
    val trimmed = ip.trim()
    val parts = trimmed.split('.')
    if (parts.size != 4) return false
    return parts.all { part ->
      part.isNotEmpty() && part.all { it.isDigit() } && (part.length == 1 || !part.startsWith('0')) &&
        (part.toIntOrNull() in 0..255)
    }
  }

  fun isRfc1918Ipv4(ip: String): Boolean {
    val octets = parseOctetsOrNull(ip) ?: return false
    val (a, b) = octets[0] to octets[1]
    return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
  }

  fun isCgnatTailscaleIpv4(ip: String): Boolean {
    val octets = parseOctetsOrNull(ip) ?: return false
    return octets[0] == 100 && octets[1] in 64..127
  }

  fun isAllowedCustomBindIpv4(ip: String): Boolean =
    ip.startsWith("127.") || isRfc1918Ipv4(ip) || isCgnatTailscaleIpv4(ip)

  fun isPrivateLanIpv4(ip: String): Boolean =
    isRfc1918Ipv4(ip) || isCgnatTailscaleIpv4(ip)

  private fun parseOctetsOrNull(ip: String): List<Int>? {
    if (!isValidIpv4Literal(ip)) return null
    return ip.trim().split('.').map { it.toInt() }
  }

  private fun categorySortOrder(category: String): Int =
    when (category) {
      "HOTSPOT_DOWNSTREAM" -> 0
      "TAILSCALE_VPN" -> 1
      "WIFI_LOCAL" -> 2
      "USB_TETHER" -> 3
      "VPN_TUNNEL" -> 4
      "PRIVATE_LAN" -> 5
      "LOOPBACK" -> 6
      else -> 9
    }
}
