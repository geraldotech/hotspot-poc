package com.example.shizuku

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Process
import java.net.NetworkInterface
import org.json.JSONArray
import org.json.JSONObject

/**
 * Stage B read-only capability inspector for DNS override & domain filtering surfaces on
 * Samsung Galaxy S23 Ultra (Android 14 / One UI 6.1, Shizuku UID 2000).
 * Does NOT mutate routes, iptables, hotspot config, or tethering preferences during probing.
 */
object DomainDnsCapabilityInspector {

  @SuppressLint("WrongConstant", "PrivateApi", "DiscouragedPrivateApi")
  fun probeCapabilitiesJson(
    context: Context?,
    connectivityManager: ConnectivityManager?,
    pauseInspector: SamsungPauseSharingInspector,
  ): String {
    val execUid = Process.myUid()
    val execPid = Process.myPid()
    val notes = mutableListOf<String>()

    // 1. Inspect SemWifiManager / ISemWifiManager for DNS/domain/DHCP/resolver APIs (read-only)
    val semWifiDnsMethods = mutableListOf<String>()
    val semWifiObj = runCatching { context?.getSystemService("sem_wifi") }.getOrNull()
    if (semWifiObj != null) {
      semWifiObj.javaClass.methods
        .filter { m ->
          val n = m.name.lowercase()
          n.contains("dns") || n.contains("domain") || n.contains("dhcp") || n.contains("resolver") || n.contains("url")
        }
        .sortedBy { it.name }
        .forEach { m ->
          val params = m.parameterTypes.joinToString(",") { it.simpleName }
          semWifiDnsMethods.add("SemWifiManager.${m.name}($params)")
        }
    } else {
      notes.add("sem_wifi system service unavailable in UID $execUid")
    }

    // Check ISemWifiManager stub methods if exposed
    runCatching {
      val smClass = Class.forName("android.os.ServiceManager")
      val binder = smClass.getMethod("getService", String::class.java).invoke(null, "sem_wifi") as? android.os.IBinder
      if (binder != null) {
        val stubClass = Class.forName("com.samsung.android.wifi.ISemWifiManager\$Stub")
        val iface = stubClass.getMethod("asInterface", android.os.IBinder::class.java).invoke(null, binder)
        iface?.javaClass?.methods
          ?.filter { m ->
            val n = m.name.lowercase()
            n.contains("dns") || n.contains("domain") || n.contains("dhcp") || n.contains("resolver") || n.contains("url")
          }
          ?.sortedBy { it.name }
          ?.forEach { m ->
            val params = m.parameterTypes.joinToString(",") { it.simpleName }
            semWifiDnsMethods.add("ISemWifiManager.${m.name}($params)")
          }
      }
    }

    // Inspect TetheringManager / Ethernet / IpServer resolver/DHCP reflection (read-only)
    val tetherResolverMethods = mutableListOf<String>()
    val tetherClass = runCatching { Class.forName("android.net.TetheringManager") }.getOrNull()
    val tetherMgr = runCatching { context?.getSystemService("tethering") }.getOrNull()
    val hasTetherPrivileged =
      runCatching {
        context?.checkPermission("android.permission.TETHER_PRIVILEGED", execPid, execUid) ==
          PackageManager.PERMISSION_GRANTED
      }.getOrDefault(false)
    val hasManageTestNetworks =
      runCatching {
        context?.checkPermission("android.permission.MANAGE_TEST_NETWORKS", execPid, execUid) ==
          PackageManager.PERMISSION_GRANTED
      }.getOrDefault(false)

    val setPreferTestNetworksSupported =
      tetherClass != null &&
        tetherMgr != null &&
        tetherClass.methods.any { it.name == "setPreferTestNetworks" } &&
        hasTetherPrivileged
    val startStopTetheringSupported =
      tetherClass != null &&
        tetherMgr != null &&
        tetherClass.methods.any { it.name == "startTethering" } &&
        tetherClass.methods.any { it.name == "stopTethering" } &&
        hasTetherPrivileged

    tetherClass?.methods
      ?.filter { m ->
        val n = m.name.lowercase()
        n.contains("dns") || n.contains("dhcp") || n.contains("resolver") || n.contains("prefertest")
      }
      ?.sortedBy { it.name }
      ?.forEach { m ->
        val params = m.parameterTypes.joinToString(",") { it.simpleName }
        tetherResolverMethods.add("TetheringManager.${m.name}($params)")
      }

    // 2. TestNetworkManager availability (read-only)
    val testNetClass = runCatching { Class.forName("android.net.TestNetworkManager") }.getOrNull()
    val testNetMgr = runCatching { context?.getSystemService("test_network") }.getOrNull()
    val testNetCreate =
      testNetClass?.methods?.any { it.name == "createTunInterface" } == true
    val testNetSetup =
      testNetClass?.methods?.any { it.name == "setupTestNetwork" } == true
    val testNetworkSupported =
      testNetMgr != null && testNetCreate && testNetSetup && (hasManageTestNetworks || execUid == 2000 || execUid == 0)

    // 3. Detect upstream mode, interfaces, and Tailscale/VPN coexistence (read-only)
    val tailscaleIfaces = mutableListOf<String>()
    val upstreamIfaces = mutableListOf<String>()
    var downstreamIface: String? = null
    var wifiUpstream = false
    var cellularUpstream = false

    runCatching {
      val interfaces = NetworkInterface.getNetworkInterfaces()
      while (interfaces != null && interfaces.hasMoreElements()) {
        val ni = interfaces.nextElement()
        if (!ni.isUp || ni.isLoopback) continue
        val name = ni.name.orEmpty()
        val hasIpv4 = ni.inetAddresses.toList().any { it is java.net.Inet4Address && !it.isLoopbackAddress }
        if (!hasIpv4 && !name.startsWith("tun") && !name.startsWith("tailscale") && !name.startsWith("wg")) {
          continue
        }
        when {
          name.startsWith("swlan") || name.startsWith("ap0") || name.startsWith("wlan2") ->
            downstreamIface = name
          name.startsWith("tailscale") || name.startsWith("tun") || name.startsWith("wg") ->
            tailscaleIfaces.add(name)
          name.startsWith("wlan") -> {
            wifiUpstream = true
            upstreamIfaces.add(name)
          }
          name.startsWith("rmnet") || name.startsWith("ccmni") || name.startsWith("v4-rmnet") -> {
            cellularUpstream = true
            upstreamIfaces.add(name)
          }
          else -> upstreamIfaces.add(name)
        }
      }
    }

    var vpnActiveViaCm = false
    runCatching {
      val networks = connectivityManager?.allNetworks.orEmpty()
      for (n in networks) {
        val caps = connectivityManager?.getNetworkCapabilities(n) ?: continue
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
          vpnActiveViaCm = true
          val lp = connectivityManager?.getLinkProperties(n)
          val ifName = lp?.interfaceName
          if (!ifName.isNullOrBlank() && !tailscaleIfaces.contains(ifName)) {
            tailscaleIfaces.add(ifName)
          }
        }
      }
    }

    val upstreamMode =
      when {
        wifiUpstream -> "WIFI_SHARING"
        cellularUpstream -> "CELLULAR"
        else -> "UNKNOWN"
      }

    // 4. Pause-sharing readback availability check (read-only)
    val pauseReadbackAvailable =
      runCatching {
        semWifiObj?.javaClass?.methods?.any {
          it.name == "isWifiApClientDataPaused" || it.name == "getWifiApClientDataPauseStatus" || it.name == "getWifiApClientList"
        } == true
      }.getOrDefault(false)

    // Never mark Samsung native DNS setter supported from method-name substring matching alone.
    val candidateSetterMethods =
      semWifiDnsMethods.filter {
        it.contains("set", ignoreCase = true) && (it.contains("dns", ignoreCase = true) || it.contains("domain", ignoreCase = true))
      }
    val samsungNativeDnsSupported = false

    val tailscaleActive = tailscaleIfaces.isNotEmpty() || vpnActiveViaCm

    if (candidateSetterMethods.isNotEmpty()) {
      notes.add("Candidate Samsung method name(s) observed (${candidateSetterMethods.joinToString(", ")}), but unverified and not authorized as a live DNS/domain setter.")
    } else {
      notes.add("No authorized Samsung SemWifiManager DNS/domain enforcement setter discovered.")
    }
    if (testNetworkSupported && setPreferTestNetworksSupported) {
      notes.add("TestNetworkManager + TetheringManager.setPreferTestNetworks present (uid=$execUid, TETHER_PRIVILEGED=$hasTetherPrivileged, MANAGE_TEST_NETWORKS=$hasManageTestNetworks); requires explicit opt-in, prior-state readback, and downstream restart.")
    } else {
      notes.add("Test Network TUN prerequisites missing in current UID=$execUid (testNetMgr=${testNetMgr != null}, setPreferTestNetworks=$setPreferTestNetworksSupported).")
    }
    if (tailscaleActive) {
      notes.add("Active VPN/Tailscale interface detected (${tailscaleIfaces.joinToString(", ")}). Test TUN must verify coexistence or safely refuse to avoid disrupting VPN.")
    }
    if (upstreamMode == "WIFI_SHARING") {
      notes.add("Upstream is WIFI_SHARING; Samsung mobile-data quotas and Test Network upstream routing may behave differently from CELLULAR.")
    }

    val checkedLocation = "SemWifiManager/ISemWifiManager (sem_wifi), TetheringManager (tethering), TestNetworkManager (test_network)"
    val missingPrerequisite =
      when {
        !testNetworkSupported || !setPreferTestNetworksSupported ->
          "No authorized transparent DNS interception hook for tethered clients in UID $execUid (requires verified OEM setter or privileged TestApi datapath)."
        tailscaleActive ->
          "Active VPN/Tailscale detected; Test TUN refuses to disrupt external VPN routing."
        else ->
          "Verified TestNetworkManager TUN FD packet loop and prior preferTestNetworks readback are not yet verified on this device."
      }

    val summary =
      when {
        candidateSetterMethods.isNotEmpty() ->
          "Candidate Samsung method names found, but unverified. No active hotspot DNS/domain enforcement hook proven; running in Config Only mode."
        testNetworkSupported && setPreferTestNetworksSupported ->
          "No Samsung native DNS setter found. Experimental Test Network TUN prerequisites present, but datapath is unverified and excluded from AUTO."
        else ->
          "No supported hotspot DNS/domain enforcement backend found; running in Config Only mode."
      }

    return JSONObject()
      .put("ok", true)
      .put("probedAtMs", System.currentTimeMillis())
      .put("executionUid", execUid)
      .put("semWifiDnsMethods", JSONArray(semWifiDnsMethods))
      .put("tetherResolverMethods", JSONArray(tetherResolverMethods))
      .put("samsungNativeDnsSupported", samsungNativeDnsSupported)
      .put("testNetworkSupported", testNetworkSupported)
      .put("setPreferTestNetworksSupported", setPreferTestNetworksSupported)
      .put("startStopTetheringSupported", startStopTetheringSupported)
      .put("pauseReadbackAvailableInTestMode", pauseReadbackAvailable)
      .put("canReceiveTetheredQueries", false)
      .put("canReplyToClients", false)
      .put("canForwardAllowedQueries", true)
      .put("canAttributeClients", false)
      .put("canSafelyTearDown", false)
      .put("missingPrerequisite", missingPrerequisite)
      .put("checkedLocation", checkedLocation)
      .put("upstreamMode", upstreamMode)
      .put("upstreamInterfaces", JSONArray(upstreamIfaces.distinct()))
      .put("downstreamInterface", downstreamIface ?: JSONObject.NULL)
      .put("tailscaleActive", tailscaleActive)
      .put("tailscaleInterfaces", JSONArray(tailscaleIfaces.distinct()))
      .put("recommendedBackend", "CONFIG_ONLY")
      .put("summary", summary)
      .put("notes", JSONArray(notes))
      .toString()
  }

  @SuppressLint("WrongConstant", "PrivateApi")
  fun readPreferTestNetworksJson(context: Context?): String {
    val mgr =
      runCatching { context?.getSystemService("tethering") }.getOrNull()
        ?: return JSONObject()
          .put("ok", false)
          .put("preferTestNetworks", JSONObject.NULL)
          .put("error", "TetheringManager service unavailable in current context.")
          .toString()
    val getterNames = listOf("getPreferTestNetworks", "isPreferTestNetworks", "shouldPreferTestNetworks")
    for (name in getterNames) {
      val method = mgr.javaClass.methods.firstOrNull { it.name == name && it.parameterCount == 0 } ?: continue
      val res = runCatching { method.invoke(mgr) }
      if (res.isSuccess && res.getOrNull() is Boolean) {
        return JSONObject()
          .put("ok", true)
          .put("preferTestNetworks", res.getOrNull() as Boolean)
          .put("method", name)
          .toString()
      }
    }
    return JSONObject()
      .put("ok", true)
      .put("preferTestNetworks", JSONObject.NULL)
      .put("note", "No readable getter for preferTestNetworks on TetheringManager.")
      .toString()
  }

  @SuppressLint("WrongConstant", "PrivateApi")
  fun setPreferTestNetworksJson(context: Context?, prefer: Boolean): String {
    val mgr =
      runCatching { context?.getSystemService("tethering") }.getOrNull()
        ?: return JSONObject()
          .put("ok", false)
          .put("preferTestNetworks", prefer)
          .put("error", "TetheringManager service unavailable in current context.")
          .toString()
    return runCatching {
      val method = mgr.javaClass.getMethod("setPreferTestNetworks", Boolean::class.javaPrimitiveType)
      method.invoke(mgr, prefer)
      JSONObject()
        .put("ok", true)
        .put("preferTestNetworks", prefer)
        .put("executionUid", Process.myUid())
        .toString()
    }.getOrElse { t ->
      val cause = if (t is java.lang.reflect.InvocationTargetException && t.targetException != null) t.targetException else t
      JSONObject()
        .put("ok", false)
        .put("preferTestNetworks", prefer)
        .put("error", "${cause.javaClass.simpleName}: ${cause.message}")
        .toString()
    }
  }
}
