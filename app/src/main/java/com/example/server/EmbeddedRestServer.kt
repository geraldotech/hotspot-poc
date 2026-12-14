package com.example.server

import com.example.logging.StructuredDiagnosticLogger
import com.example.model.HttpRequestAuditEntry
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import com.example.model.RestServerUiState
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.net.BindException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ProtocolFamily
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.StandardProtocolFamily
import java.net.StandardSocketOptions
import java.nio.channels.ServerSocketChannel
import java.util.Collections
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import org.json.JSONObject

/**
 * Pure-Kotlin coroutine HTTP/1.1 embedded REST server bound explicitly to an IPv4 socket
 * (Hotspot, Loopback, Custom IPv4, or explicit All IPv4 0.0.0.0; IPv6 disabled).
 * Enforces header/body size limits, socket timeouts, concurrency caps, and orderly shutdown.
 */
class EmbeddedRestServer(
  private val router: RestApiRouter,
  private val logger: StructuredDiagnosticLogger,
  private val interfaceDiscoverer: (() -> List<com.example.model.DetectedNetworkInterface>)? = null,
  private val networkSnapshotDiscoverer: () -> NetworkDiscoverySnapshot = {
    interfaceDiscoverer?.let { discover ->
      val ifaces = discover()
      NetworkDiscoverySnapshot(
        interfaces = ifaces,
        vpnTransportDetected = ifaces.any { it.category == "TAILSCALE_VPN" || it.category == "VPN_TUNNEL" },
      )
    } ?: LocalNetworkResolver.discoverNetworkSnapshot()
  },
) {

  private val lifecycleMutex = Mutex()
  private val concurrencyLimiter = Semaphore(MAX_CONCURRENT_REQUESTS)
  private val activeSockets = Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())

  private var serverScope: CoroutineScope? = null
  private var acceptJob: Job? = null
  private var serverSocket: ServerSocket? = null

  private val _state = MutableStateFlow(RestServerUiState())
  val state: StateFlow<RestServerUiState> = _state.asStateFlow()

  private val requestSeq = AtomicInteger(0)

  fun refreshNetworkSnapshot() {
    val snap = networkSnapshotDiscoverer()
    val ifaces = snap.interfaces
    val hotspot = ifaces.firstOrNull { it.category == "HOTSPOT_DOWNSTREAM" && it.isEligible }
    _state.update { current ->
      val isRunning = current.status == RestServerStatus.RUNNING
      val boundStillPresent =
        if (isRunning && current.boundIp != null && current.boundIp != "127.0.0.1" && current.boundIp != "0.0.0.0") {
          ifaces.any { it.ipv4Address == current.boundIp && it.isEligible }
        } else {
          true
        }
      val activePort = current.boundPort ?: current.port
      val activeMode = current.boundMode ?: current.bindMode
      val access =
        LocalNetworkResolver.computeAccessSummary(
          isRunning = isRunning,
          port = activePort,
          bindMode = activeMode,
          boundIp = current.boundIp,
          boundInterface = current.boundInterface,
          discovered = ifaces,
          vpnTransportDetected = snap.vpnTransportDetected,
        )
      current.copy(
        availableInterfaces = ifaces,
        hotspotInterfaceIp = hotspot?.ipv4Address,
        hotspotInterfaceName = hotspot?.name,
        reachableUrl = access.primaryBaseUrl,
        localhostAccessUrl = access.localhostUrl,
        hotspotAccessUrl = access.hotspotUrl,
        tailscaleInterfaceName = access.tailscaleInterfaceName,
        tailscaleIp = access.tailscaleIp,
        tailscaleAccessUrl = access.tailscaleUrl,
        tailscaleActiveWithoutKernelIp = access.tailscaleActiveWithoutKernelIp,
        tailscaleStatusNote = access.tailscaleStatusNote,
        activeListeners = access.activeListeners,
        lastError =
          if (!boundStillPresent && isRunning) {
            "Bound interface ${current.boundInterface ?: ""} (${current.boundIp}) lost its IP address. Restart server."
          } else {
            current.lastError
          },
      )
    }
  }

  fun updateConfigPreview(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String?,
    allowedCorsOrigins: List<String>? = null,
    customBindIp: String? = null,
  ) {
    val cleanPort = port.coerceIn(1024, 65535)
    _state.update {
      it.copy(
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        customBindIp = customBindIp,
        allowedCorsOrigins = allowedCorsOrigins ?: it.allowedCorsOrigins,
      )
    }
  }

  fun updateTokenMetadata(meta: com.example.model.TokenMetadata) {
    _state.update { it.copy(tokenMetadata = meta) }
  }

  fun updateBrowserSessionsSnapshot(
    pendingPairings: List<com.example.model.PendingBrowserPairing>,
    activeSessions: List<com.example.model.ApprovedBrowserSession>,
  ) {
    _state.update {
      it.copy(
        pendingPairings = pendingPairings,
        activeBrowserSessions = activeSessions,
      )
    }
  }

  fun updateForegroundFlag(active: Boolean, missingNotifPerm: Boolean = false) {
    _state.update {
      it.copy(
        foregroundServiceActive = active,
        notificationPermissionMissing = missingNotifPerm,
      )
    }
  }

  suspend fun start(
    port: Int,
    bindMode: RestBindMode,
    selectedInterfaceName: String? = null,
    customBindIp: String? = null,
  ): Boolean = lifecycleMutex.withLock {
    val cleanPort = if (port in 1024..65535) port else {
      _state.update {
        it.copy(
          status = RestServerStatus.ERROR,
          lastError = "Invalid port $port. Choose a port between 1024 and 65535.",
        )
      }
      return@withLock false
    }

    stopLocked()

    _state.update {
      it.copy(
        status = RestServerStatus.STARTING,
        port = cleanPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        customBindIp = customBindIp,
        lastError = null,
      )
    }

    val snap = networkSnapshotDiscoverer()
    val resolution =
      LocalNetworkResolver.resolveBindTarget(
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        customBindIp = customBindIp,
        discovered = snap.interfaces,
        vpnTransportDetected = snap.vpnTransportDetected,
      )

    if (!resolution.ok || resolution.inetAddress == null || resolution.ipAddress == null) {
      val err = resolution.error ?: "Unable to resolve an eligible IPv4 bind address."
      logger.logInfo("REST_SERVER_ERR", "Start failed: $err")
      val access =
        LocalNetworkResolver.computeAccessSummary(
          isRunning = false,
          port = cleanPort,
          bindMode = bindMode,
          boundIp = null,
          boundInterface = null,
          discovered = resolution.availableInterfaces,
          vpnTransportDetected = resolution.vpnTransportDetected,
        )
      _state.update {
        it.copy(
          status = RestServerStatus.ERROR,
          availableInterfaces = resolution.availableInterfaces,
          hotspotInterfaceIp = resolution.hotspotIp,
          hotspotInterfaceName = resolution.hotspotInterfaceName,
          tailscaleIp = access.tailscaleIp,
          tailscaleInterfaceName = access.tailscaleInterfaceName,
          tailscaleActiveWithoutKernelIp = access.tailscaleActiveWithoutKernelIp,
          tailscaleStatusNote = access.tailscaleStatusNote,
          boundIp = null,
          boundPort = null,
          boundMode = null,
          boundInterface = null,
          boundCustomIp = null,
          boundSelectedInterfaceName = null,
          reachableUrl = null,
          localhostAccessUrl = null,
          hotspotAccessUrl = null,
          tailscaleAccessUrl = null,
          activeListeners = emptyList(),
          lastError = err,
        )
      }
      return@withLock false
    }

    val sock =
      try {
        createBoundServerSocket(resolution.inetAddress, cleanPort)
      } catch (be: BindException) {
        val msg = "Port $cleanPort on ${resolution.ipAddress} is already in use (${be.message})."
        logger.logInfo("REST_SERVER_ERR", msg)
        _state.update {
          it.copy(
            status = RestServerStatus.ERROR,
            lastError = msg,
            availableInterfaces = resolution.availableInterfaces,
          )
        }
        return@withLock false
      } catch (t: Throwable) {
        val msg = "Failed to bind ${resolution.ipAddress}:$cleanPort: ${t.javaClass.simpleName}: ${t.message}"
        logger.logInfo("REST_SERVER_ERR", msg)
        _state.update {
          it.copy(
            status = RestServerStatus.ERROR,
            lastError = msg,
            availableInterfaces = resolution.availableInterfaces,
          )
        }
        return@withLock false
      }

    val actualPort = sock.localPort
    val access =
      LocalNetworkResolver.computeAccessSummary(
        isRunning = true,
        port = actualPort,
        bindMode = bindMode,
        boundIp = resolution.ipAddress,
        boundInterface = resolution.interfaceName,
        discovered = resolution.availableInterfaces,
        vpnTransportDetected = resolution.vpnTransportDetected,
      )
    val url = access.primaryBaseUrl ?: "http://${resolution.ipAddress}:$actualPort"
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    serverSocket = sock
    serverScope = scope

    acceptJob =
      scope.launch {
        while (isActive && !sock.isClosed) {
          val client =
            try {
              sock.accept()
            } catch (_: SocketException) {
              break
            } catch (_: IOException) {
              if (sock.isClosed) break
              continue
            }
          launch {
            handleConnection(client)
          }
        }
      }

    logger.logInfo(
      "REST_SERVER",
      "Started IPv4-only listener ${resolution.ipAddress}:$actualPort (iface=${resolution.interfaceName}, mode=${bindMode.name}, primary=$url)",
    )
    _state.update {
      it.copy(
        status = RestServerStatus.RUNNING,
        port = actualPort,
        bindMode = bindMode,
        selectedInterfaceName = selectedInterfaceName,
        customBindIp = customBindIp,
        boundIp = resolution.ipAddress,
        boundPort = actualPort,
        boundMode = bindMode,
        boundInterface = resolution.interfaceName,
        boundCustomIp = customBindIp,
        boundSelectedInterfaceName = selectedInterfaceName,
        reachableUrl = url,
        localhostAccessUrl = access.localhostUrl,
        hotspotAccessUrl = access.hotspotUrl,
        tailscaleInterfaceName = access.tailscaleInterfaceName,
        tailscaleIp = access.tailscaleIp,
        tailscaleAccessUrl = access.tailscaleUrl,
        tailscaleActiveWithoutKernelIp = access.tailscaleActiveWithoutKernelIp,
        tailscaleStatusNote = access.tailscaleStatusNote,
        activeListeners = access.activeListeners,
        ipv6Disabled = true,
        hotspotInterfaceIp = resolution.hotspotIp,
        hotspotInterfaceName = resolution.hotspotInterfaceName,
        availableInterfaces = resolution.availableInterfaces,
        startedAtMs = System.currentTimeMillis(),
        lastError = null,
      )
    }
    true
  }

  suspend fun stop(): Unit = lifecycleMutex.withLock {
    stopLocked()
  }

  suspend fun restart(
    port: Int = _state.value.port,
    bindMode: RestBindMode = _state.value.bindMode,
    selectedInterfaceName: String? = _state.value.selectedInterfaceName,
    customBindIp: String? = _state.value.customBindIp,
  ): Boolean {
    stop()
    return start(port, bindMode, selectedInterfaceName, customBindIp)
  }

  private fun stopLocked() {
    val wasRunning = serverSocket != null || _state.value.status == RestServerStatus.RUNNING
    if (wasRunning) {
      _state.update { it.copy(status = RestServerStatus.STOPPING) }
    }
    runCatching { acceptJob?.cancel() }
    runCatching { serverSocket?.close() }
    activeSockets.forEach { sock -> runCatching { sock.close() } }
    activeSockets.clear()
    runCatching { serverScope?.cancel() }
    acceptJob = null
    serverSocket = null
    serverScope = null

    if (wasRunning) {
      logger.logInfo("REST_SERVER", "Stopped HTTP REST server cleanly")
    }
    val snap = runCatching { networkSnapshotDiscoverer() }.getOrNull()
    val currentPort = _state.value.port
    val currentMode = _state.value.bindMode
    val access =
      snap?.let {
        LocalNetworkResolver.computeAccessSummary(
          isRunning = false,
          port = currentPort,
          bindMode = currentMode,
          boundIp = null,
          boundInterface = null,
          discovered = it.interfaces,
          vpnTransportDetected = it.vpnTransportDetected,
        )
      }
    _state.update {
      it.copy(
        status = RestServerStatus.STOPPED,
        boundIp = null,
        boundPort = null,
        boundMode = null,
        boundInterface = null,
        boundCustomIp = null,
        boundSelectedInterfaceName = null,
        reachableUrl = null,
        localhostAccessUrl = null,
        hotspotAccessUrl = null,
        tailscaleAccessUrl = null,
        tailscaleInterfaceName = access?.tailscaleInterfaceName ?: it.tailscaleInterfaceName,
        tailscaleIp = access?.tailscaleIp ?: it.tailscaleIp,
        tailscaleActiveWithoutKernelIp = access?.tailscaleActiveWithoutKernelIp ?: it.tailscaleActiveWithoutKernelIp,
        tailscaleStatusNote = access?.tailscaleStatusNote ?: it.tailscaleStatusNote,
        activeListeners = emptyList(),
        startedAtMs = null,
        foregroundServiceActive = false,
      )
    }
  }

  private fun createBoundServerSocket(addr: InetAddress, port: Int): ServerSocket {
    if (addr is Inet4Address) {
      val ipv4ChannelSock =
        try {
          val openMethod =
            ServerSocketChannel::class.java.getMethod("open", ProtocolFamily::class.java)
          val ch = openMethod.invoke(null, StandardProtocolFamily.INET) as ServerSocketChannel
          ch.setOption(StandardSocketOptions.SO_REUSEADDR, true)
          ch.bind(InetSocketAddress(addr, port), 50)
          ch.socket()
        } catch (ite: InvocationTargetException) {
          val cause = ite.cause
          if (cause is BindException || cause is IOException) throw cause
          null
        } catch (ex: IOException) {
          throw ex
        } catch (_: Throwable) {
          null
        }
      if (ipv4ChannelSock != null) return ipv4ChannelSock
    }
    return ServerSocket().apply {
      reuseAddress = true
      bind(InetSocketAddress(addr, port), 50)
    }
  }

  private suspend fun handleConnection(socket: Socket) {
    activeSockets.add(socket)
    val startNs = System.nanoTime()
    val remoteIp = socket.inetAddress?.hostAddress ?: "unknown"
    try {
      socket.soTimeout = SOCKET_TIMEOUT_MS
      concurrencyLimiter.withPermit {
        val input = BufferedInputStream(socket.getInputStream())
        val parsed = readHttpRequest(input, remoteIp)
        val response =
          when (parsed) {
            is ParseResult.Error -> parsed.response
            is ParseResult.Ok -> router.handleRequest(parsed.req)
          }

        writeHttpResponse(socket, response)
        if (parsed is ParseResult.Error) {
          runCatching { socket.shutdownOutput() }
          runCatching {
            val drainBuf = ByteArray(8192)
            var drained = 0
            while (drained < 262_144 && input.available() > 0) {
              val n = input.read(drainBuf, 0, drainBuf.size)
              if (n <= 0) break
              drained += n
            }
          }
        }

        val durMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
        val reqMethod = (parsed as? ParseResult.Ok)?.req?.method ?: "BAD_REQ"
        val reqPath = (parsed as? ParseResult.Ok)?.req?.rawPath?.substringBefore('?') ?: "/"
        val entry =
          HttpRequestAuditEntry(
            id = "req_${requestSeq.incrementAndGet()}_${UUID.randomUUID().toString().take(4)}",
            timestampMs = System.currentTimeMillis(),
            method = reqMethod,
            path = reqPath,
            remoteIp = remoteIp,
            statusCode = response.statusCode,
            authenticated = response.authenticated,
            durationMs = durMs,
            note = response.note,
          )
        _state.update { s ->
          s.copy(
            totalRequests = s.totalRequests + 1L,
            authFailures = s.authFailures + if (response.statusCode == 401) 1L else 0L,
            rateLimitedCount = s.rateLimitedCount + if (response.statusCode == 429) 1L else 0L,
            recentRequests = (listOf(entry) + s.recentRequests).take(MAX_AUDIT_ENTRIES),
          )
        }
      }
    } catch (_: SocketTimeoutException) {
      runCatching {
        writeHttpResponse(
          socket,
          simpleError(408, "Request Timeout", "REQUEST_TIMEOUT", "Client request timed out."),
        )
      }
    } catch (_: Throwable) {
      // Socket closed or client disconnected mid-response
    } finally {
      activeSockets.remove(socket)
      runCatching { socket.close() }
    }
  }

  private sealed interface ParseResult {
    data class Ok(val req: HttpRequestData) : ParseResult
    data class Error(val response: HttpResponseData) : ParseResult
  }

  private fun readHttpRequest(input: BufferedInputStream, remoteIp: String): ParseResult {
    val headerBytes = ByteArrayOutputStream()
    var prev3 = 0
    var prev2 = 0
    var prev1 = 0
    var headerComplete = false

    while (headerBytes.size() < MAX_HEADER_BYTES) {
      val b = input.read()
      if (b == -1) {
        if (headerBytes.size() == 0) {
          throw EOFException("Empty connection")
        }
        break
      }
      headerBytes.write(b)
      if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
        headerComplete = true
        break
      }
      prev3 = prev2
      prev2 = prev1
      prev1 = b
    }

    if (!headerComplete) {
      return ParseResult.Error(
        simpleError(
          431,
          "Request Header Fields Too Large",
          "HEADER_TOO_LARGE",
          "HTTP headers exceeded $MAX_HEADER_BYTES bytes.",
        )
      )
    }

    val headerText = headerBytes.toString(Charsets.ISO_8859_1.name())
    val lines = headerText.split("\r\n").filter { it.isNotEmpty() }
    if (lines.isEmpty()) {
      return ParseResult.Error(
        simpleError(400, "Bad Request", "MALFORMED_REQUEST", "Empty HTTP request line.")
      )
    }

    val requestParts = lines[0].split(' ')
    if (requestParts.size < 2) {
      return ParseResult.Error(
        simpleError(400, "Bad Request", "MALFORMED_REQUEST", "Invalid HTTP request line.")
      )
    }
    val method = requestParts[0].trim().uppercase(Locale.US)
    val rawPath = requestParts[1].trim()

    val headers = LinkedHashMap<String, String>()
    for (i in 1 until lines.size) {
      val idx = lines[i].indexOf(':')
      if (idx > 0) {
        val name = lines[i].substring(0, idx).trim()
        val value = lines[i].substring(idx + 1).trim()
        headers[name] = value
      }
    }

    val contentLengthStr =
      headers.entries.firstOrNull { it.key.equals("Content-Length", ignoreCase = true) }?.value
    val contentLength =
      if (contentLengthStr != null) {
        val parsedLen = contentLengthStr.toIntOrNull()
        if (parsedLen == null || parsedLen < 0) {
          return ParseResult.Error(
            simpleError(400, "Bad Request", "INVALID_CONTENT_LENGTH", "Invalid Content-Length header.")
          )
        }
        if (parsedLen > MAX_BODY_BYTES) {
          return ParseResult.Error(
            simpleError(
              413,
              "Payload Too Large",
              "PAYLOAD_TOO_LARGE",
              "Request body $parsedLen bytes exceeds limit of $MAX_BODY_BYTES bytes.",
            )
          )
        }
        parsedLen
      } else {
        0
      }

    val bodyBytes = ByteArray(contentLength)
    var readOffset = 0
    while (readOffset < contentLength) {
      val n = input.read(bodyBytes, readOffset, contentLength - readOffset)
      if (n <= 0) {
        return ParseResult.Error(
          simpleError(400, "Bad Request", "TRUNCATED_BODY", "Unexpected EOF reading request body.")
        )
      }
      readOffset += n
    }

    val bodyStr = if (contentLength > 0) String(bodyBytes, Charsets.UTF_8) else ""
    return ParseResult.Ok(
      HttpRequestData(
        method = method,
        rawPath = rawPath,
        headers = headers,
        body = bodyStr,
        remoteIp = remoteIp,
      )
    )
  }

  private fun writeHttpResponse(socket: Socket, resp: HttpResponseData) {
    val hasBody = resp.statusCode != 204 && resp.statusCode != 304
    val bodyBytes =
      if (hasBody) {
        resp.bodyBytes ?: resp.jsonBody.toByteArray(Charsets.UTF_8)
      } else {
        ByteArray(0)
      }
    val sb = StringBuilder()
    sb.append("HTTP/1.1 ").append(resp.statusCode).append(' ').append(resp.statusText).append("\r\n")
    if (hasBody) {
      val cleanContentType = resp.contentType.replace("\r", "").replace("\n", "")
      sb.append("Content-Type: ").append(cleanContentType).append("\r\n")
      sb.append("Content-Length: ").append(bodyBytes.size).append("\r\n")
    }
    sb.append("Cache-Control: no-store\r\n")
    sb.append("X-Content-Type-Options: nosniff\r\n")
    sb.append("Connection: close\r\n")
    resp.extraHeaders.forEach { (k, v) ->
      val cleanK = k.replace("\r", "").replace("\n", "")
      val cleanV = v.replace("\r", "").replace("\n", "")
      sb.append(cleanK).append(": ").append(cleanV).append("\r\n")
    }
    resp.setCookies.forEach { cookieHeader ->
      val cleanCookie = cookieHeader.replace("\r", "").replace("\n", "")
      if (cleanCookie.isNotBlank()) {
        sb.append("Set-Cookie: ").append(cleanCookie).append("\r\n")
      }
    }
    sb.append("\r\n")

    val out = socket.getOutputStream()
    out.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
    if (bodyBytes.isNotEmpty()) {
      out.write(bodyBytes)
    }
    out.flush()
  }

  private fun simpleError(
    statusCode: Int,
    statusText: String,
    code: String,
    message: String,
  ): HttpResponseData {
    val json =
      JSONObject()
        .put("ok", false)
        .put("request_id", UUID.randomUUID().toString().take(8))
        .put("timestamp_ms", System.currentTimeMillis())
        .put("error", JSONObject().put("code", code).put("message", message))
        .toString()
    return HttpResponseData(statusCode, statusText, json, authenticated = false, note = code)
  }

  companion object {
    const val MAX_HEADER_BYTES = 8 * 1024
    const val MAX_BODY_BYTES = 64 * 1024
    const val SOCKET_TIMEOUT_MS = 5_000
    const val MAX_CONCURRENT_REQUESTS = 32
    const val MAX_AUDIT_ENTRIES = 60
  }
}
