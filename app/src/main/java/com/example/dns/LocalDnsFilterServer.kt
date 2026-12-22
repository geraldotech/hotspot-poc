package com.example.dns

import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class LocalDnsFilterStats(
  val running: Boolean,
  val udpPort: Int,
  val tcpPort: Int,
  val inspectedQueries: Long,
  val blockedQueries: Long,
  val forwardedQueries: Long,
  val errorCount: Long,
)

/**
 * Bounded local UDP + RFC 7766 framed TCP DNS relay wired directly to [DomainFilterEngine].
 *
 * Security & operational invariants:
 * - Never auto-started and never bound to WAN/wildcard implicitly; caller supplies an explicit
 *   [bindAddress] (e.g., loopback in tests or an explicitly authorized tethered downstream address).
 * - Blocked queries return an RFC 1035 REFUSED (RCODE=5) response without contacting upstream.
 * - Allowed queries forward to [upstreamResolver] if configured; when unset (`SYSTEM`), returns
 *   SERVFAIL (RCODE=2) rather than silently substituting a hardcoded public resolver.
 * - Bounded message sizes, concurrency permit cap, and socket timeouts prevent resource exhaustion.
 */
class LocalDnsFilterServer(
  private val bindAddress: InetAddress,
  private val requestedPort: Int = 0,
  private val filterEngine: DomainFilterEngine,
  private val upstreamAddress: InetSocketAddress? = null,
  private val clientMacResolver: (InetAddress) -> String? = { null },
  private val isHotspotClientClassifier: (InetAddress) -> Boolean = { true },
  private val maxConcurrency: Int = 16,
  private val upstreamTimeoutMs: Int = 2500,
) : Closeable {
  private val running = AtomicBoolean(false)
  private val concurrencyPermits = Semaphore(maxConcurrency.coerceIn(1, 64))

  private var udpSocket: DatagramSocket? = null
  private var tcpServerSocket: ServerSocket? = null
  private var executor: ExecutorService? = null

  private val inspectedCounter = AtomicLong(0L)
  private val blockedCounter = AtomicLong(0L)
  private val forwardedCounter = AtomicLong(0L)
  private val errorCounter = AtomicLong(0L)

  @Volatile
  var boundUdpPort: Int = -1
    private set

  @Volatile
  var boundTcpPort: Int = -1
    private set

  @Synchronized
  fun start() {
    if (running.get()) return
    val udp = DatagramSocket(null).apply {
      reuseAddress = true
      bind(InetSocketAddress(bindAddress, requestedPort))
    }
    val actualPort = udp.localPort
    val tcp = ServerSocket().apply {
      reuseAddress = true
      bind(InetSocketAddress(bindAddress, actualPort))
    }
    udpSocket = udp
    tcpServerSocket = tcp
    boundUdpPort = udp.localPort
    boundTcpPort = tcp.localPort
    running.set(true)

    val pool = Executors.newCachedThreadPool { r ->
      Thread(r, "local-dns-relay").apply { isDaemon = true }
    }
    executor = pool

    pool.submit { runUdpLoop(udp, pool) }
    pool.submit { runTcpAcceptLoop(tcp, pool) }
  }

  @Synchronized
  fun stop() {
    if (!running.getAndSet(false)) return
    runCatching { udpSocket?.close() }
    runCatching { tcpServerSocket?.close() }
    udpSocket = null
    tcpServerSocket = null
    executor?.shutdownNow()
    executor = null
    boundUdpPort = -1
    boundTcpPort = -1
  }

  override fun close() = stop()

  fun stats(): LocalDnsFilterStats =
    LocalDnsFilterStats(
      running = running.get(),
      udpPort = boundUdpPort,
      tcpPort = boundTcpPort,
      inspectedQueries = inspectedCounter.get(),
      blockedQueries = blockedCounter.get(),
      forwardedQueries = forwardedCounter.get(),
      errorCount = errorCounter.get(),
    )

  private fun runUdpLoop(sock: DatagramSocket, pool: ExecutorService) {
    val buf = ByteArray(MAX_UDP_DNS_BYTES)
    while (running.get()) {
      val pkt = DatagramPacket(buf, buf.size)
      try {
        sock.receive(pkt)
      } catch (_: SocketException) {
        if (!running.get()) break
        errorCounter.incrementAndGet()
        continue
      } catch (_: Throwable) {
        if (!running.get()) break
        errorCounter.incrementAndGet()
        continue
      }
      val payload = buf.copyOf(pkt.length)
      val clientAddr = pkt.address
      val clientPort = pkt.port
      if (!concurrencyPermits.tryAcquire()) {
        errorCounter.incrementAndGet()
        val servfail = buildSimpleErrorResponse(payload, RCODE_SERVFAIL)
        if (servfail != null) {
          runCatching { sock.send(DatagramPacket(servfail, servfail.size, clientAddr, clientPort)) }
        }
        continue
      }
      pool.submit {
        try {
          val reply = handleDnsQueryMessage(payload, clientAddr, protocolLabel = "DNS_UDP", isTcp = false)
          if (reply != null && running.get()) {
            sock.send(DatagramPacket(reply, reply.size, clientAddr, clientPort))
          }
        } catch (_: Throwable) {
          errorCounter.incrementAndGet()
        } finally {
          concurrencyPermits.release()
        }
      }
    }
  }

  private fun runTcpAcceptLoop(server: ServerSocket, pool: ExecutorService) {
    while (running.get()) {
      val client =
        try {
          server.accept()
        } catch (_: SocketException) {
          if (!running.get()) break
          errorCounter.incrementAndGet()
          continue
        } catch (_: Throwable) {
          if (!running.get()) break
          errorCounter.incrementAndGet()
          continue
        }
      if (!concurrencyPermits.tryAcquire()) {
        errorCounter.incrementAndGet()
        runCatching { client.close() }
        continue
      }
      pool.submit {
        try {
          client.use { handleTcpClient(it) }
        } catch (_: Throwable) {
          errorCounter.incrementAndGet()
        } finally {
          concurrencyPermits.release()
        }
      }
    }
  }

  private fun handleTcpClient(socket: Socket) {
    socket.soTimeout = upstreamTimeoutMs.coerceIn(500, 10_000)
    val input = DataInputStream(socket.getInputStream())
    val output = DataOutputStream(socket.getOutputStream())
    val msgLen =
      try {
        input.readUnsignedShort()
      } catch (_: EOFException) {
        return
      } catch (_: SocketTimeoutException) {
        return
      }
    if (msgLen < DNS_HEADER_BYTES || msgLen > MAX_TCP_DNS_BYTES) {
      errorCounter.incrementAndGet()
      return
    }
    val query = ByteArray(msgLen)
    input.readFully(query)
    val reply = handleDnsQueryMessage(query, socket.inetAddress, protocolLabel = "DNS_TCP", isTcp = true) ?: return
    if (reply.size > MAX_TCP_DNS_BYTES) return
    output.writeShort(reply.size)
    output.write(reply)
    output.flush()
  }

  private fun handleDnsQueryMessage(
    query: ByteArray,
    clientAddress: InetAddress,
    protocolLabel: String,
    isTcp: Boolean,
  ): ByteArray? {
    inspectedCounter.incrementAndGet()
    val qName = parseFirstQuestionName(query)
    if (qName == null) {
      errorCounter.incrementAndGet()
      return buildSimpleErrorResponse(query, RCODE_FORMERR)
    }

    val isHotspotClient = runCatching { isHotspotClientClassifier(clientAddress) }.getOrDefault(false)
    val clientMac = runCatching { clientMacResolver(clientAddress) }.getOrNull()
    val decision =
      filterEngine.evaluateDnsQuery(
        hostname = qName,
        isHotspotClientTraffic = isHotspotClient,
        clientMac = clientMac,
      )

    if (!decision.allowed) {
      blockedCounter.incrementAndGet()
      filterEngine.recordEventIfOptedIn(
        ruleId = decision.matchedRule?.id,
        normalizedDomain = qName,
        scopeLabel = clientMac ?: "GLOBAL",
        protocol = protocolLabel,
        outcome = "REFUSED_${decision.reason.code}",
        engine = "LOCAL_DNS_RELAY",
      )
      return buildSimpleErrorResponse(query, RCODE_REFUSED)
    }

    val upstream = upstreamAddress
    if (upstream == null) {
      // Never silently substitute a hardcoded public resolver when SYSTEM upstream is unconfigured.
      errorCounter.incrementAndGet()
      return buildSimpleErrorResponse(query, RCODE_SERVFAIL)
    }

    val response =
      if (isTcp) forwardTcp(query, upstream)
      else forwardUdp(query, upstream)

    if (response == null) {
      errorCounter.incrementAndGet()
      return buildSimpleErrorResponse(query, RCODE_SERVFAIL)
    }
    forwardedCounter.incrementAndGet()
    return response
  }

  private fun forwardUdp(query: ByteArray, upstream: InetSocketAddress): ByteArray? =
    runCatching {
      DatagramSocket().use { sock ->
        sock.soTimeout = upstreamTimeoutMs.coerceIn(250, 10_000)
        sock.send(DatagramPacket(query, query.size, upstream))
        val buf = ByteArray(MAX_UDP_DNS_BYTES)
        val resp = DatagramPacket(buf, buf.size)
        sock.receive(resp)
        buf.copyOf(resp.length)
      }
    }.getOrNull()

  private fun forwardTcp(query: ByteArray, upstream: InetSocketAddress): ByteArray? =
    runCatching {
      Socket().use { sock ->
        sock.connect(upstream, upstreamTimeoutMs.coerceIn(250, 10_000))
        sock.soTimeout = upstreamTimeoutMs.coerceIn(250, 10_000)
        val out = DataOutputStream(sock.getOutputStream())
        val input = DataInputStream(sock.getInputStream())
        out.writeShort(query.size)
        out.write(query)
        out.flush()
        val len = input.readUnsignedShort()
        if (len < DNS_HEADER_BYTES || len > MAX_TCP_DNS_BYTES) return null
        val buf = ByteArray(len)
        input.readFully(buf)
        buf
      }
    }.getOrNull()

  companion object {
    const val DNS_HEADER_BYTES = 12
    const val MAX_UDP_DNS_BYTES = 4096
    const val MAX_TCP_DNS_BYTES = 65535
    const val RCODE_FORMERR = 1
    const val RCODE_SERVFAIL = 2
    const val RCODE_REFUSED = 5

    fun parseFirstQuestionName(query: ByteArray): String? {
      if (query.size < DNS_HEADER_BYTES) return null
      val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
      if (qdCount < 1) return null
      var offset = DNS_HEADER_BYTES
      val labels = mutableListOf<String>()
      var totalLen = 0
      while (offset < query.size) {
        val len = query[offset].toInt() and 0xFF
        if (len == 0) {
          offset++
          break
        }
        // Reject compression pointers inside question section to avoid crafted loops.
        if ((len and 0xC0) != 0 || len > 63) return null
        offset++
        if (offset + len > query.size) return null
        totalLen += len + 1
        if (totalLen > 255) return null
        labels.add(String(query, offset, len, Charsets.US_ASCII).lowercase(Locale.ROOT))
        offset += len
      }
      // Must have QTYPE (2 bytes) + QCLASS (2 bytes)
      if (offset + 4 > query.size || labels.isEmpty()) return null
      return labels.joinToString(".")
    }

    fun buildSimpleErrorResponse(query: ByteArray, rcode: Int): ByteArray? {
      if (query.size < DNS_HEADER_BYTES) return null
      var questionEnd = DNS_HEADER_BYTES
      val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
      var includeQuestion = qdCount >= 1
      if (includeQuestion) {
        while (questionEnd < query.size) {
          val len = query[questionEnd].toInt() and 0xFF
          if (len == 0) {
            questionEnd++
            break
          }
          if ((len and 0xC0) != 0 || len > 63) {
            includeQuestion = false
            break
          }
          questionEnd += 1 + len
        }
        if (includeQuestion && questionEnd + 4 <= query.size) {
          questionEnd += 4
        } else {
          includeQuestion = false
        }
      }
      val outLen = if (includeQuestion) questionEnd else DNS_HEADER_BYTES
      val out = ByteArray(outLen)
      // Copy transaction ID
      out[0] = query[0]
      out[1] = query[1]
      // QR=1, copy OPCODE & RD
      val rd = query[2].toInt() and 0x01
      val opcode = query[2].toInt() and 0x78
      out[2] = (0x80 or opcode or rd).toByte()
      // RA=0, Z=0, RCODE
      out[3] = (rcode and 0x0F).toByte()
      if (includeQuestion) {
        out[4] = 0
        out[5] = 1
        System.arraycopy(query, DNS_HEADER_BYTES, out, DNS_HEADER_BYTES, questionEnd - DNS_HEADER_BYTES)
      }
      // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0 already zeroed
      return out
    }
  }
}
