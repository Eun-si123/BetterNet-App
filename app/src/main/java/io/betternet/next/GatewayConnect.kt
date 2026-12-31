package io.betternet.next

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Dormant restricted HTTP/1.1 CONNECT test client. This single entry point
 * protects the socket, verifies the gateway TLS identity, then authenticates
 * with a bearer credential. No Android activity or VPN service calls it yet.
 * It does not provide a gateway server, DNS, TUN or general Internet routing.
 */
internal fun connectAuthenticatedTestTunnel(
    gatewayAddress: InetSocketAddress,
    gatewayName: String,
    timeoutMs: Int,
    protect: (Socket) -> Boolean,
    destinationHost: String,
    destinationPort: Int,
    bearerToken: String,
    tlsFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    bind: (Socket) -> Unit = {},
    tcpConnectBudgetMs: Int? = null,
): SSLSocket {
    require(isValidGatewayName(destinationHost)) { "Invalid test destination" }
    return connectAuthenticatedTestTunnelAuthority(
        gatewayAddress, gatewayName, timeoutMs, protect, destinationHost,
        destinationPort, bearerToken, tlsFactory, bind, tcpConnectBudgetMs
    )
}

/** Use a DNS-authorized numeric IP as CONNECT authority, not a second gateway DNS lookup. */
internal fun connectAuthenticatedPinnedIpTestTunnel(
    gatewayAddress: InetSocketAddress,
    gatewayName: String,
    timeoutMs: Int,
    protect: (Socket) -> Boolean,
    destinationIp: InetAddress,
    destinationPort: Int,
    bearerToken: String,
    tlsFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    bind: (Socket) -> Unit = {},
    tcpConnectBudgetMs: Int? = null,
): SSLSocket {
    require(destinationIp !is Inet6Address || destinationIp.scopeId == 0) {
        "Scoped IPv6 destinations are not supported"
    }
    val numericHost = if (destinationIp is Inet6Address) "[${destinationIp.hostAddress}]"
        else destinationIp.hostAddress
    return connectAuthenticatedTestTunnelAuthority(
        gatewayAddress, gatewayName, timeoutMs, protect, numericHost,
        destinationPort, bearerToken, tlsFactory, bind, tcpConnectBudgetMs
    )
}

private fun connectAuthenticatedTestTunnelAuthority(
    gatewayAddress: InetSocketAddress,
    gatewayName: String,
    timeoutMs: Int,
    protect: (Socket) -> Boolean,
    authorityHost: String,
    destinationPort: Int,
    bearerToken: String,
    tlsFactory: SSLSocketFactory,
    bind: (Socket) -> Unit,
    tcpConnectBudgetMs: Int?,
): SSLSocket {
    // Validate all untrusted request fields before opening any socket.
    require(timeoutMs in 1..10_000) { "Gateway timeout must be bounded" }
    require(destinationPort in 1..65535) { "Invalid test port" }
    // Base64url opaque tokens only; never interpolate untrusted CR/LF into HTTP.
    require(bearerToken.length in 16..256 &&
        bearerToken.all { it in 'A'..'Z' || it in 'a'..'z' ||
            it in '0'..'9' || it == '-' || it == '_' }) {
        "Invalid gateway credential"
    }
    // One attempt budget, not separate fresh timeouts for TCP, gateway TLS
    // and CONNECT. Never transmit a bearer after the shared deadline expires.
    val deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L
    val gatewayTls = connectVerifiedGatewayTls(
        gatewayAddress, gatewayName, timeoutMs, protect, tlsFactory = tlsFactory,
        bind = bind, deadlineNanos = deadlineNanos,
        tcpConnectBudgetMs = tcpConnectBudgetMs,
    )
    try {
        A1StageTrace.enter(A1FailureStage.GATEWAY_CONNECT)
        remainingResponseTimeoutMs(deadlineNanos, System.nanoTime())
        val authority = "$authorityHost:$destinationPort"
        val request = "CONNECT $authority HTTP/1.1\r\n" +
            "Host: $authority\r\n" +
            "Proxy-Authorization: Bearer $bearerToken\r\n\r\n"
        gatewayTls.outputStream.write(request.toByteArray(StandardCharsets.US_ASCII))
        gatewayTls.outputStream.flush()

        // Read exactly the CONNECT header, one byte at a time: buffered readers
        // could consume the first tunneled bytes and silently corrupt the stream.
        val header = ByteArrayOutputStream()
        val suffix = IntArray(4)
        // A per-read socket timeout alone permits an indefinitely slow response
        // (one byte before every timeout). Bound the *whole* CONNECT header.
        val responseDeadlineNanos = deadlineNanos
        while (header.size() < 8192) {
            gatewayTls.soTimeout = remainingResponseTimeoutMs(responseDeadlineNanos, System.nanoTime())
            val next = gatewayTls.inputStream.read()
            if (next < 0) throw IOException("Gateway closed before CONNECT response")
            if (next > 0x7e || (next < 0x20 && next != 0x0d && next != 0x0a && next != 0x09)) {
                throw IOException("Invalid gateway response")
            }
            header.write(next)
            suffix[0] = suffix[1]
            suffix[1] = suffix[2]
            suffix[2] = suffix[3]
            suffix[3] = next
            if (header.size() >= 4 && suffix.contentEquals(intArrayOf(13, 10, 13, 10))) {
                val lines = String(header.toByteArray(), StandardCharsets.US_ASCII)
                    .dropLast(4).split("\r\n")
                if (!lines[0].matches(Regex("HTTP/1\\.1 200(?: [ -~]*)?"))) {
                    // Only the numeric status is echoed; e.g. 403 = token or
                    // target not allowed by the gateway, 502 = upstream failed.
                    val status = Regex("HTTP/1\\.[01] ([0-9]{3})").find(lines[0])?.groupValues?.get(1)
                    throw IOException("Gateway CONNECT rejected: HTTP ${status ?: "(malformed status)"}")
                }
                for (line in lines.drop(1)) {
                    val colon = line.indexOf(':')
                    if (colon <= 0 || line.substring(0, colon).any {
                        !it.isLetterOrDigit() && it != '-'
                    } || line.substring(colon + 1).any { it == '\r' || it == '\n' }) {
                        throw IOException("Invalid gateway response header")
                    }
                    if (line.substring(0, colon).equals("Content-Length", true) ||
                        line.substring(0, colon).equals("Transfer-Encoding", true)) {
                        throw IOException("Unexpected CONNECT response body")
                    }
                }
                // Parsing after a slow final read cannot silently accept an
                // expired CONNECT. The deadline does not limit subsequent
                // authenticated tunnel reads after successful establishment.
                remainingResponseTimeoutMs(deadlineNanos, System.nanoTime())
                gatewayTls.soTimeout = timeoutMs
                return gatewayTls
            }
        }
        throw IOException("Gateway CONNECT response exceeds limit")
    } catch (failure: Throwable) {
        try { gatewayTls.close() } catch (closeFailure: Throwable) {
            if (closeFailure !== failure) failure.addSuppressed(closeFailure)
        }
        throw failure
    }
}

/** Monotonic shared gateway budget; ceil milliseconds so positive time never becomes zero. */
internal fun remainingResponseTimeoutMs(deadlineNanos: Long, nowNanos: Long): Int {
    val remainingNanos = deadlineNanos - nowNanos
    if (remainingNanos <= 0) throw SocketTimeoutException("Gateway connection deadline exceeded")
    return (remainingNanos / 1_000_000L + if (remainingNanos % 1_000_000L == 0L) 0L else 1L)
        .coerceIn(1L, 10_000L).toInt()
}
