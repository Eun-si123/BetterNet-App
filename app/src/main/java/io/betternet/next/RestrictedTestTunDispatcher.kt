package io.betternet.next

import java.io.ByteArrayInputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/** Consecutive failed gateway flows after which the test stops instead of
 * spending the credential on further attempts. */
internal const val DEFAULT_MAX_CONSECUTIVE_FLOW_FAILURES = 4

/** The restricted test stopped because gateway flows kept failing. */
internal class RestrictedGatewayFlowFailureLimit(count: Int, cause: Throwable) :
    IOException("$count gateway flows failed in a row", cause)

/** Remembers whether a write to the TUN itself failed (fatal), as opposed to
 * a gateway-side failure of one flow (recoverable). */
private class TunWriteGuard(private val output: OutputStream) : OutputStream() {
    var failed = false
        private set
    private inline fun guard(action: () -> Unit) {
        try { action() } catch (failure: Exception) { failed = true; throw failure }
    }
    override fun write(value: Int) = guard { output.write(value) }
    override fun write(bytes: ByteArray, offset: Int, length: Int) =
        guard { output.write(bytes, offset, length) }
    override fun flush() = guard { output.flush() }
}

/**
 * Dormant, single-threaded packet dispatcher for one selected-app test TUN.
 * The caller owns OS consent, the TUN descriptor, protected/bound TLS sockets,
 * gateway credentials, and serialized scheduling. Neither callback may use a
 * network path unless its own authentication and authorization gates pass.
 *
 * The DNS callback must write a correlated, approved reply to the TUN before
 * returning its binding; the TCP callback must create an authenticated CONNECT
 * bridge and deliver the initial SYN-ACK before returning. This class never
 * activates a VPN or opens a socket itself.
 *
 * An I/O failure on the gateway side of ONE flow (a DNS query or an HTTPS
 * connection: gateway DNS/TCP/TLS, CONNECT, DNS-over-TLS, relay) ends only
 * that flow and is reported to [onFlowFailure]; the app may retry with a
 * fresh DNS grant. A TUN read/write failure, the TUN byte budget, failed
 * revalidation (non-I/O exceptions) or [maxConsecutiveFlowFailures] failed
 * flows in a row still stop the whole test.
 */
internal class RestrictedTestTunDispatcher(
    private val plan: RestrictedTestTunPlan,
    private val exchangeDns: (TunIngressResult.Packet, OutputStream) -> DnsDestinationBinding?,
    private val connectTcp: (DnsDestinationBinding, TunIngressResult.Packet, OutputStream, Long) -> OfflineTcpTunBridge,
    private val onFlowFailure: (Throwable, A1FailureStage?) -> Unit = { _, _ -> },
    private val maxConsecutiveFlowFailures: Int = DEFAULT_MAX_CONSECUTIVE_FLOW_FAILURES,
) : Closeable {
    init { require(maxConsecutiveFlowFailures in 1..16) }
    private var closed = false
    private var binding: DnsDestinationBinding? = null
    private var bridge: OfflineTcpTunBridge? = null
    private var consecutiveFlowFailures = 0

    /** Run one flow step; null means it failed on the gateway side and was reported. */
    private inline fun <T> flowLocal(
        tun: TunWriteGuard, stage: A1FailureStage, action: () -> T,
    ): T? {
        A1StageTrace.enter(stage)
        return try {
            action()
        } catch (failure: IOException) {
            if (tun.failed || failure is RestrictedTunByteBudgetExceeded) throw failure
            consecutiveFlowFailures++
            if (consecutiveFlowFailures >= maxConsecutiveFlowFailures) {
                throw RestrictedGatewayFlowFailureLimit(consecutiveFlowFailures, failure)
            }
            onFlowFailure(failure, A1StageTrace.last())
            null
        }
    }

    /**
     * Called even when a bounded TUN poll finds no datagram. Otherwise a
     * quiescent TUN can retain an expired authenticated gateway indefinitely.
     * All dispatcher calls remain serialized on the session owner thread.
     */
    fun expireIdleFlow(nowMillis: Long) {
        if (!closed && bridge?.retireIfFlowEnded(nowMillis) == true) bridge = null
    }

    /** Returns false on EOF or terminal failure; rejected packets have no side effects. */
    fun pumpOneTunPacket(input: InputStream, output: OutputStream, nowMillis: Long): Boolean {
        if (closed) return false
        try {
            // Even unrelated/unsupported packets must not prolong an expired
            // authenticated gateway lease or prevent its socket from closing.
            expireIdleFlow(nowMillis)
            val ingress = readOneTunDatagram(input, plan.mtu)
            if (ingress === TunIngressResult.EndOfStream) {
                close()
                return false
            }
            if (ingress !is TunIngressResult.Packet) return true
            val h = ingress.header
            // Exact source and route checks precede either callback, including
            // gateway credential use. No default route or unrelated app fallback.
            if (h.source != plan.clientAddress) return true
            val tun = TunWriteGuard(output)
            when {
                h.protocol == 17 && h.destination == plan.virtualDnsAddress &&
                    h.destinationPort == 53 && bridge == null -> {
                    // A same-name A/AAAA lookup for the *other* family is
                    // common during browser resolution. It grants nothing new
                    // and must not erase an existing unconsumed, unexpired
                    // authenticated A/AAAA authorization. Other rejected,
                    // unrelated or malformed DNS queries revoke it as before.
                    val prior = binding
                    binding = null
                    val preserve = prior != null &&
                        isComplementaryAddressDnsQuery(ingress, prior, nowMillis)
                    val approved = flowLocal(tun, A1FailureStage.GATEWAY_DNS) {
                        exchangeDns(ingress, tun)
                    }
                    if (approved != null &&
                        approved.addresses.all { it in plan.allowedHttpsAddresses }) {
                        // A DNS answer alone does not reset the failure count:
                        // only a working HTTPS tunnel does, so a gateway that
                        // answers DNS but keeps failing CONNECT still stops.
                        binding = approved
                    } else if (preserve) binding = prior
                }
                h.protocol == 6 && h.destination in plan.allowedHttpsAddresses &&
                    h.destinationPort == 443 -> {
                    val active = bridge
                    if (active != null) {
                        val open = flowLocal(tun, A1FailureStage.RELAY) {
                            active.pumpOneTunPacket(ByteArrayInputStream(ingress.bytes), tun, nowMillis)
                        }
                        if (open != true) {
                            // A failed bridge already closed itself; close() is idempotent.
                            if (open == false) active.close()
                            bridge = null
                        }
                    } else {
                        val approved = binding
                        if (approved != null && approved.allows(ingress, nowMillis) &&
                            buildTcpSynAck(ingress, 0L, plan.mtu) != null) {
                            // Only a fully validated SYN consumes the DNS grant.
                            // A malformed SYN must not trigger gateway credentials
                            // or prevent the app from retrying with a valid SYN.
                            // Single use once an actual CONNECT dial is attempted.
                            binding = null
                            bridge = flowLocal(tun, A1FailureStage.GATEWAY_DNS) {
                                connectTcp(approved, ingress, tun, nowMillis)
                            }?.also { consecutiveFlowFailures = 0 }
                        }
                    }
                }
            }
            return true
        } catch (failure: Exception) {
            try { close() } catch (closeFailure: Exception) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
            throw failure
        }
    }

    /** Caller must schedule bounded gateway reads, not block the TUN reader indefinitely. */
    fun pumpOneGatewayReply(output: OutputStream, nowMillis: Long): Boolean =
        pumpOneGatewayReply(output) { nowMillis }

    internal fun pumpOneGatewayReply(output: OutputStream, nowMillis: () -> Long): Boolean = try {
        pumpBridge(output) { active, tun -> active.pumpOneGatewayReply(tun, nowMillis) }
    } catch (failure: Exception) {
        try { close() } catch (closeFailure: Exception) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
        throw failure
    }

    fun pumpPendingRetry(output: OutputStream, nowMillis: Long): Boolean = try {
        pumpBridge(output) { active, tun -> active.pumpPendingRetry(tun, nowMillis) }
    } catch (failure: Exception) {
        try { close() } catch (closeFailure: Exception) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
        throw failure
    }

    private inline fun pumpBridge(
        output: OutputStream, step: (OfflineTcpTunBridge, OutputStream) -> Boolean,
    ): Boolean {
        val active = bridge
        if (closed || active == null) return false
        val tun = TunWriteGuard(output)
        val emitted = flowLocal(tun, A1FailureStage.RELAY) { step(active, tun) }
        if (emitted == null) {
            if (bridge === active) bridge = null
            return false
        }
        if (emitted) consecutiveFlowFailures = 0
        return emitted
    }

    override fun close() {
        if (closed) return
        closed = true
        binding = null
        val active = bridge
        bridge = null
        active?.close()
    }
}
