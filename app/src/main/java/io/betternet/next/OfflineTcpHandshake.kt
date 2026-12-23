package io.betternet.next

import java.io.InputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.io.OutputStream

/**
 * Bounded, offline handshake bookkeeping for exactly one TCP/443 TUN flow.
 * This does not open a socket or establish a VPN. The caller must supply a
 * previously authenticated, protected CONNECT stream before forwarding bytes.
 * The SYN-ACK defaults to a zero receive window. A caller may explicitly opt
 * into a maximum 1024-byte, one-segment offline staging window; it may
 * reopen the same bounded window only after a successful tunnel write/flush.
 * That is local acceptance, NOT proof of remote delivery.
 * Caller supplies a fresh unpredictable server ISN and monotonic time.
 */
internal class OfflineTcpHandshake(private val lifetimeMillis: Long = 15_000L) {
    init { require(lifetimeMillis in 1..60_000L) }

    private data class Flow(
        val source: java.net.InetAddress,
        val destination: java.net.InetAddress,
        val sourcePort: Int,
        val destinationPort: Int,
        val clientNext: Long,
        val serverNext: Long,
        val maxServerPayloadBytes: Int,
        val startedAt: Long,
    )

    private var flow: Flow? = null
    private var acked = false
    private var pendingResponseBytes = 0
    private var serverFinPending = false
    private var serverHalfClosed = false
    private var pendingResponsePacket: ByteArray? = null
    private var responseSentAt = -1L
    private var responseRetries = 0
    private var pendingClientPayload: ByteArray? = null
    // Keep only the last successfully flushed segment (<= 1024 bytes).
    // A lost TUN ACK can be retransmitted without duplicating gateway writes.
    private data class ForwardedSegment(val sequence: Long, val payload: ByteArray)
    private var lastForwardedSegment: ForwardedSegment? = null
    private var receiveWindow = 0
    // Peer receive capacity is independent of the small window WE advertise.
    // Our SYN-ACK does not negotiate window scaling, so this is unscaled.
    private var peerReceiveWindow = 0
    private var clientHalfClosed = false
    private var clientFinOriginalAck = -1L
    private var lastSeenAt = -1L

    fun begin(syn: TunIngressResult.Packet, serverIsn: Long, mtu: Int, nowMillis: Long,
              clientWindow: Int = 0): ByteArray? {
        if (nowMillis < 0) return null
        expire(nowMillis)
        if (flow != null) return null // One flow, no duplicate SYN-ACK or replacement.
        if (clientWindow !in 0..1024) return null
        val synAck = buildTcpSynAck(syn, serverIsn, mtu, clientWindow) ?: return null
        // Never trust the caller-supplied header; the builder already validated
        // the complete packet and its checksum, so parse the same bytes again.
        val header = parseTunPacketHeader(syn.bytes, syn.bytes.size) ?: return null
        val offset = header.transportOffset
        val ipBytes = if (header.ipVersion == 4) 20 else 40
        val peerMss = peerMssFromValidatedSyn(syn.bytes, offset + 20,
            offset + header.transportHeaderBytes, if (header.ipVersion == 4) 536 else 1220)
        flow = Flow(
            header.source, header.destination, header.sourcePort, header.destinationPort,
            (read32(syn.bytes, offset + 4) + 1) and 0xffff_ffffL,
            (serverIsn + 1) and 0xffff_ffffL,
            minOf(peerMss, 1460, mtu - ipBytes - 20), nowMillis,
        )
        acked = false
        pendingResponseBytes = 0
        serverFinPending = false
        serverHalfClosed = false
        pendingResponsePacket = null
        responseSentAt = -1L
        responseRetries = 0
        pendingClientPayload = null
        lastForwardedSegment = null
        receiveWindow = clientWindow
        peerReceiveWindow = read16(syn.bytes, offset + 14)
        clientHalfClosed = false
        clientFinOriginalAck = -1L
        lastSeenAt = nowMillis
        return synAck
    }

    /** Accept only the exact, payload-free third handshake ACK. */
    fun acceptFinalAck(packet: TunIngressResult.Packet, nowMillis: Long): Boolean {
        expire(nowMillis)
        val expected = flow ?: return false
        if (acked) return false
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return false
        if (header.protocol != 6 || header.source != expected.source ||
            header.destination != expected.destination ||
            header.sourcePort != expected.sourcePort ||
            header.destinationPort != expected.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return false
        val offset = header.transportOffset
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (bytes[offset + 13].toInt() and 255) != 0x10 ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != expected.clientNext ||
            read32(bytes, offset + 8) != expected.serverNext) return false
        acked = true
        peerReceiveWindow = read16(bytes, offset + 14)
        return true
    }

    /**
     * Stage exactly one in-order client payload without acknowledging it.
     * The returned bytes are a defensive copy; only forwardStagedClientPayload
     * can advance the ACK after a successful write to a caller-owned stream.
     */
    fun stageClientPayload(packet: TunIngressResult.Packet, nowMillis: Long): ByteArray? {
        expire(nowMillis)
        val current = flow ?: return null
        if (!acked || clientHalfClosed || serverFinPending ||
            receiveWindow == 0 || pendingClientPayload != null) return null
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return null
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20) return null
        val offset = header.transportOffset
        val count = bytes.size - offset - 20
        val flags = bytes[offset + 13].toInt() and 255
        // The two TCP directions advance independently: client data can
        // cross a still-unacknowledged server response. Accept either the
        // current cumulative ACK or an exact ACK of that one response.
        // Partial/future ACKs remain unsupported. Only a validated full ACK
        // may retire the retry slot. A pending FIN is still excluded.
        val expectedAck = (current.serverNext + pendingResponseBytes) and 0xffff_ffffL
        val acknowledgement = read32(bytes, offset + 8)
        if (count !in 1..receiveWindow ||
            (bytes[offset + 12].toInt() and 15) != 0 ||
            (flags != 0x10 && flags != 0x18) ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != current.clientNext ||
            (acknowledgement != current.serverNext &&
                acknowledgement != expectedAck)) return null
        val staged = bytes.copyOfRange(offset + 20, bytes.size)
        if (pendingResponseBytes != 0 && acknowledgement == expectedAck) {
            flow = current.copy(serverNext = expectedAck)
            pendingResponseBytes = 0
            pendingResponsePacket = null
            responseSentAt = -1L
            responseRetries = 0
        }
        peerReceiveWindow = read16(bytes, offset + 14)
        pendingClientPayload = staged
        return staged.copyOf()
    }

    /**
     * Forward one staged segment to a caller-provided authenticated CONNECT
     * tunnel's raw output stream (NOT a separately terminated destination TLS
     * socket). Only then emit an ACK. A successful write/flush is local transport
     * acceptance, not proof that the destination received the bytes.
     *
     * If the write or flush fails, the segment may have been partly transmitted:
     * close the stream and discard the flow instead of risking a duplicate write.
     * The caller still owns closing the associated tunnel on normal completion.
     * nextReceiveWindow is explicitly opt-in: only reopen the bounded client
     * window if the authenticated stream is ready for another segment.
     */
    fun forwardStagedClientPayload(
        tunnelOutput: OutputStream, nowMillis: Long, nextReceiveWindow: Int = 0,
    ): ByteArray? {
        require(nextReceiveWindow in 0..1024) { "Receive window must be bounded" }
        expire(nowMillis)
        val current = flow ?: return null
        val payload = pendingClientPayload ?: return null
        val next = (current.clientNext + payload.size) and 0xffff_ffffL
        val ack = buildTcpDeliveryAck(
            current.destination, current.source,
            current.destinationPort, current.sourcePort,
            (current.serverNext + pendingResponseBytes) and 0xffff_ffffL,
            next, nextReceiveWindow,
        ) ?: return null
        try {
            tunnelOutput.write(payload)
            tunnelOutput.flush()
        } catch (failure: Exception) {
            close()
            try { tunnelOutput.close() } catch (closeFailure: Exception) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
            throw failure
        }
        flow = current.copy(clientNext = next)
        lastForwardedSegment = ForwardedSegment(current.clientNext, payload.copyOf())
        pendingClientPayload = null
        receiveWindow = nextReceiveWindow
        return ack
    }

    /**
     * Re-ACK only an exact replay of the most recently flushed client segment.
     * The first ACK might have been lost on the virtual link. Never write the
     * payload upstream again; require the original tuple, checksum, sequence,
     * acknowledgement and bytes to match. This does not accept overlaps,
     * out-of-order data or a new client payload.
     */
    fun acknowledgeForwardedReplay(packet: TunIngressResult.Packet, nowMillis: Long): ByteArray? {
        expire(nowMillis)
        val current = flow ?: return null
        val previous = lastForwardedSegment ?: return null
        if (!acked || clientHalfClosed || serverFinPending ||
            pendingClientPayload != null) return null
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return null
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20) return null
        val offset = header.transportOffset
        val flags = bytes[offset + 13].toInt() and 255
        val acknowledgement = read32(bytes, offset + 8)
        // A retransmission of already-forwarded client bytes may also ACK the
        // one outstanding server response. Validate the exact replay first;
        // never forward it upstream again or retire a response on a bad ACK.
        val pendingAck = (current.serverNext + pendingResponseBytes) and 0xffff_ffffL
        val acknowledgesResponse = pendingResponseBytes != 0 && acknowledgement == pendingAck
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (flags != 0x10 && flags != 0x18) ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != previous.sequence ||
            (acknowledgement != current.serverNext && !acknowledgesResponse) ||
            ((previous.sequence + previous.payload.size) and 0xffff_ffffL) != current.clientNext ||
            !bytes.copyOfRange(offset + 20, bytes.size).contentEquals(previous.payload)) return null
        val reply = buildTcpDeliveryAck(
            current.destination, current.source,
            current.destinationPort, current.sourcePort,
            pendingAck, current.clientNext, receiveWindow,
        ) ?: return null
        if (acknowledgesResponse) {
            flow = current.copy(serverNext = acknowledgement)
            pendingResponseBytes = 0
            pendingResponsePacket = null
            responseSentAt = -1L
            responseRetries = 0
        }
        peerReceiveWindow = read16(bytes, offset + 14)
        return reply
    }

    /**
     * Prepare at most one bounded outbound TCP data segment after the handshake.
     * A future gateway controller must own delivery/retransmission before use.
     * Client application bytes are only accepted when a bounded window was
     * explicitly advertised by the caller after a successful tunnel write.
     */
    fun offerResponse(payload: ByteArray, mtu: Int, nowMillis: Long): ByteArray? {
        expire(nowMillis)
        val current = flow ?: return null
        if (!acked || serverFinPending || serverHalfClosed ||
            pendingResponseBytes != 0 || pendingClientPayload != null ||
            payload.isEmpty() || payload.size > current.maxServerPayloadBytes ||
            payload.size > peerReceiveWindow) return null
        val reply = buildTcpDataReply(
            current.destination, current.source,
            current.destinationPort, current.sourcePort,
            current.serverNext, current.clientNext, payload, mtu, receiveWindow,
        ) ?: return null
        pendingResponseBytes = payload.size
        pendingResponsePacket = reply.copyOf()
        responseSentAt = nowMillis
        responseRetries = 0
        return reply
    }

    /**
     * Reissue only the exact unacknowledged server segment. A caller must
     * serialize writes to TUN and schedule retries using monotonic time.
     * Exponential backoff (500/1000/2000 ms), three retries maximum; never
     * reread the gateway stream or advance the server sequence on a retry.
     * The fixed flow lease still bounds total lifetime.
     */
    fun retryPendingResponse(nowMillis: Long): ByteArray? {
        expire(nowMillis)
        if (!acked || (pendingResponseBytes == 0 && !serverFinPending) ||
            responseRetries >= 3) return null
        val packet = pendingResponsePacket ?: return null
        val delayMillis = 500L shl responseRetries
        if (nowMillis - responseSentAt < delayMillis) return null
        responseRetries++
        responseSentAt = nowMillis
        return packet.copyOf()
    }

    /**
     * Read at most one MTU-sized segment from a caller-owned, authenticated
     * CONNECT tunnel and prepare its TUN reply. Never consume stream bytes if
     * the flow cannot accept another unacknowledged response segment.
     *
     * The caller must configure a short, bounded socket read timeout and
     * serialize access to this offline flow. A read timeout means no gateway
     * bytes are ready yet: retain the flow so the owner can pump TUN packets
     * and retries before polling the gateway again. The fixed flow lease still
     * expires even if the peer never responds. Other read failures retire the
     * flow; a zero-byte read does not advance it. Clean EOF produces a FIN packet,
     * which must be acknowledged before the flow can finish; no VPN is created.
     * This class does not own the tunnel: EOF never closes tunnelInput, because
     * closing a TLS/TCP input stream tears down the whole caller-owned socket
     * and would break a later client FIN's upstream half-close. The caller's
     * onClose callback releases the socket once the flow truly finishes.
     */
    fun readTunnelResponse(tunnelInput: InputStream, mtu: Int, nowMillis: Long): ByteArray? =
        readTunnelResponse(tunnelInput, mtu) { nowMillis }

    /** Sample again after the potentially blocking gateway read. */
    internal fun readTunnelResponse(
        tunnelInput: InputStream, mtu: Int, nowMillis: () -> Long,
    ): ByteArray? {
        require(mtu in 1280..9000) { "TUN MTU must support IPv6 and be bounded" }
        expire(nowMillis())
        val current = flow ?: return null
        if (!acked || serverFinPending || serverHalfClosed ||
            pendingResponseBytes != 0 || pendingClientPayload != null) return null
        val ipBytes = if (current.source.address.size == 4) 20 else 40
        // Never consume bytes that cannot fit in the peer's advertised window:
        // an authenticated gateway stream cannot be un-read after a large read.
        val permitted = minOf(current.maxServerPayloadBytes, mtu - ipBytes - 20,
            peerReceiveWindow)
        if (permitted == 0) return null
        val buffer = ByteArray(permitted)
        val read = try {
            tunnelInput.read(buffer, 0, buffer.size)
        } catch (_: SocketTimeoutException) {
            // A timed-out read can cross the fixed flow lease. Retire it using
            // the clock AFTER the wait, not the stale pre-read timestamp.
            expire(nowMillis())
            return null
        } catch (failure: IOException) {
            close()
            try { tunnelInput.close() } catch (closeFailure: IOException) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
            throw failure
        }
        // Gateway reads can block for 200ms or longer in offline tests.
        // Never emit stale response bytes or a FIN after the flow deadline.
        val completedAt = nowMillis()
        expire(completedAt)
        if (flow == null) return null
        if (read < 0) {
            // EOF closes only the gateway-to-client half, not the client's TCP
            // half. Never close tunnelInput here: the caller owns the tunnel
            // (closing an SSLSocket input stream closes the whole socket) and
            // releases it through onClose after the client FIN is handled.
            // Do not send a FIN if the flow expired or state is inconsistent.
            val fin = buildTcpFinAck(
                current.destination, current.source,
                current.destinationPort, current.sourcePort,
                current.serverNext, current.clientNext,
            ) ?: run { close(); return null }
            serverFinPending = true
            pendingResponsePacket = fin.copyOf()
            responseSentAt = completedAt
            responseRetries = 0
            return fin
        }
        if (read == 0) {
            // InputStream must make progress for a nonempty buffer. A broken
            // upstream must not leave the packet pump busy-looping indefinitely.
            val failure = IOException("Gateway stream returned zero bytes")
            close()
            try { tunnelInput.close() } catch (closeFailure: IOException) {
                if (closeFailure !== failure) failure.addSuppressed(closeFailure)
            }
            throw failure
        }
        return offerResponse(buffer.copyOf(read), mtu, completedAt)
    }

    /** Advance the server sequence only on an exact, checksummed peer ACK. */
    fun acceptResponseAck(packet: TunIngressResult.Packet, nowMillis: Long): Boolean {
        expire(nowMillis)
        val current = flow ?: return false
        if (!acked || (pendingResponseBytes == 0 && !serverFinPending)) return false
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return false
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return false
        val offset = header.transportOffset
        val consumed = pendingResponseBytes + (if (serverFinPending) 1 else 0)
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (bytes[offset + 13].toInt() and 255) != 0x10 ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != current.clientNext ||
            read32(bytes, offset + 8) !=
                ((current.serverNext + consumed) and 0xffff_ffffL)) return false
        flow = current.copy(serverNext = (current.serverNext + consumed) and 0xffff_ffffL)
        peerReceiveWindow = read16(bytes, offset + 14)
        pendingResponseBytes = 0
        if (serverFinPending) serverHalfClosed = true
        serverFinPending = false
        pendingResponsePacket = null
        responseSentAt = -1L
        responseRetries = 0
        if (serverHalfClosed && clientHalfClosed) close()
        return true
    }

    /**
     * A zero-window peer may reopen its receive window with a pure ACK even
     * when no response is pending. Require the exact tuple, sequence and ACK;
     * malformed or stale packets cannot grant additional send credit.
     */
    fun acceptWindowUpdate(packet: TunIngressResult.Packet, nowMillis: Long): Boolean {
        expire(nowMillis)
        val current = flow ?: return false
        if (!acked || serverFinPending || serverHalfClosed ||
            pendingResponseBytes != 0 || pendingClientPayload != null) return false
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return false
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return false
        val offset = header.transportOffset
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (bytes[offset + 13].toInt() and 255) != 0x10 ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != current.clientNext ||
            read32(bytes, offset + 8) != current.serverNext) return false
        peerReceiveWindow = read16(bytes, offset + 14)
        return true
    }

    /**
     * Accept a payload-free FIN only after the authenticated tunnel's writer
     * has completed a caller-supplied upstream half-close. A plain TLS output
     * stream close is NOT automatically a safe half-close; the caller must
     * provide transport-specific semantics. This offline controller does not
     * own the tunnel or emit anything to TUN.
     *
     * Pending client payloads are rejected. A FIN|ACK may acknowledge the
     * exact outstanding server response, or a pending server FIN (one sequence
     * number), in the same packet; commit that ACK only after upstream
     * half-close succeeds. Stale/partial ACKs cannot discard an unacknowledged
     * response. A rejected FIN must not invoke the callback. On upstream
     * failure, retire the flow without a misleading FIN ACK. Serialize all calls.
     */
    fun acceptClientFin(
        packet: TunIngressResult.Packet, nowMillis: Long, halfCloseUpstream: () -> Unit,
    ): ByteArray? {
        expire(nowMillis)
        val current = flow ?: return null
        if (!acked || clientHalfClosed || pendingClientPayload != null) return null
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return null
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return null
        val offset = header.transportOffset
        // A combined FIN|ACK may also acknowledge a pending server FIN; that
        // FIN consumed one server sequence number before this client FIN arrived.
        val serverFinConsumed = if (serverFinPending) 1 else 0
        val acknowledgedServerNext =
            (current.serverNext + pendingResponseBytes + serverFinConsumed) and 0xffff_ffffL
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (bytes[offset + 13].toInt() and 255) != 0x11 || // FIN | ACK only.
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != current.clientNext ||
            read32(bytes, offset + 8) != acknowledgedServerNext) return null
        val next = (current.clientNext + 1) and 0xffff_ffffL
        val ack = buildTcpDeliveryAck(
            current.destination, current.source,
            current.destinationPort, current.sourcePort,
            acknowledgedServerNext, next, 0,
        ) ?: return null
        try {
            halfCloseUpstream()
        } catch (failure: Exception) {
            close()
            throw failure
        }
        flow = current.copy(clientNext = next, serverNext = acknowledgedServerNext)
        if (pendingResponseBytes != 0 || serverFinPending) {
            pendingResponseBytes = 0
            pendingResponsePacket = null
            responseSentAt = -1L
            responseRetries = 0
        }
        if (serverFinPending) {
            serverFinPending = false
            serverHalfClosed = true
        }
        clientHalfClosed = true
        clientFinOriginalAck = acknowledgedServerNext
        receiveWindow = 0
        if (serverHalfClosed) close()
        return ack
    }

    /**
     * A lost FIN ACK must not strand the selected app in FIN-WAIT. Re-ACK a
     * checksummed replay of the exact FIN sequence without half-closing the
     * authenticated gateway a second time or accepting any new client bytes.
     * The peer may still carry its original server ACK after later responses.
     */
    fun acknowledgeClientFinReplay(packet: TunIngressResult.Packet, nowMillis: Long): ByteArray? {
        expire(nowMillis)
        val current = flow ?: return null
        if (!acked || !clientHalfClosed) return null
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return null
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return null
        val offset = header.transportOffset
        val acknowledgement = read32(bytes, offset + 8)
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            (bytes[offset + 13].toInt() and 255) != 0x11 ||
            read16(bytes, offset + 18) != 0 ||
            read32(bytes, offset + 4) != ((current.clientNext - 1) and 0xffff_ffffL) ||
            (acknowledgement != clientFinOriginalAck &&
                acknowledgement != current.serverNext)) return null
        return buildTcpDeliveryAck(
            current.destination, current.source,
            current.destinationPort, current.sourcePort,
            current.serverNext, current.clientNext, 0,
        )
    }

    /**
     * Retire only an exact, checksummed client RST for the established tuple.
     * A forged/stale RST must not discard a live flow. No RST is generated or
     * sent to the network by this offline controller.
     */
    fun acceptClientReset(packet: TunIngressResult.Packet, nowMillis: Long): Boolean {
        expire(nowMillis)
        val current = flow ?: return false
        if (!acked) return false
        val bytes = packet.bytes
        val header = parseTunPacketHeader(bytes, bytes.size) ?: return false
        if (header.protocol != 6 || header.source != current.source ||
            header.destination != current.destination ||
            header.sourcePort != current.sourcePort ||
            header.destinationPort != current.destinationPort ||
            header.transportHeaderBytes != 20 ||
            header.transportOffset + 20 != bytes.size) return false
        val offset = header.transportOffset
        val flags = bytes[offset + 13].toInt() and 255
        val acknowledgement = read32(bytes, offset + 8)
        val expectedPendingAck = (current.serverNext + pendingResponseBytes +
            (if (serverFinPending) 1 else 0)) and 0xffff_ffffL
        if ((bytes[offset + 12].toInt() and 15) != 0 ||
            read16(bytes, offset + 18) != 0 ||
            flags != 0x14 || // RST | ACK; no SYN/FIN/PSH/ECN/NS.
            read32(bytes, offset + 4) != current.clientNext ||
            (acknowledgement != current.serverNext &&
                acknowledgement != expectedPendingAck)) return false
        close()
        return true
    }

    fun isEstablished(nowMillis: Long): Boolean {
        expire(nowMillis)
        return acked
    }

    /** A completed or expired flow must release its caller-owned gateway socket. */
    fun hasLiveFlow(nowMillis: Long): Boolean {
        expire(nowMillis)
        return flow != null
    }

    fun close() {
        flow = null
        acked = false
        pendingResponseBytes = 0
        serverFinPending = false
        serverHalfClosed = false
        pendingResponsePacket = null
        responseSentAt = -1L
        responseRetries = 0
        pendingClientPayload = null
        lastForwardedSegment = null
        receiveWindow = 0
        peerReceiveWindow = 0
        clientHalfClosed = false
        clientFinOriginalAck = -1L
        lastSeenAt = -1L
    }

    private fun expire(nowMillis: Long) {
        val current = flow ?: return
        // Reject rollback relative to the most recent operation, not merely
        // the initial SYN. The lease also has a fixed absolute deadline.
        if (nowMillis < lastSeenAt || nowMillis - current.startedAt >= lifetimeMillis) {
            close()
        } else {
            lastSeenAt = nowMillis
        }
    }

    /** The SYN-ACK builder already checked the option TLVs. Use the smallest
     * advertised MSS if duplicated; RFC defaults apply when no MSS was sent.
     * Never emit a segment larger than the peer promised to receive.
     */
    private fun peerMssFromValidatedSyn(
        bytes: ByteArray, start: Int, end: Int, defaultMss: Int,
    ): Int {
        var at = start
        var advertised: Int? = null
        while (at < end) {
            when (val kind = bytes[at].toInt() and 255) {
                0 -> break
                1 -> at++
                else -> {
                    val length = bytes[at + 1].toInt() and 255
                    if (kind == 2) {
                        val value = read16(bytes, at + 2)
                        advertised = minOf(advertised ?: value, value)
                    }
                    at += length
                }
            }
        }
        return advertised ?: defaultMss
    }

    private fun read16(bytes: ByteArray, at: Int): Int =
        ((bytes[at].toInt() and 255) shl 8) or (bytes[at + 1].toInt() and 255)

    private fun read32(bytes: ByteArray, at: Int): Long =
        (read16(bytes, at).toLong() shl 16) or read16(bytes, at + 2).toLong()
}
