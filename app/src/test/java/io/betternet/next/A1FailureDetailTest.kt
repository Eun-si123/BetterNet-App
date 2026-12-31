package io.betternet.next

import org.junit.Assert.*
import org.junit.Test

/** Pure JVM: failure text shown on screen must not carry secrets or addresses. */
class A1FailureDetailTest {
    @Test fun sanitizeRemovesAddressesButKeepsPortsAndClassNames() {
        val text = A1FailureDetail.sanitize(
            "failed to connect to /104.20.23.154 (port 443) from /10.0.0.2 (port 50000) " +
                "and [2606:4700::6812:179a]:443, token tok_ABCDEFGHIJKLMNOP",
            secrets = listOf("tok_ABCDEFGHIJKLMNOP"), hostNames = emptyList())
        assertEquals("failed to connect to /<ip> (port 443) from /<ip> (port 50000) " +
            "and <ip>:443, token <redacted>", text)
    }

    @Test fun causeChainIsBoundedAndCyclesTerminate() {
        val inner = java.io.EOFException("DNS-over-TLS response truncated")
        val outer = java.io.IOException("wrapper", inner)
        inner.initCause(outer) // pathological cycle
        val detail = A1FailureDetail.of(outer, A1FailureStage.DNS_EXCHANGE)
        assertEquals("IOException: wrapper <- EOFException: DNS-over-TLS response truncated", detail.summary)
        assertEquals("DNS_EXCHANGE: " + detail.summary, detail.toString())
    }

    @Test fun controlCharactersAndLongMessagesAreFlattened() {
        val detail = A1FailureDetail.of(IllegalStateException("a\r\nb\u0000" + "x".repeat(400)), null)
        assertFalse(detail.summary.contains('\n'))
        assertTrue(detail.summary.length <= 243)
    }

    @Test fun stageTraceKeepsTheLastStageOnThisThreadOnly() {
        A1StageTrace.reset()
        A1StageTrace.enter(A1FailureStage.GATEWAY_TLS)
        var other: A1FailureStage? = A1FailureStage.UNKNOWN
        Thread { other = A1StageTrace.last() }.apply { start(); join() }
        assertEquals(A1FailureStage.GATEWAY_TLS, A1StageTrace.last())
        assertNull(other)
        A1StageTrace.reset()
        assertNull(A1StageTrace.last())
    }

    @Test fun gatewayAddressAndTokenParsingForTheSetupForm() {
        assertEquals("gw.example.net" to 59443, parseGatewayAddress("gw.example.net:59443"))
        assertEquals("gw.example.net" to 443, parseGatewayAddress("gw.example.net"))
        for (bad in listOf("", ":443", "gw.example.net:", "gw.example.net:0", "gw.example.net:70000",
            "gw.example.net:44a", "https://gw.example.net", "gw example.net:443")) {
            assertNull(bad, parseGatewayAddress(bad))
        }
        assertTrue(isValidTestToken("abcdefghijklmnop"))
        assertFalse(isValidTestToken("short"))
        assertFalse(isValidTestToken("abcdefghijklmnop\r\n"))
    }
}
