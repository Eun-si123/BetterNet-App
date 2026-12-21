package io.betternet.next

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbeLifecycleTest {
    @Test fun currentScreenAndSelectionAllowsProbe() {
        assertTrue(probeStillCurrent(7, 7, false))
    }

    @Test fun changedSelectionCancelsProbe() {
        assertFalse(probeStillCurrent(7, 8, false))
    }

    @Test fun destroyedScreenCancelsProbe() {
        assertFalse(probeStillCurrent(7, 7, true))
    }

    @Test fun runningProbeDisablesDiagnosticButtonsAndBlocksOverlap() {
        val probes = DiagnosticProbeState()
        val generation = probes.tryStart(DiagnosticProbe.GATEWAY_TLS)
        assertNotNull(generation)
        assertEquals(DiagnosticProbe.GATEWAY_TLS, probes.runningProbe)
        assertFalse(probes.buttonsEnabled)
        assertNull(probes.tryStart(DiagnosticProbe.AUTHENTICATED_HTTPS))
    }

    @Test fun currentCompletionPublishesOutcomeAndReenablesButtons() {
        val probes = DiagnosticProbeState()
        val generation = probes.tryStart(DiagnosticProbe.AUTHENTICATED_HTTPS)!!
        assertTrue(probes.isStillCurrent(generation, false))
        assertEquals(ProbeCompletion.CURRENT,
            probes.finish(DiagnosticProbe.AUTHENTICATED_HTTPS, generation, false))
        assertNull(probes.runningProbe)
        assertTrue(probes.buttonsEnabled)
    }

    @Test fun selectionChangeDuringProbeStillReenablesButtonsWhenProbeFinishes() {
        val probes = DiagnosticProbeState()
        val generation = probes.tryStart(DiagnosticProbe.GATEWAY_TLS)!!
        assertEquals(DiagnosticProbe.GATEWAY_TLS, probes.invalidate())
        assertFalse(probes.isStillCurrent(generation, false))
        assertEquals(ProbeCompletion.STALE,
            probes.finish(DiagnosticProbe.GATEWAY_TLS, generation, false))
        assertNull(probes.runningProbe)
        assertTrue(probes.buttonsEnabled)

        // The next probe starts on the bumped generation and can publish again.
        val next = probes.tryStart(DiagnosticProbe.GATEWAY_TLS)!!
        assertTrue(next > generation)
        assertEquals(ProbeCompletion.CURRENT,
            probes.finish(DiagnosticProbe.GATEWAY_TLS, next, false))
    }

    @Test fun destroyedScreenNeverPublishesOutcomeAndReleasesSlot() {
        val probes = DiagnosticProbeState()
        val generation = probes.tryStart(DiagnosticProbe.GATEWAY_TLS)!!
        assertEquals(ProbeCompletion.STALE,
            probes.finish(DiagnosticProbe.GATEWAY_TLS, generation, true))
        assertNull(probes.runningProbe)
        assertTrue(probes.buttonsEnabled)
    }

    @Test fun invalidationWithoutRunningProbeReturnsNothing() {
        val probes = DiagnosticProbeState()
        assertNull(probes.invalidate())
        assertTrue(probes.buttonsEnabled)
    }
}
