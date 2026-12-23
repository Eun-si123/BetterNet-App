package io.betternet.next

import java.util.concurrent.atomic.AtomicInteger

/** The two user-confirmed diagnostics on the main screen share one in-flight slot. */
internal enum class DiagnosticProbe { GATEWAY_TLS, AUTHENTICATED_HTTPS }

/** Whether a finished probe may publish its outcome to the screen. */
internal enum class ProbeCompletion { CURRENT, STALE }

/** A diagnostic is valid only for its original screen and selection generation. */
internal fun probeStillCurrent(expected: Int, actual: Int, destroyed: Boolean): Boolean =
    !destroyed && expected == actual

/**
 * Tracks the single in-flight diagnostic probe for one Activity screen.
 * Selection, configuration and teardown invalidate in-flight work by bumping
 * the generation; a stale completion still releases the slot so the two
 * diagnostic buttons can never stay disabled on a live screen.
 *
 * State changes happen on the main thread; [isStillCurrent] is safe to call
 * from the probe thread through its authorization callback.
 */
internal class DiagnosticProbeState {
    private val generation = AtomicInteger(0)
    private var running: DiagnosticProbe? = null

    val runningProbe: DiagnosticProbe? get() = running
    val buttonsEnabled: Boolean get() = running == null

    /** Invalidates in-flight work. Returns the probe that is now stale, if any. */
    fun invalidate(): DiagnosticProbe? {
        generation.incrementAndGet()
        return running
    }

    /** Claims the shared slot for [probe]; returns its generation token, or null if busy. */
    fun tryStart(probe: DiagnosticProbe): Int? {
        if (running != null) return null
        running = probe
        return generation.get()
    }

    fun isStillCurrent(generation: Int, destroyed: Boolean): Boolean =
        probeStillCurrent(generation, this.generation.get(), destroyed)

    /** Releases the slot on every completion path and reports whether to publish. */
    fun finish(probe: DiagnosticProbe, generation: Int, destroyed: Boolean): ProbeCompletion {
        if (running == probe) running = null
        return if (isStillCurrent(generation, destroyed)) ProbeCompletion.CURRENT
            else ProbeCompletion.STALE
    }
}
