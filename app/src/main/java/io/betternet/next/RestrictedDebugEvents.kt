package io.betternet.next

import java.util.ArrayDeque

/** Only explicit, code-defined states are accepted. A failure event may carry
 * an [A1FailureDetail]: a stage code plus exception class and message with the
 * credential, configured host names and IP literals already removed. No raw
 * string, package name or packet can enter. Process-memory only; the user
 * alone chooses whether to view/copy the snapshot.
 */
internal enum class RestrictedDebugEvent {
    SELECTION_CHANGED,
    CONFIG_UPDATED,
    SCOPE_CLEARED,
    HTTPS_PREFLIGHT_PASSED,
    HTTPS_PREFLIGHT_FAILED,
    START_REQUESTED,
    START_REQUEST_FAILED,
    START_REFUSED,
    START_ACCEPTED,
    STOP_REQUESTED,
    TIME_LIMIT_REACHED,
    VPN_REVOKED,
    SERVICE_DESTROYED,
    WORKER_TERMINATED,
    WORKER_FAILED,
    TUN_BUDGET_EXCEEDED,
    /** One DNS or HTTPS flow failed; the test keeps running. */
    FLOW_FAILED,
}

/** Bounded in-process diagnostic journal. Do NOT add a raw-string overload,
 * persistent storage, network upload or automatic clipboard use.
 * Relative timing cannot reveal absolute calendar dates or the local network.
 */
internal class RestrictedDebugEventJournal(
    private val nowMillis: () -> Long = { System.nanoTime() / 1_000_000L },
    private val maxEvents: Int = 64,
) {
    init { require(maxEvents in 1..256) }
    private data class Entry(
        val elapsedMillis: Long, val event: RestrictedDebugEvent, val detail: A1FailureDetail?,
    )
    private val entries = ArrayDeque<Entry>()
    private var initialMillis: Long? = null
    private var lastFailure: A1FailureDetail? = null

    @Synchronized
    fun record(event: RestrictedDebugEvent, detail: A1FailureDetail? = null) {
        val now = nowMillis()
        val origin = initialMillis ?: now.also { initialMillis = it }
        val elapsed = (now - origin).coerceAtLeast(0L)
        if (entries.size == maxEvents) entries.removeFirst()
        entries.addLast(Entry(elapsed, event, detail))
        if (detail != null) lastFailure = detail
    }

    /** Most recent failure detail, for a one-line status on screen. */
    @Synchronized
    fun lastFailure(): A1FailureDetail? = lastFailure

    @Synchronized
    fun clear() {
        entries.clear()
        initialMillis = null
        lastFailure = null
    }

    @Synchronized
    fun snapshot(): String {
        val header = "BetterNet A1 debug events (local, no auto-upload)\n" +
            "Seconds since the first event. No VPN success is implied.\n" +
            "Credential, host names and IPs are removed from error text.\n"
        val events = entries.joinToString("\n") { entry ->
            "+${entry.elapsedMillis / 1000}s ${entry.event.name}" +
                (entry.detail?.let { " [${it.stage.name}] ${it.summary}" } ?: "")
        }
        return header + if (entries.isEmpty()) "(no events)" else events
    }
}

/** State is intentionally cleared at process death, not persisted across runs. */
internal object RestrictedDebugEvents {
    val journal = RestrictedDebugEventJournal()

    /** Release builds never collect even the fixed diagnostic event codes. */
    fun record(debuggable: Boolean, event: RestrictedDebugEvent, detail: A1FailureDetail? = null) {
        if (!debuggable) return
        journal.record(event, detail)
        // Debug builds only: the same sanitized line in logcat for adb users.
        if (detail != null) {
            try { android.util.Log.w("BetterNet", "A1 ${event.name} [${detail.stage.name}] ${detail.summary}") }
            catch (_: RuntimeException) { /* JVM unit tests have no logcat */ }
        }
    }
}
