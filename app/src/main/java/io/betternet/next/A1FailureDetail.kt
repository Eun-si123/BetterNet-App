package io.betternet.next

/** Where a restricted A1 debug test step failed. Fixed codes; no data. */
internal enum class A1FailureStage {
    /** Building or starting the restricted TUN and its worker. */
    TUN_SETUP,
    /** App identity, VPN permission or the pinned underlying network changed. */
    REVALIDATION,
    /** Reading or writing the TUN descriptor itself. */
    TUN_IO,
    /** Resolving the gateway hostname on the underlying network. */
    GATEWAY_DNS,
    /** TCP connect to the gateway. */
    GATEWAY_TCP,
    /** TLS handshake / certificate check with the gateway. */
    GATEWAY_TLS,
    /** Authenticated CONNECT request and response. */
    GATEWAY_CONNECT,
    /** TLS to the DNS-over-TLS server through the gateway. */
    DESTINATION_TLS,
    /** The DNS-over-TLS query and answer. */
    DNS_EXCHANGE,
    /** Moving app bytes through an established HTTPS tunnel. */
    RELAY,
    UNKNOWN,
}

/**
 * Last stage entered on the current thread. The restricted worker runs all
 * gateway work on one owner thread, so a failed step leaves its stage here
 * for the caller to report. A hint for diagnostics only; never authorization.
 */
internal object A1StageTrace {
    private val current = ThreadLocal<A1FailureStage?>()
    fun reset() = current.remove()
    fun enter(stage: A1FailureStage) = current.set(stage)
    fun last(): A1FailureStage? = current.get()
}

/**
 * A failure summary that is safe to show on screen and copy: exception class
 * names and messages (up to three causes deep) with the bearer credential,
 * configured host names and every IP literal replaced. Ports stay visible.
 */
internal class A1FailureDetail private constructor(
    val stage: A1FailureStage,
    val summary: String,
) {
    override fun toString(): String = "${stage.name}: $summary"

    companion object {
        private const val MAX_TEXT = 240
        private val IPV4 = Regex("""(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])""")
        private val IPV6 = Regex("""\[?(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])]?""")

        fun of(
            failure: Throwable,
            stage: A1FailureStage?,
            secrets: Collection<String> = emptyList(),
            hostNames: Collection<String> = emptyList(),
        ): A1FailureDetail {
            val parts = mutableListOf<String>()
            var cause: Throwable? = failure
            val seen = java.util.IdentityHashMap<Throwable, Unit>()
            while (cause != null && parts.size < 3 && seen.put(cause, Unit) == null) {
                val name = cause.javaClass.name.substringAfterLast('.')
                val message = cause.message?.let { sanitize(it, secrets, hostNames) }
                parts += if (message.isNullOrBlank()) name else "$name: $message"
                cause = cause.cause
            }
            val text = parts.joinToString(" <- ")
            return A1FailureDetail(stage ?: A1FailureStage.UNKNOWN,
                if (text.length > MAX_TEXT) text.take(MAX_TEXT) + "..." else text)
        }

        internal fun sanitize(
            text: String, secrets: Collection<String>, hostNames: Collection<String>,
        ): String {
            var out = text
            for (secret in secrets) if (secret.isNotEmpty()) out = out.replace(secret, "<redacted>")
            for (name in hostNames.filter { it.isNotEmpty() }.sortedByDescending { it.length }) {
                out = out.replace(name, "<host>", ignoreCase = true)
            }
            out = IPV6.replace(IPV4.replace(out, "<ip>"), "<ip>")
            return out.map { if (it in ' '..'~') it else ' ' }.joinToString("").trim()
        }
    }
}
