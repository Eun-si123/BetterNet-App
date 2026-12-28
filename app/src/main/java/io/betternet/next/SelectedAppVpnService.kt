package io.betternet.next

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.os.Handler
import android.os.Looper
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileInputStream
import java.io.FileOutputStream
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.net.InetAddress
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.io.IOException
import java.io.Closeable
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket

/**
 * Debug-only, explicit and bounded restricted A1 activation. Production builds
 * must still refuse all start commands. This is a test path, not a VPN product
 * or evidence of selected-app Internet success.
 */
class SelectedAppVpnService : VpnService() {
    private companion object { const val ACTION_STOP_RESTRICTED_TEST = "io.betternet.next.STOP_RESTRICTED_TEST" }
    private val tunLifecycle = RestrictedTunLifecycle()
    private val debugDeadlineHandler = Handler(Looper.getMainLooper())
    private val debugStopWatchdog = RestrictedDebugStopWatchdog(
        schedule = { task, delay -> debugDeadlineHandler.postDelayed(task, delay) },
        unschedule = { task -> debugDeadlineHandler.removeCallbacks(task) },
        requestStop = {
            recordDebugEvent(RestrictedDebugEvent.TIME_LIMIT_REACHED)
            try {
                stopRestrictedServiceFailClosed(
                    cancel = { tunLifecycle.cancel() },
                    stop = { stopSelf(); Unit },
                )
            } catch (_: Exception) {
                // No credential, destination or selected package enters logs.
                android.util.Log.w("BetterNet", "Restricted debug timeout cleanup failed")
            }
        },
    )

    // Set for the lifetime of one debug test; only used to redact error text.
    @Volatile private var debugConfiguration: RestrictedTestConfiguration? = null

    private fun recordDebugEvent(event: RestrictedDebugEvent, failure: Throwable? = null,
                                 stage: A1FailureStage? = null) {
        val detail = failure?.let { error ->
            debugConfiguration?.failureDetail(error, stage) ?: A1FailureDetail.of(error, stage)
        }
        RestrictedDebugEvents.record(
            applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0, event, detail,
        )
    }

    override fun onRevoke() {
        recordDebugEvent(RestrictedDebugEvent.VPN_REVOKED)
        // Even if closing the TUN descriptor fails, Android's revocation
        // callback must still run; otherwise the service can remain alive.
        try {
            RestrictedDebugActivationRegistry.handoff.clear()
            debugStopWatchdog.cancel()
            tunLifecycle.cancel()
        } finally {
            // Revocation may occur before a worker was started. Never leave
            // a future foreground service or its notification orphaned.
            try { stopSelf() } finally { super.onRevoke() }
        }
    }

    override fun onDestroy() {
        recordDebugEvent(RestrictedDebugEvent.SERVICE_DESTROYED)
        try {
            RestrictedDebugActivationRegistry.handoff.clear()
            debugStopWatchdog.cancel()
            tunLifecycle.cancel()
        } finally {
            super.onDestroy()
        }
    }

    /** Future activation must use this scoped builder, never an unscoped fallback. */
    internal fun newSelectedAppBuilder(selectedApp: AppChoice?): Builder {
        // The Activity's earlier consent check is not an activation grant.
        // Re-read UID and current APK signers before creating any builder.
        val pkg = requireSelectedPackage(selectedApp?.packageName, packageName)
        val allowed = requirePinnedSelectedApp(selectedApp, packageName,
            readInstalledAppIdentity(packageManager, pkg))
        return Builder().apply { addAllowedApplication(allowed) }
    }

    /**
     * Dormant test-only TUN configuration: one selected app and only two
     * single-host routes (approved HTTPS destination + virtual DNS endpoint).
     * This does not establish a TUN or request Android VPN consent.
     */
    internal fun newRestrictedTestTunBuilder(
        selectedApp: AppChoice?, configuration: RestrictedTestConfiguration,
    ): Builder {
        val builder = newSelectedAppBuilder(selectedApp)
        // Derive routes from the validated, owner-approved configuration; a
        // caller must not substitute an unrelated destination-only plan.
        applyRestrictedTestTunPlan(configuration.newTunPlan(),
            addAddress = { address, prefix -> builder.addAddress(address, prefix); Unit },
            addRoute = { address, prefix -> builder.addRoute(address, prefix); Unit },
            addDnsServer = { address -> builder.addDnsServer(address); Unit },
            setMtu = { mtu -> builder.setMtu(mtu); Unit },
        )
        return builder
    }

    /**
     * Dormant A1 activation preflight. Assemble the exact single-app builder
     * and protected-network dispatcher together, but NEVER establish the TUN,
     * start a worker, or connect to the gateway. The eventual activation path
     * must repeat these checks immediately before Builder.establish(): Android
     * consent, package identity and networks can all change after this call.
     */
    internal fun prepareDormantRestrictedTestActivation(
        manager: ConnectivityManager,
        underlyingNetwork: Network,
        selectedApp: AppChoice?,
        configuration: RestrictedTestConfiguration,
        timeoutMs: Int,
    ): DormantRestrictedTestActivation {
        // Validate app identity and exact host routes before any OS consent
        // inspection. This builder has no side effects until establish().
        val builder = newRestrictedTestTunBuilder(selectedApp, configuration)
        requireFreshRestrictedTestPrerequisites(manager, underlyingNetwork, selectedApp)
        val dispatcher = newUnderlyingNetworkRestrictedTestDispatcher(
            manager, underlyingNetwork, selectedApp, configuration, timeoutMs,
        )
        return DormantRestrictedTestActivation(builder, dispatcher)
    }

    /**
     * Explicit debug-only activation boundary. The caller must consume the
     * memory-only handoff, verify the OS VPN grant, pinned app and non-VPN
     * underlying Network before foreground promotion and TUN establishment.
     * The worker is strictly time-bounded; there is no always-on/implicit start.
     */
    internal fun activateExplicitRestrictedTestTun(
        ticket: RestrictedActivationTicket,
        manager: ConnectivityManager,
        underlyingNetwork: Network,
        selectedApp: AppChoice?,
        configuration: RestrictedTestConfiguration,
        timeoutMs: Int,
    ): RestrictedTunWorker {
        // One-time, exact-session handoff before any builder/foreground work.
        // This is NOT a substitute for the fresh Android permission checks below.
        ticket.consume(selectedApp, configuration)
        val prepared = prepareDormantRestrictedTestActivation(
            manager, underlyingNetwork, selectedApp, configuration, timeoutMs,
        )
        // Promotion precedes TUN establishment. A failure tears down both
        // worker/descriptor and foreground notification without fallback.
        return withRestrictedForegroundOwnership(
            revalidate = {
                requireFreshRestrictedTestPrerequisites(manager, underlyingNetwork, selectedApp)
            },
            promote = { promoteRestrictedTestForeground() },
            activate = {
                establishRestrictedTunTransaction(
                    revalidate = {
                        requireFreshRestrictedTestPrerequisites(manager, underlyingNetwork, selectedApp)
                    },
                    establish = { prepared.builder.establish() },
                    attach = { descriptor -> newRestrictedTunWorker(
                        descriptor, prepared.dispatcher, manager, underlyingNetwork, selectedApp) },
                    start = { worker -> worker.start() },
                    rollback = {
                        // A running worker owns its descriptor; only signal it.
                        tunLifecycle.cancel()
                    },
                )
            },
            demote = { try { stopForeground(STOP_FOREGROUND_REMOVE) } finally { stopSelf() } },
        )
    }

    /** A notification is required for a future explicitly started VPN worker.
     * Android 14+ permits the systemExempted type only for configured VPN apps;
     * a rejected promotion must abort before any TUN establishment.
     */
    private fun promoteRestrictedTestForeground() {
        val channelId = "betternet_restricted_vpn"
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(NotificationChannel(
            channelId, getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_LOW,
        ))
        val openApp = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        // The notification must offer a direct, explicit stop path even when
        // the Activity is not running. This command can only cancel, never start.
        val stopTest = PendingIntent.getService(this, 1,
            Intent(this, SelectedAppVpnService::class.java).setAction(ACTION_STOP_RESTRICTED_TEST),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = Notification.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.vpn_foreground_notice))
            .setContentIntent(openApp)
            .addAction(Notification.Action.Builder(
                android.R.drawable.ic_menu_close_clear_cancel,
                getString(R.string.stop_restricted_vpn_test), stopTest,
            ).build())
            .setOngoing(true)
            .build()
        startForeground(1001, notification)
    }

    /**
     * Check the active TUN owner and scope at each sensitive gateway boundary,
     * not only at the start of a potentially blocking TUN pump cycle. The
     * established VPN is visible in allNetworks, so only the explicit
     * underlying Network is checked here (no pre-activation other-VPN gate).
     */
    private fun requireActiveRestrictedTestPrerequisites(
        manager: ConnectivityManager, network: Network, selectedApp: AppChoice?,
    ) {
        tunLifecycle.requireNotCancelled()
        val pkg = requireSelectedPackage(selectedApp?.packageName, packageName)
        requirePinnedSelectedApp(selectedApp, packageName,
            readInstalledAppIdentity(packageManager, pkg))
        check(VpnService.prepare(this) == null) { "VPN permission was revoked" }
        requireUnderlyingInternetNetwork(manager, network)
    }

    /** Mutable consent, app identity and network capabilities are never cached. */
    private fun requireFreshRestrictedTestPrerequisites(
        manager: ConnectivityManager, underlyingNetwork: Network, selectedApp: AppChoice?,
    ) {
        // onRevoke/onDestroy can cancel while a preflight is in progress.
        // Neither a cached permission result nor an existing builder can
        // resurrect a cancelled service owner.
        tunLifecycle.requireNotCancelled()
        // Pre-activation only: once our own TUN is established, the default
        // Network may legitimately become the VPN. Never silently activate
        // on cellular when the user verified the gateway on Wi-Fi (or vice
        // versa) while the one-use service handoff was queued.
        requireApprovedRestrictedNetworkHandle(
            underlyingNetwork.networkHandle, manager.activeNetwork?.networkHandle ?: 0L
        )
        val pkg = requireSelectedPackage(selectedApp?.packageName, packageName)
        requirePinnedSelectedApp(selectedApp, packageName,
            readInstalledAppIdentity(packageManager, pkg))
        val networks = manager.allNetworks
        val capabilities = networks.map { manager.getNetworkCapabilities(it) }
        val underlyingIndex = networks.indexOf(underlyingNetwork)
        val underlying = capabilities.getOrNull(underlyingIndex)
        requireDormantActivationPreflight(
            underlyingIndex >= 0,
            capabilities.all { it != null },
            capabilities.any { it?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true },
            underlying?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true,
            underlying?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
            VpnService.prepare(this) == null,
        )
        tunLifecycle.requireNotCancelled()
    }

    /**
     * Dormant adapter for a future explicitly consented, established TUN.
     * Does NOT call Builder.establish(), request consent or start the service.
     * The session exclusively owns the supplied descriptor and its shared fd.
     * A caller must serialize packet/gateway pumps and enforce cancellation.
     */
    internal fun ownEstablishedRestrictedTestTun(
        descriptor: ParcelFileDescriptor,
        dispatcher: RestrictedTestTunDispatcher,
        maxTunBytes: Long = Long.MAX_VALUE,
    ): RestrictedTunSession = RestrictedTunSession(
        dispatcher,
        FileInputStream(descriptor.fileDescriptor),
        FileOutputStream(descriptor.fileDescriptor),
        closeDescriptor = { descriptor.close() },
        waitForReadable = { pollRestrictedTunReadable(descriptor) },
        maxTunBytes = maxTunBytes,
    )

    /**
     * Construct, but do not start, the single-owner TUN worker. Only a future
     * explicit-consent service path may call start() after establishing a
     * restricted TUN and validating its protected authenticated gateway.
     */
    internal fun newRestrictedTunWorker(
        descriptor: ParcelFileDescriptor,
        dispatcher: RestrictedTestTunDispatcher,
        manager: ConnectivityManager,
        underlyingNetwork: Network,
        selectedApp: AppChoice?,
    ): RestrictedTunWorker = tunLifecycle.adopt(RestrictedTunWorker(
        RestrictedTunPump(
            ownEstablishedRestrictedTestTun(
                descriptor, dispatcher, RESTRICTED_DEBUG_MAX_TUN_BYTES
            ),
            revalidate = {
                // The established VPN itself is now visible in allNetworks,
                // so do NOT reuse the pre-activation other-VPN rejection here.
                requireActiveRestrictedTestPrerequisites(manager, underlyingNetwork, selectedApp)
            },
            nowMillis = SystemClock::elapsedRealtime,
            maxRunMillis = RESTRICTED_DEBUG_MAX_RUNTIME_MS,
            // An independent main-looper watchdog cancels even when the
            // pump is waiting inside an OS callback rather than iterating.
        ),
        onTerminated = { error ->
            recordDebugEvent(
                when (error) {
                    null -> RestrictedDebugEvent.WORKER_TERMINATED
                    is RestrictedTunByteBudgetExceeded -> RestrictedDebugEvent.TUN_BUDGET_EXCEEDED
                    else -> RestrictedDebugEvent.WORKER_FAILED
                },
                // Runs on the owner thread: its last stage is where it stopped.
                failure = error.takeIf { it !is RestrictedTunByteBudgetExceeded },
                stage = A1StageTrace.last() ?: A1FailureStage.TUN_SETUP,
            )
            // Even an unexpected pump failure must not leave a future
            // foreground service running without an owned TUN. The callback
            // runs after owner-thread cleanup and never joins its own thread.
            stopSelf()
        },
    ))

    /** A future TLS gateway dial must protect its socket before connecting. */
    internal fun newProtectedGatewaySocket(address: InetSocketAddress, timeoutMs: Int): Socket =
        connectProtectedSocket(address, timeoutMs, { socket -> protect(socket) })

    /** Dormant TLS dial: protect before TCP connect; verify gateway certificate and name. */
    internal fun newVerifiedGatewaySocket(address: InetSocketAddress, serverName: String, timeoutMs: Int): SSLSocket =
        connectVerifiedGatewayTls(address, serverName, timeoutMs, { socket -> protect(socket) })

    /**
     * Dormant A1 path: DNS and socket binding use the SAME explicitly supplied
     * non-VPN underlying network. Never fall back to default DNS or routing.
     */
    internal fun newUnderlyingNetworkGatewaySocket(
        manager: ConnectivityManager, network: Network, hostname: String,
        port: Int, timeoutMs: Int,
    ): SSLSocket {
        return onUnderlyingNetworkGateway(manager, network, hostname, port, timeoutMs) { address, remaining, tcpBudget ->
            connectVerifiedGatewayTls(
                address, hostname, remaining, { socket -> protect(socket) },
                bind = { socket -> network.bindSocket(socket) },
                tcpConnectBudgetMs = tcpBudget,
            )
        }
    }

    /** Same-network DNS, protection and binding for the authenticated test tunnel.
     * Still dormant: no caller, VPN activation or outbound connection in the app.
     */
    internal fun newUnderlyingNetworkAuthenticatedTestTunnel(
        manager: ConnectivityManager, network: Network, gatewayName: String,
        gatewayPort: Int, timeoutMs: Int, destinationHost: String,
        destinationPort: Int, bearerToken: String,
    ): SSLSocket {
        return onUnderlyingNetworkGateway(
            manager, network, gatewayName, gatewayPort, timeoutMs
        ) { address, remaining, tcpBudget ->
            connectAuthenticatedTestTunnel(
                address, gatewayName, remaining, { socket -> protect(socket) },
                destinationHost, destinationPort, bearerToken,
                bind = { socket -> network.bindSocket(socket) },
                tcpConnectBudgetMs = tcpBudget,
            )
        }
    }

    /**
     * Dormant Android adapter for the approved DNS -> pinned-IP TCP dispatcher.
     * Unlike a generic resolver/socket callback, every operation is tied to
     * the same explicitly selected underlying Network. Recheck its capabilities
     * at each DNS lookup, socket protection and binding: an old network choice
     * must not silently become a VPN route after a connectivity change.
     *
     * Construction does not touch the network, establish a TUN, ask for VPN
     * consent, or start the service. The future activation owner must still
     * validate installed app scope via newRestrictedTestTunBuilder(), verify
     * OS consent, and own a cancellable established-TUN worker.
     */
    internal fun newUnderlyingNetworkRestrictedTestDispatcher(
        manager: ConnectivityManager,
        network: Network,
        selectedApp: AppChoice?,
        configuration: RestrictedTestConfiguration,
        timeoutMs: Int,
    ): RestrictedTestTunDispatcher {
        val pkg = requireSelectedPackage(selectedApp?.packageName, packageName)
        requirePinnedSelectedApp(selectedApp, packageName,
            readInstalledAppIdentity(packageManager, pkg))
        // Route, DNS grant and CONNECT authority must originate from one
        // validated configuration, not independently supplied arguments.
        return newDormantRestrictedGatewayDispatcher(
            configuration.newTunPlan(), configuration.gatewayName,
            configuration.gatewayPort, configuration.dnsServerName,
            configuration.approvedHost, configuration.bearerToken, timeoutMs,
            lookupOnUnderlyingNetwork = { host ->
                withFreshRestrictedGatewayScope(
                    { requireActiveRestrictedTestPrerequisites(manager, network, selectedApp) },
                    { network.getAllByName(host) },
                )
            },
            protect = { socket ->
                withFreshRestrictedGatewayScope(
                    { requireActiveRestrictedTestPrerequisites(manager, network, selectedApp) },
                    { protect(socket) },
                )
            },
            bindToUnderlyingNetwork = { socket ->
                withFreshRestrictedGatewayScope(
                    { requireActiveRestrictedTestPrerequisites(manager, network, selectedApp) },
                    { network.bindSocket(socket) },
                )
            },
            elapsedRealtimeMillis = SystemClock::elapsedRealtime,
            onFlowFailure = { failure, stage ->
                recordDebugEvent(RestrictedDebugEvent.FLOW_FAILED, failure, stage)
            },
        )
    }

    private fun requireUnderlyingInternetNetwork(manager: ConnectivityManager, network: Network) {
        val capabilities = manager.getNetworkCapabilities(network)
        requireNonVpnInternetCapabilities(
            capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true,
            capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
        )
    }

    private fun <T : Closeable> onUnderlyingNetworkGateway(
        manager: ConnectivityManager, network: Network, hostname: String,
        port: Int, timeoutMs: Int, dial: (InetSocketAddress, Int, Int) -> T,
    ): T {
        requireUnderlyingInternetNetwork(manager, network)
        // Revalidate at each DNS lookup and retry, not just at method entry.
        // Protection and binding remain mandatory in the dial callback.
        return connectWithGatewayTcpFallback(
            hostname, port, timeoutMs,
            { host ->
                requireUnderlyingInternetNetwork(manager, network)
                network.getAllByName(host)
            },
            { address, remaining, tcpBudget ->
                // The selected Network may disappear or become a VPN while a
                // protected TLS/CONNECT dial is blocked. Reject its socket and
                // close it rather than handing out a stale recursive route.
                withFreshRestrictedGatewaySocketScope(
                    { requireUnderlyingInternetNetwork(manager, network) },
                    { dial(address, remaining, tcpBudget) },
                )
            },
        )
    }

    // Only an exact, in-process, single-use debug handoff may start this VPN.
    // OS-initiated starts, process recreation, all release builds, and unknown
    // intents remain fail-closed. No credential is ever in the Intent extras.
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val debugBuild = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        val handle = try {
            if (intent?.action == ACTION_START_RESTRICTED_DEBUG)
                intent.getStringExtra(EXTRA_RESTRICTED_HANDLE) else null
        } catch (_: RuntimeException) { null }
        val session = claimRestrictedDebugSession(
            intent?.action, handle, debugBuild, RestrictedDebugActivationRegistry.handoff
        )
        if (session != null) {
            try {
                val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
                val underlying = manager.activeNetwork
                    ?: throw IllegalStateException("No underlying Internet Network")
                requireApprovedRestrictedNetworkHandle(
                    session.approvedNetworkHandle, underlying.networkHandle
                )
                // Arm independent cancellation *before* activation starts.
                // The owner-loop deadline alone cannot interrupt a blocking
                // Android DNS call; no new session can rearm this watchdog.
                debugStopWatchdog.arm()
                debugConfiguration = session.configuration
                // This revalidates Android preparation, selected UID/signers,
                // other VPN visibility and the selected network, then promotes
                // foreground before opening any restricted selected-app TUN.
                activateExplicitRestrictedTestTun(
                    session.ticket, manager, underlying,
                    session.app, session.configuration, timeoutMs = A1_GATEWAY_TIMEOUT_MS,
                )
                recordDebugEvent(RestrictedDebugEvent.START_ACCEPTED)
                return START_NOT_STICKY
            } catch (failure: Exception) {
                // Only the redacted class/message summary is kept (see A1FailureDetail).
                recordDebugEvent(RestrictedDebugEvent.START_REFUSED, failure, A1FailureStage.TUN_SETUP)
                debugStopWatchdog.cancel()
                android.util.Log.w("BetterNet", "Restricted debug activation refused")
            }
        }
        try {
            stopRestrictedServiceFailClosed(
                cancel = { tunLifecycle.cancel() },
                // stopSelf(startId) can lose a race with a newer start. Always
                // stop the cancelled foreground owner rather than orphan it.
                stop = { stopSelf(); Unit },
            )
        } catch (_: Exception) {
            android.util.Log.w("BetterNet", "Restricted VPN shutdown cleanup failed")
        }
        return START_NOT_STICKY
    }
}

/**
 * A DNS lookup, socket protection or binding call may block while Android
 * revokes VPN ownership or the selected package changes. Check on BOTH sides;
 * a revoked result must never be used for the next connect step.
 */
internal inline fun <T> withFreshRestrictedGatewayScope(
    verify: () -> Unit, operation: () -> T,
): T {
    verify()
    val result = operation()
    verify()
    return result
}

/**
 * A TLS/CONNECT dial can outlive the non-VPN Network that authorized it.
 * Unlike a DNS lookup, its result owns a live socket: a failed post-dial
 * capability check must close that socket, preserving the original failure.
 * Dial implementations remain responsible for closing on their own errors.
 */
internal inline fun <T : Closeable> withFreshRestrictedGatewaySocketScope(
    verify: () -> Unit, dial: () -> T,
): T {
    verify()
    val socket = dial()
    try {
        verify()
    } catch (failure: Throwable) {
        try { socket.close() } catch (closeFailure: Throwable) {
            // A Closeable may rethrow the same shared cancellation exception.
            // Java forbids self-suppression; preserve the scope failure.
            if (closeFailure !== failure) failure.addSuppressed(closeFailure)
        }
        throw failure
    }
    return socket
}

/** Preflight artifacts only: holding these does not authorize TUN establishment. */
internal class DormantRestrictedTestActivation(
    val builder: VpnService.Builder,
    val dispatcher: RestrictedTestTunDispatcher,
)

/** Fail closed on unknown networks, other VPNs, or missing OS permission. */
internal fun requireDormantActivationPreflight(
    underlyingPresent: Boolean,
    allNetworksObservable: Boolean,
    anyVisibleVpn: Boolean,
    underlyingHasInternet: Boolean,
    underlyingIsVpn: Boolean,
    osPrepared: Boolean,
) {
    check(underlyingPresent && allNetworksObservable && !anyVisibleVpn &&
        underlyingHasInternet && !underlyingIsVpn && osPrepared) {
        "Restricted VPN activation prerequisites are not satisfied"
    }
}

/**
 * Bound each idle TUN wait so the single owner can service gateway work and
 * observe lifecycle cancellation. Poll is not VPN activation. A real device
 * still needs cancellation/read races verified before enabling this adapter.
 */
private fun pollRestrictedTunReadable(descriptor: ParcelFileDescriptor): Boolean {
    val entry = StructPollfd().apply {
        fd = descriptor.fileDescriptor
        events = OsConstants.POLLIN.toShort()
    }
    val count = try {
        Os.poll(arrayOf(entry), 100)
    } catch (error: ErrnoException) {
        throw IOException("TUN readiness poll failed", error)
    }
    if (count == 0) return false
    val events = entry.revents.toInt()
    if (events and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) {
        throw IOException("TUN descriptor is no longer readable")
    }
    return events and OsConstants.POLLIN != 0
}

/** Pure, fail-closed capability gate shared by all Android underlying-network paths. */
internal fun requireNonVpnInternetCapabilities(hasInternet: Boolean, isVpn: Boolean) {
    require(hasInternet && !isVpn) { "A non-VPN underlying Internet network is required" }
}

/** Reject missing, self, and malformed selections before touching a VPN builder. */
internal fun requireSelectedPackage(selectedPackage: String?, ownPackage: String): String {
    require(!selectedPackage.isNullOrBlank()) { "A selected app is required" }
    require(selectedPackage == selectedPackage.trim()) { "Invalid selected app" }
    require(selectedPackage != ownPackage) { "Cannot route BetterNet through itself" }
    // PackageManager normally supplies canonical names, but this boundary is
    // also called with staged input. Reject malformed names before lookup.
    require(selectedPackage.length <= 255 && selectedPackage.split(".").size >= 2 &&
        selectedPackage.split(".").all { segment ->
            segment.isNotEmpty() && (segment[0] in 'a'..'z' || segment[0] in 'A'..'Z' || segment[0] == '_') &&
                segment.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '_' }
        }) { "Invalid Android package name" }
    return selectedPackage
}

/** Add exactly one app. Never recover from lookup failure with a broad route. */
internal fun addOnlySelectedApplication(
    selectedPackage: String?,
    ownPackage: String,
    addAllowedApplication: (String) -> Unit,
) {
    addAllowedApplication(requireSelectedPackage(selectedPackage, ownPackage))
}

/**
 * A dormant socket-recursion guard. Accept only an already resolved address:
 * name resolution must later use an explicitly chosen underlying Network.
 * This helper never performs TLS or starts a connection unless called.
 */
internal fun connectProtectedSocket(
    address: InetSocketAddress,
    timeoutMs: Int,
    protect: (Socket) -> Boolean,
    createSocket: () -> Socket = { Socket() },
    bind: (Socket) -> Unit = {},
    // After protection and Network.bindSocket(), recheck the caller's remaining
    // budget immediately before the first outbound TCP packet.
    connectTimeout: () -> Int = { timeoutMs },
): Socket {
    require(!address.isUnresolved) { "Gateway address must be resolved on the underlying network" }
    require(timeoutMs in 1..10_000) { "Gateway connect timeout must be bounded" }
    val socket = createSocket()
    try {
        check(protect(socket)) { "Gateway socket could not be excluded from the VPN" }
        bind(socket) // Binding failures close the socket, never use default routing.
        val remaining = connectTimeout()
        require(remaining in 1..timeoutMs) { "Connect budget must not be extended" }
        try {
            socket.connect(address, remaining)
        } catch (failure: SocketTimeoutException) {
            // Only failures raised by the actual TCP connect are retryable.
            // The same exception types can occur later, after credentials
            // have been sent, and must never replay an authenticated CONNECT.
            throw GatewayTcpConnectTimeout(failure)
        } catch (failure: ConnectException) {
            throw GatewayTcpConnectFailure(failure)
        } catch (failure: NoRouteToHostException) {
            throw GatewayTcpConnectFailure(failure)
        }
        return socket
    } catch (failure: Throwable) {
        try {
            socket.close()
        } catch (closeFailure: Throwable) {
            // A close implementation may rethrow the original cancellation.
            // Self-suppression would mask the protection/binding/connect failure.
            if (closeFailure !== failure) failure.addSuppressed(closeFailure)
        }
        throw failure
    }
}

private class GatewayTcpConnectTimeout(cause: SocketTimeoutException) :
    SocketTimeoutException("Gateway TCP connect timed out") {
    init { initCause(cause) }
}

private class GatewayTcpConnectFailure(cause: IOException) :
    IOException("Gateway TCP connect failed", cause)

/** DNS must be performed by the chosen underlying Network, never system DNS. */
internal fun resolveGatewayAddress(
    hostname: String, port: Int, lookup: (String) -> Array<InetAddress>,
): InetSocketAddress = resolveGatewayAddresses(hostname, port, lookup).first()

private fun resolveGatewayAddresses(
    hostname: String, port: Int, lookup: (String) -> Array<InetAddress>,
): List<InetSocketAddress> {
    require(isValidGatewayName(hostname)) { "Invalid gateway DNS name" }
    require(port in 1..65535) { "Invalid gateway port" }
    // Preserve the resolver's first-family preference, but do not let four
    // unreachable AAAA (or A) records hide a usable address of the other
    // family behind the four-attempt limit. This is sequential fallback, not
    // parallel Happy Eyeballs; every attempt still uses the same Network.
    val unique = lookup(hostname).distinct()
    val firstFamily = unique.firstOrNull()?.address?.size
    val primary = unique.filter { it.address.size == firstFamily }.iterator()
    val secondary = unique.filter { it.address.size != firstFamily }.iterator()
    val addresses = mutableListOf<InetAddress>()
    while (addresses.size < 4 && (primary.hasNext() || secondary.hasNext())) {
        if (primary.hasNext()) addresses.add(primary.next())
        if (addresses.size < 4 && secondary.hasNext()) addresses.add(secondary.next())
    }
    require(addresses.isNotEmpty()) { "Underlying network returned no gateway addresses" }
    return addresses.map { InetSocketAddress(it, port) }
}

/** Legacy two-argument adapter. Existing callers explicitly retain the old
 * entire-budget semantics; only consumers that can separate the protected TCP
 * dial from TLS/CONNECT should opt in to the TCP-only fallback budget.
 */
internal fun <T> connectWithGatewayAddressFallback(
    hostname: String, port: Int, timeoutMs: Int,
    lookup: (String) -> Array<InetAddress>,
    dial: (InetSocketAddress, Int) -> T,
    nowNanos: () -> Long = System::nanoTime,
): T = connectWithGatewayTcpFallback(
    hostname, port, timeoutMs, lookup,
    { address, totalRemaining, _ -> dial(address, totalRemaining) }, nowNanos
)

/**
 * Bounded dual-stack attempts with a separate TCP-only per-address timeout.
 * Retry only failures tagged at the TCP connect boundary, never TLS identity,
 * authenticated CONNECT, failed protection, or network binding. The caller
 * closes failed sockets before returning. All attempts share a single absolute
 * transaction deadline; a TCP-only cap never resets TLS or CONNECT deadlines.
 */
internal fun <T> connectWithGatewayTcpFallback(
    hostname: String, port: Int, timeoutMs: Int,
    lookup: (String) -> Array<InetAddress>,
    dial: (InetSocketAddress, Int, Int) -> T,
    nowNanos: () -> Long = System::nanoTime,
): T {
    require(timeoutMs in 1..10_000) { "Gateway timeout must be bounded" }
    val deadline = nowNanos() + timeoutMs * 1_000_000L
    A1StageTrace.enter(A1FailureStage.GATEWAY_DNS)
    val addresses = resolveGatewayAddresses(hostname, port, lookup)
    var lastFailure: IOException? = null
    for ((index, address) in addresses.withIndex()) {
        A1StageTrace.enter(A1FailureStage.GATEWAY_TCP)
        val remaining = deadline - nowNanos()
        if (remaining <= 0L) break
        val attemptTimeout = ((remaining / 1_000_000L) +
            if (remaining % 1_000_000L == 0L) 0L else 1L).coerceIn(1L, 10_000L).toInt()
        try {
            // Only cap the TCP connect wait, not gateway TLS or CONNECT.
            // A blackholed first address should leave time for the other IP
            // family. Once TCP connects, TLS still owns the full shared
            // remaining transaction deadline, not this reduced TCP cap.
            val tcpBudget = if (index < addresses.lastIndex && attemptTimeout > 500)
                maxOf(250, attemptTimeout / 2) else attemptTimeout
            return dial(address, attemptTimeout, tcpBudget)
        } catch (failure: IOException) {
            if (failure !is GatewayTcpConnectFailure &&
                failure !is GatewayTcpConnectTimeout) throw failure
            lastFailure = failure
        }
    }
    throw lastFailure ?: SocketTimeoutException("Gateway address attempts exceeded deadline")
}

/**
 * A single-family, owner-approved test-only routing plan. This does NOT
 * authorize a destination by itself: the DNS/TCP gateway path must still
 * check its independent allowlist and authenticated transport.
 */
internal data class RestrictedTestTunPlan(
    val clientAddress: InetAddress,
    val virtualDnsAddress: InetAddress,
    val allowedHttpsAddress: InetAddress,
    val mtu: Int,
    /** Other owner-approved IPs of the SAME test host (its remaining A/AAAA records). */
    val additionalHttpsAddresses: List<InetAddress> = emptyList(),
) {
    /** Every approved HTTPS IP, each routed as a single-host route. */
    val allowedHttpsAddresses: List<InetAddress> get() = listOf(allowedHttpsAddress) + additionalHttpsAddresses

    init {
        require(mtu in 1280..9000) { "Test TUN MTU must be bounded" }
        require(additionalHttpsAddresses.size < DnsDestinationBinding.MAX_ANSWERS) {
            "Too many approved test IPs"
        }
        val addresses = listOf(clientAddress, virtualDnsAddress) + allowedHttpsAddresses
        require(addresses.all { it.address.size == clientAddress.address.size }) {
            "Test TUN routes must use one IP family"
        }
        require(addresses.distinct().size == addresses.size) {
            "Test TUN addresses must be distinct"
        }
        require(addresses.none {
            it.isAnyLocalAddress || it.isLoopbackAddress ||
                it.isMulticastAddress || it.isLinkLocalAddress
        }) { "Invalid test TUN address" }
    }
}

/**
 * Isolated builder seam for exact-route regression tests. Never add a
 * default route (0/0), and ensure the DNS endpoint is actually routed into
 * the selected-app TUN rather than accidentally using underlying DNS.
 */
internal fun applyRestrictedTestTunPlan(
    plan: RestrictedTestTunPlan,
    addAddress: (InetAddress, Int) -> Unit,
    addRoute: (InetAddress, Int) -> Unit,
    addDnsServer: (InetAddress) -> Unit,
    setMtu: (Int) -> Unit,
) {
    val prefix = plan.clientAddress.address.size * 8
    addAddress(plan.clientAddress, prefix)
    addRoute(plan.virtualDnsAddress, prefix)
    for (address in plan.allowedHttpsAddresses) addRoute(address, prefix)
    addDnsServer(plan.virtualDnsAddress)
    setMtu(plan.mtu)
}
