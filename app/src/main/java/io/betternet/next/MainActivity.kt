package io.betternet.next

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.Bundle
import android.os.SystemClock
import android.graphics.Typeface
import android.text.InputType
import android.view.View
import android.util.TypedValue
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Local-only prototype: selection and read-only VPN readiness never grant access or route traffic. */
class MainActivity : Activity() {
    private companion object {
        const val VPN_CONSENT_REQUEST = 301
        const val SETUP_PREFS = "a1_test_setup"
        val DEBUG_WATCH_TOKEN = Any()
    }
    private val uiHandler = Handler(Looper.getMainLooper())
    private var networkStatus: TextView? = null
    private var lastErrorStatus: TextView? = null
    private var selectedApp: AppChoice? = null
    private var testConfiguration: RestrictedTestConfiguration? = null
    private var vpnStatus: TextView? = null
    private var consentButton: Button? = null
    private val verifiedGateway = VerifiedGatewayTestLease()
    private var debugStartButton: Button? = null
    private var debugTestStatus: TextView? = null
    private val diagnosticProbes = DiagnosticProbeState()
    private var gatewayProbeButton: Button? = null
    private var gatewayProbeStatus: TextView? = null
    private var authenticatedProbeButton: Button? = null
    private var authenticatedProbeStatus: TextView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dp = resources.displayMetrics.density
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * dp).toInt()
            setPadding(pad, pad, pad, pad)
        }
        fun section(titleRes: Int) = root.addView(TextView(this).apply {
            setText(titleRes)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, (20 * dp).toInt(), 0, (4 * dp).toInt())
        })
        fun text(textRes: Int) = TextView(this).apply { setText(textRes) }.also { root.addView(it) }
        fun row(vararg buttons: Button) = root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            for (button in buttons) addView(button, LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        })
        fun button(textRes: Int, enabled: Boolean = true, onClick: (Button) -> Unit) =
            Button(this).apply {
                setText(textRes)
                isEnabled = enabled
                setOnClickListener { onClick(this) }
            }

        root.addView(TextView(this).apply {
            setText(R.string.app_name)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 26f)
        })
        text(R.string.preview_scope)

        section(R.string.section_network)
        val status = text(R.string.not_checked)
        networkStatus = status
        row(button(R.string.refresh_network) { status.text = currentNetworkDescription() })

        section(R.string.section_app)
        val selectedStatus = text(R.string.no_app_selected)
        val configurationStatus = TextView(this).apply { setText(R.string.test_config_not_set) }
        lateinit var configureButton: Button
        lateinit var clearButton: Button
        val chooseButton = button(R.string.select_test_app) {
            val choices = availableLauncherApps()
            if (choices.isEmpty()) {
                AlertDialog.Builder(this@MainActivity)
                    .setMessage(R.string.no_selectable_apps)
                    .setPositiveButton(android.R.string.ok, null)
                    .show()
                return@button
            }
            val labels = choices.map { "${it.label} (${it.packageName})" }.toTypedArray()
            AlertDialog.Builder(this@MainActivity)
                .setTitle(R.string.select_test_app)
                .setItems(labels) { _, index ->
                    // Reject an unobservable signer rather than silently
                    // downgrading to package-name/UID-only consent.
                    invalidateDiagnosticProbes()
                    verifiedGateway.clear()
                    invalidateRestrictedDebugUserScope()
                    recordDebugEvent(RestrictedDebugEvent.SELECTION_CHANGED)
                    selectedApp = readInstalledAppIdentity(packageManager, choices[index].packageName)
                        ?.takeIf { it.uid == choices[index].uid }
                        ?.let { choices[index].copy(signerFingerprint = it.signerFingerprint) }
                    testConfiguration = null
                    configurationStatus.setText(R.string.test_config_not_set)
                    configureButton.isEnabled = selectedApp != null
                    selectedStatus.text = selectedApp?.let { chosen ->
                        getString(R.string.selected_app_summary, chosen.label, chosen.packageName)
                    } ?: getString(R.string.no_app_selected)
                    clearButton.isEnabled = selectedApp != null
                    refreshVpnState()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
        clearButton = button(R.string.clear_app_selection, enabled = false) { clear ->
            invalidateDiagnosticProbes()
            verifiedGateway.clear()
            invalidateRestrictedDebugUserScope()
            recordDebugEvent(RestrictedDebugEvent.SCOPE_CLEARED)
            selectedApp = null
            testConfiguration = null
            configurationStatus.setText(R.string.test_config_not_set)
            configureButton.isEnabled = false
            selectedStatus.setText(R.string.no_app_selected)
            clear.isEnabled = false
            refreshVpnState()
        }
        row(chooseButton, clearButton)

        section(R.string.section_gateway)
        root.addView(configurationStatus)
        configureButton = button(R.string.configure_test_path, enabled = false) {
            if (selectedApp == null) return@button
            showRestrictedTestConfigurationDialog { configuration ->
                invalidateDiagnosticProbes()
                verifiedGateway.clear()
                // Changing the destination, credentials or gateway is
                // a new authorization scope. Stop the old live VPN;
                // merely clearing the next-start lease is insufficient.
                invalidateRestrictedDebugUserScope()
                recordDebugEvent(RestrictedDebugEvent.CONFIG_UPDATED)
                testConfiguration = configuration
                configurationStatus.text = getString(R.string.test_config_summary,
                    configuration.gatewayName, configuration.gatewayPort,
                    configuration.approvedHost,
                    configuration.approvedAddresses.joinToString(", ") { it.hostAddress ?: "" })
                refreshVpnState()
            }
        }
        row(configureButton)

        section(R.string.section_vpn)
        vpnStatus = text(R.string.vpn_readiness_not_checked)
        val requestConsentButton = button(R.string.request_vpn_consent, enabled = false) {
            requestVpnConsent()
        }
        consentButton = requestConsentButton
        row(requestConsentButton)

        section(R.string.section_check)
        text(R.string.check_note)
        val probeStatus = TextView(this).apply { setText(R.string.gateway_probe_not_run) }
        gatewayProbeStatus = probeStatus
        val authenticatedStatus = TextView(this).apply { setText(R.string.authenticated_probe_not_run) }
        authenticatedProbeStatus = authenticatedStatus
        // Both checks are explicit taps on the user's own gateway; neither
        // starts a VPN. No extra confirmation dialog (owner feedback, A1 re-test).
        val probeButton = button(R.string.probe_gateway_tls) {
            val selected = selectedApp ?: return@button
            val config = testConfiguration ?: return@button
            if (diagnosticProbes.runningProbe != null || observeVpnReadiness() !in listOf(
                    VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
                checkVpnReadiness()
                return@button
            }
            startGatewayTlsProbe(selected, config, probeStatus)
        }
        gatewayProbeButton = probeButton
        val authenticatedButton = button(R.string.authenticated_probe_button) {
            val selected = selectedApp ?: return@button
            val config = testConfiguration ?: return@button
            if (diagnosticProbes.runningProbe != null || observeVpnReadiness() !in listOf(
                    VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
                checkVpnReadiness()
                return@button
            }
            startAuthenticatedHttpsProbe(selected, config, authenticatedStatus)
        }
        authenticatedProbeButton = authenticatedButton
        row(probeButton, authenticatedButton)
        root.addView(probeStatus)
        root.addView(authenticatedStatus)

        if (isDebugActivationBuild()) {
            section(R.string.section_test)
            val testStatus = TextView(this).apply { setText(R.string.debug_test_not_started) }
            debugTestStatus = testStatus
            val startButton = button(R.string.debug_start_button, enabled = false) {
                val selected = selectedApp ?: return@button
                val config = testConfiguration ?: return@button
                val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
                val network = manager.activeNetwork ?: return@button
                if (!verifiedGateway.validFor(selected, config, network) ||
                    observeVpnReadiness() != VpnReadiness.PREPARED || diagnosticProbes.runningProbe != null) {
                    testStatus.setText(R.string.debug_test_not_ready)
                    updateDebugStartAvailability()
                    return@button
                }
                // Starting a VPN that captures the chosen app stays a separate, confirmed step.
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(R.string.debug_start_button)
                    .setMessage(R.string.debug_test_warning)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.debug_start_confirm) { _, _ ->
                        startRestrictedDebugTest(selected, config, network, testStatus)
                    }.show()
            }
            debugStartButton = startButton
            val stopButton = button(R.string.stop_restricted_vpn_test) {
                verifiedGateway.clear()
                invalidateRestrictedDebugUserScope()
                updateDebugStartAvailability()
            }
            row(startButton, stopButton)
            root.addView(testStatus)
            lastErrorStatus = TextView(this).apply { visibility = View.GONE }.also { root.addView(it) }
            row(button(R.string.debug_view_events) { showDebugEvents() })
        }
        // Keep every control reachable on small screens or large fonts.
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            isFillViewport = true
            addView(root)
        })
    }

    private fun showDebugEvents() {
        refreshLastFailure()
        // Explicit local preview; nothing is auto-sent or copied.
        val preview = RestrictedDebugEvents.journal.snapshot()
        AlertDialog.Builder(this)
            .setTitle(R.string.debug_view_events)
            .setMessage(preview)
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton(R.string.debug_clear_events) { _, _ ->
                RestrictedDebugEvents.journal.clear()
                refreshLastFailure()
            }
            .setPositiveButton(R.string.debug_copy_events) { _, _ ->
                try {
                    val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("BetterNet A1 debug log", preview))
                    debugTestStatus?.setText(R.string.debug_events_copied)
                } catch (_: RuntimeException) {
                    debugTestStatus?.setText(R.string.debug_events_copy_failed)
                }
            }.show()
    }

    /** The service shares this process; show its latest redacted failure. */
    private fun refreshLastFailure() {
        val view = lastErrorStatus ?: return
        val failure = RestrictedDebugEvents.journal.lastFailure()
        view.visibility = if (failure == null) View.GONE else View.VISIBLE
        view.text = failure?.let { getString(R.string.debug_last_error, it.toString()) } ?: ""
    }

    /** Poll the in-process journal for about the length of one test. */
    private fun watchDebugTest() {
        val until = SystemClock.elapsedRealtime() + RESTRICTED_DEBUG_MAX_RUNTIME_MS + 15_000L
        uiHandler.removeCallbacksAndMessages(DEBUG_WATCH_TOKEN)
        fun tick() {
            if (isDestroyed) return
            refreshLastFailure()
            if (SystemClock.elapsedRealtime() < until) {
                uiHandler.postAtTime({ tick() }, DEBUG_WATCH_TOKEN, SystemClock.uptimeMillis() + 2_000L)
            }
        }
        tick()
    }

    /** Readiness is cheap and read-only; check it whenever the scope changes. */
    private fun refreshVpnState() {
        consentButton?.isEnabled = selectedApp != null && testConfiguration != null
        if (selectedApp != null && testConfiguration != null) checkVpnReadiness()
        else vpnStatus?.setText(
            if (selectedApp == null) R.string.vpn_readiness_no_app else R.string.vpn_readiness_not_checked)
        updateDebugStartAvailability()
    }

    override fun onDestroy() {
        // Invalidate in-flight diagnostics before the Activity is discarded.
        // Network probes must not continue on a stale screen or selection.
        diagnosticProbes.invalidate()
        verifiedGateway.clear()
        RestrictedDebugActivationRegistry.handoff.clear()
        uiHandler.removeCallbacksAndMessages(DEBUG_WATCH_TOKEN)
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        networkStatus?.text = currentNetworkDescription()
        // Consent may have changed in the system dialog or while backgrounded.
        refreshVpnState()
        refreshLastFailure()
    }

    /**
     * Stages an owner-approved configuration in this Activity's memory. The
     * gateway address, website, IPs and DNS server (no secrets) are prefilled
     * from app-private preferences; the token is never stored, logged or
     * passed to the VPN by Intent. Activation revalidates everything again.
     */
    private fun showRestrictedTestConfigurationDialog(
        onConfigured: (RestrictedTestConfiguration) -> Unit,
    ) {
        val dp = resources.displayMetrics.density
        val prefs = getSharedPreferences(SETUP_PREFS, MODE_PRIVATE)
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((20 * dp).toInt(), (8 * dp).toInt(), (20 * dp).toInt(), 0)
        }
        fun label(textRes: Int, parent: LinearLayout = fields) = parent.addView(TextView(this).apply {
            setText(textRes)
            setPadding(0, (12 * dp).toInt(), 0, 0)
        })
        fun field(labelRes: Int, hintRes: Int?, value: String?, type: Int = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_URI, parent: LinearLayout = fields): EditText {
            label(labelRes, parent)
            return EditText(this).apply {
                hintRes?.let { setHint(it) }
                inputType = type
                isSingleLine = true
                isSaveEnabled = false
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                setText(value.orEmpty())
                parent.addView(this)
            }
        }
        val gateway = field(R.string.test_gateway_address, R.string.test_gateway_address_hint,
            prefs.getString("gateway", null))
        val token = field(R.string.test_gateway_token, R.string.test_gateway_token_hint, null,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val host = field(R.string.test_destination_host, null,
            prefs.getString("host", null) ?: "example.com")
        val ips = field(R.string.test_destination_ip, R.string.test_destination_ip_hint,
            prefs.getString("ips", null))
        val lookupStatus = TextView(this)
        fields.addView(Button(this).apply {
            setText(R.string.test_lookup_ips)
            setOnClickListener { lookupDestinationIps(host.text.toString().trim(), ips, lookupStatus) }
        })
        fields.addView(lookupStatus)
        // Rarely changed: hidden until asked for.
        val advanced = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        val dnsName = field(R.string.test_dns_name, null,
            prefs.getString("dns", null) ?: "dns.google", parent = advanced)
        fields.addView(Button(this).apply {
            setText(R.string.test_show_advanced)
            setOnClickListener { advanced.visibility = View.VISIBLE; visibility = View.GONE }
        })
        fields.addView(advanced)
        fields.addView(TextView(this).apply {
            setText(R.string.test_config_note)
            setPadding(0, (12 * dp).toInt(), 0, 0)
        })
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.configure_test_path)
            .setView(ScrollView(this).apply { addView(fields) })
            .setPositiveButton(R.string.save_test_config, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                // Point at the field to fix; never echo the token or exception text.
                val address = parseGatewayAddress(gateway.text.toString().trim())
                val hostName = host.text.toString().trim()
                val dns = dnsName.text.toString().trim()
                val tokenText = token.text.toString().trim()
                when {
                    address == null -> { gateway.error = getString(R.string.error_gateway_address); return@setOnClickListener }
                    !isValidTestToken(tokenText) -> { token.error = getString(R.string.error_token); return@setOnClickListener }
                    !isValidGatewayName(hostName) -> { host.error = getString(R.string.error_host); return@setOnClickListener }
                    !isValidGatewayName(dns) -> {
                        advanced.visibility = View.VISIBLE
                        dnsName.error = getString(R.string.error_host)
                        return@setOnClickListener
                    }
                }
                val configuration = try {
                    RestrictedTestConfiguration(address!!.first, address.second, dns, hostName,
                        ips.text.toString().trim(), tokenText)
                } catch (_: IllegalArgumentException) {
                    ips.error = getString(R.string.error_ips)
                    return@setOnClickListener
                }
                prefs.edit()
                    .putString("gateway", gateway.text.toString().trim())
                    .putString("host", hostName)
                    .putString("ips", ips.text.toString().trim())
                    .putString("dns", dns)
                    .apply()
                onConfigured(configuration)
                dialog.dismiss()
            }
        }
        dialog.setOnDismissListener { token.text.clear() }
        dialog.show()
    }

    /**
     * Fill the IP field from an ordinary lookup on the current (non-VPN)
     * network, for the user to review. This list is the independent
     * allowlist that the VPN test later checks DNS-over-TLS answers against.
     */
    private fun lookupDestinationIps(hostName: String, target: EditText, status: TextView) {
        if (!isValidGatewayName(hostName)) {
            status.setText(R.string.error_host)
            return
        }
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = manager.activeNetwork ?: run {
            status.setText(R.string.test_lookup_failed)
            return
        }
        status.setText(R.string.test_lookup_running)
        Thread({
            val found = try {
                network.getAllByName(hostName).filterIsInstance<java.net.Inet4Address>()
                    .mapNotNull { it.hostAddress }.distinct().take(DnsDestinationBinding.MAX_ANSWERS)
            } catch (_: Exception) { emptyList() }
            uiHandler.post {
                if (isDestroyed) return@post
                if (found.isEmpty()) status.setText(R.string.test_lookup_failed)
                else {
                    target.setText(found.joinToString(", "))
                    target.error = null
                    status.text = getString(R.string.test_lookup_found, found.size)
                }
            }
        }, "BetterNet-IpLookup").start()
    }

    /**
     * This is permission preparation only. No service start, TUN establishment,
     * packet forwarding, or gateway connection is reachable from this screen.
     * The user must confirm both our explanation and Android's system dialog.
     */
    private fun requestVpnConsent() {
        // Android's own consent dialog is the confirmation; no extra pre-dialog.
        if (!canRequestVpnConsent(selectedApp != null, testConfiguration != null, observeVpnReadiness())) {
            checkVpnReadiness()
            return
        }
        try {
            val consentIntent = VpnService.prepare(this)
            if (consentIntent != null) startActivityForResult(consentIntent, VPN_CONSENT_REQUEST)
            else checkVpnReadiness()
        } catch (_: SecurityException) {
            vpnStatus?.setText(R.string.vpn_readiness_unavailable)
        } catch (_: ActivityNotFoundException) {
            vpnStatus?.setText(R.string.vpn_readiness_unavailable)
        }
    }

    @Deprecated("Android Activity result callback for the platform VPN consent dialog")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_CONSENT_REQUEST) {
            // Never interpret RESULT_OK as permission to start a VPN. Recheck
            // Android's current state; selection/configuration may have reset.
            checkVpnReadiness()
        }
    }

    private fun invalidateRestrictedDebugUserScope() {
        recordDebugEvent(RestrictedDebugEvent.STOP_REQUESTED)
        revokeRestrictedDebugScope(RestrictedDebugActivationRegistry.handoff) {
            stopService(Intent(this, SelectedAppVpnService::class.java))
        }
        // The stop request is asynchronous; do not imply that Android has
        // already removed the TUN or foreground notification.
        debugTestStatus?.setText(R.string.debug_test_stop_requested)
    }

    private fun recordDebugEvent(event: RestrictedDebugEvent, detail: A1FailureDetail? = null) {
        RestrictedDebugEvents.record(
            applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0, event, detail,
        )
        refreshLastFailure()
    }

    private fun isDebugActivationBuild(): Boolean =
        applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    private fun updateDebugStartAvailability() {
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val ready = observeVpnReadiness() == VpnReadiness.PREPARED
        val approved = verifiedGateway.validFor(
            selectedApp, testConfiguration, manager.activeNetwork
        )
        debugStartButton?.isEnabled = canOfferRestrictedDebugStart(
            isDebugActivationBuild(), ready && diagnosticProbes.runningProbe == null, approved,
        )
    }

    /** This is the only user-driven debug VPN start path. Consent and the
     * previously verified HTTPS gateway are necessary, but not sufficient:
     * the Service validates all mutable Android state again before its TUN.
     */
    private fun startRestrictedDebugTest(
        selected: AppChoice, config: RestrictedTestConfiguration,
        network: Network, status: TextView,
    ) {
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        if (!isDebugActivationBuild() || selectedApp !== selected ||
            testConfiguration !== config || manager.activeNetwork != network ||
            !verifiedGateway.validFor(selected, config, network) ||
            observeVpnReadiness() != VpnReadiness.PREPARED || diagnosticProbes.runningProbe != null) {
            status.setText(R.string.debug_test_not_ready)
            updateDebugStartAvailability()
            return
        }
        verifiedGateway.clear() // One successful preflight authorizes at most one start attempt.
        updateDebugStartAvailability()
        try {
            val ticket = RestrictedActivationTicket.forFutureExplicitConfirmation(selected, config)
            val handle = RestrictedDebugActivationRegistry.handoff.stage(
                ticket, selected, config, network.networkHandle
            )
            recordDebugEvent(RestrictedDebugEvent.START_REQUESTED)
            startForegroundService(Intent(this, SelectedAppVpnService::class.java)
                .setAction(ACTION_START_RESTRICTED_DEBUG)
                .putExtra(EXTRA_RESTRICTED_HANDLE, handle))
            status.setText(R.string.debug_test_start_requested)
            watchDebugTest()
        } catch (_: RuntimeException) {
            RestrictedDebugActivationRegistry.handoff.clear()
            recordDebugEvent(RestrictedDebugEvent.START_REQUEST_FAILED)
            status.setText(R.string.debug_test_start_failed)
        }
    }

    /** In-flight diagnostics become stale when selection, configuration or the screen changes. */
    private fun invalidateDiagnosticProbes() {
        when (diagnosticProbes.invalidate()) {
            DiagnosticProbe.GATEWAY_TLS -> gatewayProbeStatus?.setText(R.string.probe_cancelled)
            DiagnosticProbe.AUTHENTICATED_HTTPS -> authenticatedProbeStatus?.setText(R.string.probe_cancelled)
            null -> Unit
        }
    }

    /** Diagnostic buttons are usable whenever no probe owns the shared in-flight slot. */
    private fun refreshDiagnosticButtons() {
        val enabled = diagnosticProbes.buttonsEnabled
        gatewayProbeButton?.isEnabled = enabled
        authenticatedProbeButton?.isEnabled = enabled
        // The debug VPN start also waits for the shared diagnostic slot.
        updateDebugStartAvailability()
    }

    /** One user-confirmed TLS handshake on a pinned non-VPN network, never a VPN start. */
    private fun startGatewayTlsProbe(
        selected: AppChoice, config: RestrictedTestConfiguration, status: TextView,
    ) {
        if (diagnosticProbes.runningProbe != null || selectedApp != selected ||
            testConfiguration !== config ||
            observeVpnReadiness() !in listOf(VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
            checkVpnReadiness()
            return
        }
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = manager.activeNetwork ?: run {
            status.setText(R.string.gateway_probe_failed)
            return
        }
        val generation = diagnosticProbes.tryStart(DiagnosticProbe.GATEWAY_TLS) ?: return
        refreshDiagnosticButtons()
        status.setText(R.string.gateway_probe_running)
        Thread({
            var success = false
            var fatal: Error? = null
            var failure: A1FailureDetail? = null
            try {
                probeGatewayTlsWithoutVpn(manager, network, packageManager, packageName,
                    selected, config.gatewayName, config.gatewayPort) {
                        diagnosticProbes.isStillCurrent(generation, isDestroyed)
                    }
                success = true
            } catch (error: Exception) {
                // Redacted: no credential, host names or IPs (see A1FailureDetail).
                failure = config.failureDetail(error, A1StageTrace.last())
            } catch (error: Error) {
                fatal = error
            } finally {
                // Even a stale or fatal probe releases the slot and re-enables the buttons.
                Handler(Looper.getMainLooper()).post {
                    val completion = diagnosticProbes.finish(
                        DiagnosticProbe.GATEWAY_TLS, generation, isDestroyed)
                    if (isDestroyed) return@post
                    refreshDiagnosticButtons()
                    status.text = when {
                        completion == ProbeCompletion.STALE -> getString(R.string.probe_cancelled)
                        success -> getString(R.string.gateway_probe_success)
                        failure != null -> getString(R.string.probe_failure_detail,
                            getString(R.string.gateway_probe_failed), failure.toString())
                        else -> getString(R.string.gateway_probe_failed)
                    }
                }
            }
            fatal?.let { throw it }
        }, "BetterNet-GatewayTlsProbe").start()
    }

    /** Explicit diagnostic only: authenticates a gateway and reads one HTTPS status. */
    private fun startAuthenticatedHttpsProbe(
        selected: AppChoice, config: RestrictedTestConfiguration, status: TextView,
    ) {
        if (diagnosticProbes.runningProbe != null || selectedApp != selected || testConfiguration !== config ||
            observeVpnReadiness() !in listOf(VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
            checkVpnReadiness()
            return
        }
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = manager.activeNetwork ?: run {
            status.setText(R.string.authenticated_probe_failed)
            return
        }
        val generation = diagnosticProbes.tryStart(DiagnosticProbe.AUTHENTICATED_HTTPS) ?: return
        verifiedGateway.clear()
        refreshDiagnosticButtons()
        status.setText(R.string.authenticated_probe_running)
        Thread({
            var response: Int? = null
            var fatal: Error? = null
            var failure: A1FailureDetail? = null
            try {
                response = probeApprovedHttpsThroughGatewayWithoutVpn(
                    manager, network, packageManager, packageName, selected, config
                ) {
                    diagnosticProbes.isStillCurrent(generation, isDestroyed)
                }
            } catch (error: Exception) {
                // Redacted: no credential, host names or IPs (see A1FailureDetail).
                failure = config.failureDetail(error, A1StageTrace.last())
            } catch (error: Error) {
                fatal = error
            } finally {
                // Even a stale or fatal probe releases the slot and re-enables the buttons.
                val result = response
                Handler(Looper.getMainLooper()).post {
                    val completion = diagnosticProbes.finish(
                        DiagnosticProbe.AUTHENTICATED_HTTPS, generation, isDestroyed)
                    if (isDestroyed) return@post
                    refreshDiagnosticButtons()
                    if (completion == ProbeCompletion.CURRENT && result != null &&
                        selectedApp === selected && testConfiguration === config) {
                        verifiedGateway.approve(selected, config, network)
                        recordDebugEvent(RestrictedDebugEvent.HTTPS_PREFLIGHT_PASSED)
                    } else {
                        recordDebugEvent(RestrictedDebugEvent.HTTPS_PREFLIGHT_FAILED, failure)
                    }
                    status.text = when {
                        completion == ProbeCompletion.STALE -> getString(R.string.probe_cancelled)
                        result == null && failure != null -> getString(R.string.probe_failure_detail,
                            getString(R.string.authenticated_probe_failed), failure.toString())
                        result == null -> getString(R.string.authenticated_probe_failed)
                        else -> getString(R.string.authenticated_probe_response, result)
                    }
                    updateDebugStartAvailability()
                }
            }
            fatal?.let { throw it }
        }, "BetterNet-AuthenticatedHttpsProbe").start()
    }

    private fun checkVpnReadiness() {
        vpnStatus?.setText(when (observeVpnReadiness()) {
            null -> R.string.vpn_readiness_unavailable
            VpnReadiness.NO_APP -> R.string.vpn_readiness_no_app
            VpnReadiness.APP_UNAVAILABLE -> R.string.vpn_readiness_app_unavailable
            VpnReadiness.VPN_ACTIVE -> R.string.vpn_readiness_vpn_active
            VpnReadiness.NETWORK_UNAVAILABLE -> R.string.vpn_readiness_network_unavailable
            VpnReadiness.NEEDS_CONSENT -> R.string.vpn_readiness_consent_required
            VpnReadiness.PREPARED -> R.string.vpn_readiness_prepared
        })
        updateDebugStartAvailability()
    }

    /** Snapshot only; absence of a visible VPN is not proof of coexistence. */
    private fun observeVpnReadiness(): VpnReadiness? {
        val selected = selectedApp ?: return VpnReadiness.NO_APP
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        return try {
            // The app can be removed or lose its launcher entry after selection.
            // Never request device-level VPN permission for a stale scope.
            val currentIdentity = readInstalledAppIdentity(packageManager, selected.packageName)
            val selectedStillAvailable = currentIdentity?.let {
                it.uid == selected.uid && selectedAppStillInstalled(
                    selected, availableLauncherApps(), it.signerFingerprint)
            } == true
            val defaultCaps = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) }
            var vpnFound = defaultCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            var observationComplete = true
            for (network in manager.allNetworks) {
                val caps = manager.getNetworkCapabilities(network)
                if (caps == null) observationComplete = false
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) vpnFound = true
            }
            // INTERNET is only a declared capability, not proof of reachability.
            // Do not require VALIDATED: restricted networks may lack it.
            val available = defaultCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            val prepared = if (selectedStillAvailable && available && observationComplete && !vpnFound) {
                VpnService.prepare(this) == null
            } else false
            vpnReadiness(true, selectedStillAvailable, vpnFound, available, observationComplete, prepared)
        } catch (_: SecurityException) {
            null
        }
    }

    private fun availableLauncherApps(): List<AppChoice> {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val candidates = packageManager.queryIntentActivities(launcher, 0).mapNotNull { info ->
            val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
            // Launcher aliases may have misleading activity labels. Consent is per package,
            // so show the canonical application label rather than a shortcut label.
            val appInfo = info.activityInfo.applicationInfo ?: return@mapNotNull null
            if (appInfo.packageName != pkg) return@mapNotNull null
            val appLabel = appInfo.loadLabel(packageManager)
            AppChoice(pkg, appLabel?.toString()?.trim().orEmpty().ifBlank { pkg }, appInfo.uid)
        }
        return selectableApps(candidates, packageName)
    }

    private fun currentNetworkDescription(): String {
        val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) }
        val state = ConnectionState(
            present = caps != null,
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            captivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true,
            metered = caps != null && manager.isActiveNetworkMetered,
            kind = when {
                caps == null -> ConnectionState.Kind.NONE
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> ConnectionState.Kind.VPN
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> ConnectionState.Kind.WIFI
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> ConnectionState.Kind.CELLULAR
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ConnectionState.Kind.ETHERNET
                else -> ConnectionState.Kind.OTHER
            },
        )
        val assessment = when (state.assessment()) {
            ConnectionState.Assessment.DISCONNECTED -> R.string.state_disconnected
            ConnectionState.Assessment.CAPTIVE -> R.string.state_captive
            ConnectionState.Assessment.UNVALIDATED -> R.string.state_unvalidated
            ConnectionState.Assessment.VALIDATED -> R.string.state_validated
        }
        val kind = when (state.kind) {
            ConnectionState.Kind.NONE -> R.string.type_none
            ConnectionState.Kind.WIFI -> R.string.type_wifi
            ConnectionState.Kind.CELLULAR -> R.string.type_cellular
            ConnectionState.Kind.ETHERNET -> R.string.type_ethernet
            ConnectionState.Kind.VPN -> R.string.type_vpn
            ConnectionState.Kind.OTHER -> R.string.type_other
        }
        val cost = if (state.metered) R.string.metered_yes else R.string.metered_no
        return getString(R.string.network_summary,
            getString(assessment), getString(kind), getString(cost))
    }
}
