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
    private companion object { const val VPN_CONSENT_REQUEST = 301 }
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
            val pad = (24 * dp).toInt()
            setPadding(pad, pad, pad, pad)
        }
        root.addView(TextView(this).apply {
            setText(R.string.app_name)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 26f)
        })
        root.addView(TextView(this).apply {
            setText(R.string.preview_scope)
            setPadding(0, (16 * dp).toInt(), 0, (16 * dp).toInt())
        })
        val status = TextView(this).apply {
            setText(R.string.not_checked)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
        }
        root.addView(status)
        root.addView(Button(this).apply {
            setText(R.string.refresh_network)
            setOnClickListener { status.text = currentNetworkDescription() }
        })

        val selectedStatus = TextView(this).apply {
            setText(R.string.no_app_selected)
            setPadding(0, (16 * dp).toInt(), 0, 0)
        }
        root.addView(selectedStatus)
        val readiness = TextView(this).apply {
            setText(R.string.vpn_readiness_not_checked)
            setPadding(0, (16 * dp).toInt(), 0, 0)
        }
        vpnStatus = readiness
        val configurationStatus = TextView(this).apply {
            setText(R.string.test_config_not_set)
            setPadding(0, (16 * dp).toInt(), 0, 0)
        }
        val configureButton = Button(this).apply {
            setText(R.string.configure_test_path)
            isEnabled = false
            setOnClickListener {
                if (selectedApp != null) {
                    showRestrictedTestConfigurationDialog { configuration ->
                        invalidateDiagnosticProbes()
                        verifiedGateway.clear()
                        // Changing the destination, credentials or gateway is
                        // a new authorization scope. Stop the old live VPN;
                        // merely clearing the next-start lease is insufficient.
                        invalidateRestrictedDebugUserScope()
                        recordDebugEvent(RestrictedDebugEvent.CONFIG_UPDATED)
                        testConfiguration = configuration
                        updateDebugStartAvailability()
                        consentButton?.isEnabled = true
                        configurationStatus.text = getString(R.string.test_config_summary,
                            configuration.gatewayName, configuration.gatewayPort,
                            configuration.approvedHost, configuration.approvedAddress.hostAddress)
                    }
                }
            }
        }
        val checkVpnButton = Button(this).apply {
            setText(R.string.check_vpn_readiness)
            isEnabled = false
            setOnClickListener { checkVpnReadiness() }
        }
        val requestConsentButton = Button(this).apply {
            setText(R.string.request_vpn_consent)
            isEnabled = false
            setOnClickListener { requestVpnConsent() }
        }
        consentButton = requestConsentButton
        val clearButton = Button(this).apply {
            setText(R.string.clear_app_selection)
            isEnabled = false
            setOnClickListener {
                invalidateDiagnosticProbes()
                verifiedGateway.clear()
                invalidateRestrictedDebugUserScope()
                recordDebugEvent(RestrictedDebugEvent.SCOPE_CLEARED)
                selectedApp = null
                testConfiguration = null
                updateDebugStartAvailability()
                requestConsentButton.isEnabled = false
                configurationStatus.setText(R.string.test_config_not_set)
                configureButton.isEnabled = false
                selectedStatus.setText(R.string.no_app_selected)
                vpnStatus?.setText(R.string.vpn_readiness_not_checked)
                checkVpnButton.isEnabled = false
                isEnabled = false
            }
        }
        root.addView(Button(this).apply {
            setText(R.string.select_test_app)
            setOnClickListener {
                val choices = availableLauncherApps()
                if (choices.isEmpty()) {
                    AlertDialog.Builder(this@MainActivity)
                        .setMessage(R.string.no_selectable_apps)
                        .setPositiveButton(android.R.string.ok, null)
                        .show()
                } else {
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
                            updateDebugStartAvailability()
                            requestConsentButton.isEnabled = false
                            configurationStatus.setText(R.string.test_config_not_set)
                            configureButton.isEnabled = selectedApp != null
                            selectedStatus.text = selectedApp?.let { chosen ->
                                getString(R.string.selected_app_summary, chosen.label, chosen.packageName)
                            } ?: getString(R.string.no_app_selected)
                            clearButton.isEnabled = selectedApp != null
                            checkVpnButton.isEnabled = selectedApp != null
                            vpnStatus?.setText(if (selectedApp == null)
                                R.string.vpn_readiness_app_unavailable else R.string.vpn_readiness_not_checked)
                        }
                        .setNegativeButton(android.R.string.cancel, null)
                        .show()
                }
            }
        })
        root.addView(clearButton)
        root.addView(configurationStatus)
        root.addView(configureButton)
        root.addView(readiness)
        root.addView(checkVpnButton)
        root.addView(requestConsentButton)
        val probeStatus = TextView(this).apply { setText(R.string.gateway_probe_not_run) }
        gatewayProbeStatus = probeStatus
        val probeButton = Button(this).apply {
            setText(R.string.probe_gateway_tls)
            setOnClickListener {
                val selected = selectedApp ?: return@setOnClickListener
                val config = testConfiguration ?: return@setOnClickListener
                if (diagnosticProbes.runningProbe != null || observeVpnReadiness() !in listOf(
                        VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
                    checkVpnReadiness()
                    return@setOnClickListener
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(R.string.probe_gateway_tls)
                    .setMessage(R.string.gateway_probe_warning)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.gateway_probe_confirm) { _, _ ->
                        startGatewayTlsProbe(selected, config, probeStatus)
                    }.show()
            }
        }
        gatewayProbeButton = probeButton
        root.addView(probeButton)
        root.addView(probeStatus)
        val authenticatedStatus = TextView(this).apply {
            setText(R.string.authenticated_probe_not_run)
        }
        authenticatedProbeStatus = authenticatedStatus
        val authenticatedButton = Button(this).apply {
            setText(R.string.authenticated_probe_button)
            setOnClickListener {
                val selected = selectedApp ?: return@setOnClickListener
                val config = testConfiguration ?: return@setOnClickListener
                if (diagnosticProbes.runningProbe != null || observeVpnReadiness() !in listOf(
                        VpnReadiness.NEEDS_CONSENT, VpnReadiness.PREPARED)) {
                    checkVpnReadiness()
                    return@setOnClickListener
                }
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(R.string.authenticated_probe_button)
                    .setMessage(R.string.authenticated_probe_warning)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.authenticated_probe_confirm) { _, _ ->
                        startAuthenticatedHttpsProbe(selected, config, authenticatedStatus)
                    }.show()
            }
        }
        authenticatedProbeButton = authenticatedButton
        root.addView(authenticatedButton)
        root.addView(authenticatedStatus)
        if (isDebugActivationBuild()) {
            val testStatus = TextView(this).apply { setText(R.string.debug_test_not_started) }
            debugTestStatus = testStatus
            val startButton = Button(this).apply {
                setText(R.string.debug_start_button)
                isEnabled = false
                setOnClickListener {
                    val selected = selectedApp ?: return@setOnClickListener
                    val config = testConfiguration ?: return@setOnClickListener
                    val manager = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
                    val network = manager.activeNetwork ?: return@setOnClickListener
                    if (!verifiedGateway.validFor(selected, config, network) ||
                        observeVpnReadiness() != VpnReadiness.PREPARED || diagnosticProbes.runningProbe != null) {
                        testStatus.setText(R.string.debug_test_not_ready)
                        updateDebugStartAvailability()
                        return@setOnClickListener
                    }
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle(R.string.debug_start_button)
                        .setMessage(R.string.debug_test_warning)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.debug_start_confirm) { _, _ ->
                            startRestrictedDebugTest(selected, config, network, testStatus)
                        }.show()
                }
            }
            debugStartButton = startButton
            root.addView(startButton)
            root.addView(Button(this).apply {
                setText(R.string.stop_restricted_vpn_test)
                setOnClickListener {
                    verifiedGateway.clear()
                    invalidateRestrictedDebugUserScope()
                    updateDebugStartAvailability()
                }
            })
            root.addView(testStatus)
            root.addView(Button(this).apply {
                setText(R.string.debug_view_events)
                setOnClickListener {
                    // Explicit local preview; nothing is auto-sent or copied.
                    val preview = RestrictedDebugEvents.journal.snapshot()
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle(R.string.debug_view_events)
                        .setMessage(preview)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setNeutralButton(R.string.debug_clear_events) { _, _ ->
                            RestrictedDebugEvents.journal.clear()
                        }
                        .setPositiveButton(R.string.debug_copy_events) { _, _ ->
                            try {
                                val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                                clipboard.setPrimaryClip(ClipData.newPlainText(
                                    "BetterNet A1 diagnostic events", preview,
                                ))
                                debugTestStatus?.setText(R.string.debug_events_copied)
                            } catch (_: RuntimeException) {
                                debugTestStatus?.setText(R.string.debug_events_copy_failed)
                            }
                        }.show()
                }
            })
        }
        // Keep the selection and clear controls reachable on small screens or large fonts.
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            isFillViewport = true
            addView(root)
        })
    }

    override fun onDestroy() {
        // Invalidate in-flight diagnostics before the Activity is discarded.
        // Network probes must not continue on a stale screen or selection.
        diagnosticProbes.invalidate()
        verifiedGateway.clear()
        RestrictedDebugActivationRegistry.handoff.clear()
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        // Consent may have changed in the system dialog or while backgrounded.
        if (selectedApp != null && testConfiguration != null) checkVpnReadiness()
        else vpnStatus?.setText(R.string.vpn_readiness_not_checked)
        updateDebugStartAvailability()
    }

    /**
     * Only stages an owner-approved configuration in this Activity's memory.
     * No credential is stored, logged, transmitted or passed to the dormant VPN.
     * A future activation must revalidate app selection, consent and allowlists.
     */
    private fun showRestrictedTestConfigurationDialog(
        onConfigured: (RestrictedTestConfiguration) -> Unit,
    ) {
        val dp = resources.displayMetrics.density
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((16 * dp).toInt(), 0, (16 * dp).toInt(), 0)
        }
        fun field(hintRes: Int, type: Int = InputType.TYPE_CLASS_TEXT): EditText =
            EditText(this).apply {
                setHint(hintRes)
                inputType = type
                isSaveEnabled = false
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                fields.addView(this)
            }
        val gatewayName = field(R.string.test_gateway_name)
        val gatewayPort = field(R.string.test_gateway_port, InputType.TYPE_CLASS_NUMBER)
        val dnsName = field(R.string.test_dns_name)
        val approvedHost = field(R.string.test_destination_host)
        val approvedIp = field(R.string.test_destination_ip)
        val token = field(R.string.test_gateway_token,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val error = TextView(this)
        fields.addView(error)
        val dialog = AlertDialog.Builder(this)
            .setTitle(R.string.configure_test_path)
            .setMessage(R.string.test_config_warning)
            .setView(ScrollView(this).apply { addView(fields) })
            .setPositiveButton(R.string.save_test_config, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                try {
                    val configuration = RestrictedTestConfiguration(
                        gatewayName.text.toString(), gatewayPort.text.toString().toIntOrNull() ?: 0,
                        dnsName.text.toString(), approvedHost.text.toString(),
                        approvedIp.text.toString(), token.text.toString())
                    onConfigured(configuration)
                    dialog.dismiss()
                } catch (_: IllegalArgumentException) {
                    // Do not echo credentials or arbitrary exception text to UI/logs.
                    error.setText(R.string.test_config_invalid)
                }
            }
        }
        dialog.setOnDismissListener { token.text.clear() }
        dialog.show()
    }

    /**
     * This is permission preparation only. No service start, TUN establishment,
     * packet forwarding, or gateway connection is reachable from this screen.
     * The user must confirm both our explanation and Android's system dialog.
     */
    private fun requestVpnConsent() {
        val consentApp = selectedApp
        val consentConfig = testConfiguration
        if (!canRequestVpnConsent(consentApp != null, consentConfig != null, observeVpnReadiness())) {
            checkVpnReadiness()
            return
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.request_vpn_consent)
            .setMessage(R.string.vpn_consent_warning)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.continue_to_system_consent) { _, _ ->
                // Recheck immediately: network/VPN ownership can change while
                // the confirmation dialog is visible.
                if (selectedApp != consentApp || testConfiguration !== consentConfig ||
                    !canRequestVpnConsent(selectedApp != null, testConfiguration != null, observeVpnReadiness())) {
                    checkVpnReadiness()
                    return@setPositiveButton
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
            .show()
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

    private fun recordDebugEvent(event: RestrictedDebugEvent) {
        RestrictedDebugEvents.record(
            applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0, event,
        )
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
            try {
                probeGatewayTlsWithoutVpn(manager, network, packageManager, packageName,
                    selected, config.gatewayName, config.gatewayPort) {
                        diagnosticProbes.isStillCurrent(generation, isDestroyed)
                    }
                success = true
            } catch (_: Exception) {
                // Never expose DNS, credentials, endpoint details or exception text in UI/logs.
            } catch (error: Error) {
                fatal = error
            } finally {
                // Even a stale or fatal probe releases the slot and re-enables the buttons.
                Handler(Looper.getMainLooper()).post {
                    val completion = diagnosticProbes.finish(
                        DiagnosticProbe.GATEWAY_TLS, generation, isDestroyed)
                    if (isDestroyed) return@post
                    refreshDiagnosticButtons()
                    status.setText(when {
                        completion == ProbeCompletion.STALE -> R.string.probe_cancelled
                        success -> R.string.gateway_probe_success
                        else -> R.string.gateway_probe_failed
                    })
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
            try {
                response = probeApprovedHttpsThroughGatewayWithoutVpn(
                    manager, network, packageManager, packageName, selected, config
                ) {
                    diagnosticProbes.isStillCurrent(generation, isDestroyed)
                }
            } catch (_: Exception) {
                // Never display/log credentials, hostnames or exception details.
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
                        recordDebugEvent(RestrictedDebugEvent.HTTPS_PREFLIGHT_FAILED)
                    }
                    status.text = when {
                        completion == ProbeCompletion.STALE -> getString(R.string.probe_cancelled)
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
