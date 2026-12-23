package com.example.simpleproxyvpn

import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Bundle
import android.os.IBinder
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import java.util.UUID

/**
 * Two-screen UI over the unchanged VPN service:
 *
 *  - profile list (entry screen, no keyboard, no auto-saving);
 *  - profile form (same fields as before + name, back arrow, logs).
 *
 * Fields are written to [ProfileStore] only on Save or Start. Starting a
 * profile that is not running first stops the currently running one.
 */
class MainActivity : AppCompatActivity() {

    private var store: ProfileStore? = null
    private var profiles: MutableList<Profile> = mutableListOf()
    private var activeProfileId: String? = null
    private var isRunning = false
    private var currentStatus = "Disconnected"

    // Which screen is shown; editingId != null means the form is open.
    private var editingId: String? = null
    private var formSnapshot = ""

    private var pendingStartProfile: Profile? = null

    private var vpnService: SimpleProxyVpnService? = null
    private var serviceBound = false

    private val VPN_REQUEST_CODE = 123

    // List screen views (only valid while the list is shown).
    private var profilesRecyclerView: RecyclerView? = null
    private var emptyListTextView: TextView? = null
    private var listStatusTextView: TextView? = null
    private var profileAdapter: ProfileAdapter? = null

    // Profile form views (only valid while the form is shown).
    private var nameEditText: EditText? = null
    private var serverIpEditText: EditText? = null
    private var serverPortEditText: EditText? = null
    private var xorKeyEditText: EditText? = null
    private var passwordEditText: EditText? = null
    private var localProxyPortEditText: EditText? = null
    private var dnsEditText: EditText? = null
    private var profileTitleTextView: TextView? = null
    private var statusTextView: TextView? = null
    private var startStopButton: Button? = null
    private var logsTextView: TextView? = null
    private var logsScrollView: ScrollView? = null

    private val logReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                SimpleProxyVpnService.ACTION_STATUS -> {
                    val status =
                        intent.getStringExtra(SimpleProxyVpnService.EXTRA_STATUS) ?: ""
                    currentStatus = status
                    updateStatus(status)
                    appendLog("[status] $status")
                    when {
                        status.contains("Running", ignoreCase = true) ||
                            status.contains("Auth OK", ignoreCase = true) -> isRunning = true
                        status.contains("Disconnected", ignoreCase = true) ||
                            status.contains("Error", ignoreCase = true) -> {
                            isRunning = false
                            setActiveProfileId(null)
                        }
                    }
                    updateRunningUI()
                }
                SimpleProxyVpnService.ACTION_LOG -> {
                    appendLog(
                        intent.getStringExtra(SimpleProxyVpnService.EXTRA_MESSAGE) ?: ""
                    )
                }
            }
        }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            vpnService = (service as? SimpleProxyVpnService.LocalBinder)?.service
            serviceBound = true
            // Reconcile persisted active id with the real service state
            // (e.g. app reopened while the tunnel is up, or killed).
            isRunning = vpnService?.isRunning == true
            if (!isRunning) setActiveProfileId(null)
            updateRunningUI()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            vpnService = null
            serviceBound = false
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        store = ProfileStore(this)
        profiles = store!!.loadAll()
        activeProfileId = store!!.activeProfileId()

        val filter = IntentFilter().apply {
            addAction(SimpleProxyVpnService.ACTION_STATUS)
            addAction(SimpleProxyVpnService.ACTION_LOG)
        }
        registerReceiver(logReceiver, filter)

        bindService(
            Intent(this, SimpleProxyVpnService::class.java),
            serviceConnection,
            Context.BIND_AUTO_CREATE
        )

        showList()
    }

    override fun onDestroy() {
        super.onDestroy()
        unregisterReceiver(logReceiver)
        if (serviceBound) {
            unbindService(serviceConnection)
            serviceBound = false
        }
    }

    override fun onBackPressed() {
        if (editingId != null) {
            onBackFromForm()
        } else {
            super.onBackPressed()
        }
    }

    // ------------------------------------------------------------- screens

    private fun showList() {
        editingId = null
        hideKeyboard()
        store?.let { profiles = it.loadAll() }
        setContentView(R.layout.activity_main)

        emptyListTextView = findViewById(R.id.emptyListTextView)
        listStatusTextView = findViewById(R.id.listStatusTextView)
        profilesRecyclerView = findViewById(R.id.profilesRecyclerView)
        profilesRecyclerView?.layoutManager = LinearLayoutManager(this)
        profileAdapter = ProfileAdapter(
            profiles, activeProfileId,
            onOpen = { showProfile(it) },
            onPlayStop = { onPlayStop(it) },
            onDelete = { onDelete(it) }
        )
        profilesRecyclerView?.adapter = profileAdapter

        findViewById<ImageButton>(R.id.addProfileButton)
            .setOnClickListener { showProfile(null) }

        refreshList()
        updateRunningUI()
    }

    private fun showProfile(profile: Profile?) {
        editingId = profile?.id ?: UUID.randomUUID().toString()
        hideKeyboard()
        setContentView(R.layout.activity_profile)

        nameEditText = findViewById(R.id.nameEditText)
        serverIpEditText = findViewById(R.id.server_ipEditText)
        serverPortEditText = findViewById(R.id.server_portEditText)
        xorKeyEditText = findViewById(R.id.xor_keyEditText)
        passwordEditText = findViewById(R.id.passwordEditText)
        localProxyPortEditText = findViewById(R.id.local_proxy_portEditText)
        dnsEditText = findViewById(R.id.dnsEditText)
        profileTitleTextView = findViewById(R.id.profileTitleTextView)
        statusTextView = findViewById(R.id.statusTextView)
        startStopButton = findViewById(R.id.startStopButton)
        logsTextView = findViewById(R.id.logsTextView)
        logsScrollView = findViewById(R.id.logsScrollView)

        profileTitleTextView?.text =
            profile?.displayName() ?: getString(R.string.new_profile)

        nameEditText?.setText(profile?.name ?: "")
        serverIpEditText?.setText(profile?.serverIp ?: "")
        serverPortEditText?.setText(profile?.serverPort ?: "")
        xorKeyEditText?.setText(profile?.xorKey ?: "")
        passwordEditText?.setText(profile?.password ?: "")
        localProxyPortEditText?.setText(profile?.localProxyPort ?: "")
        dnsEditText?.setText(profile?.dns ?: "")

        findViewById<View>(R.id.backButton).setOnClickListener { onBackFromForm() }
        findViewById<Button>(R.id.saveButton).setOnClickListener {
            if (saveFormProfile()) Toast.makeText(this, R.string.saved, Toast.LENGTH_SHORT).show()
        }
        startStopButton?.setOnClickListener {
            if (editingId == activeProfileId && isRunning) stopVpnService()
            else startFromForm()
        }

        updateStatus(currentStatus)
        updateRunningUI()
        formSnapshot = snapshotForm()
        // No programmatic focus: opening the form must not raise the keyboard.
        currentFocus?.clearFocus()
    }

    private fun onBackFromForm() {
        if (snapshotForm() != formSnapshot) {
            AlertDialog.Builder(this)
                .setTitle(R.string.discard_changes_title)
                .setMessage(R.string.discard_changes_message)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.discard_changes_title) { _, _ -> showList() }
                .show()
        } else {
            showList()
        }
    }

    // ------------------------------------------------------------- form data

    private fun snapshotForm(): String = listOf(
        nameEditText?.text?.toString() ?: "",
        serverIpEditText?.text?.toString() ?: "",
        serverPortEditText?.text?.toString() ?: "",
        xorKeyEditText?.text?.toString() ?: "",
        passwordEditText?.text?.toString() ?: "",
        localProxyPortEditText?.text?.toString() ?: "",
        dnsEditText?.text?.toString() ?: ""
    ).joinToString("\u0001")

    /** Raw form values; name default (host) applied only when saving. */
    private fun collectForm(): Profile = Profile(
        id = editingId ?: UUID.randomUUID().toString(),
        name = nameEditText?.text?.toString() ?: "",
        serverIp = serverIpEditText?.text?.toString() ?: "",
        serverPort = serverPortEditText?.text?.toString() ?: "",
        xorKey = xorKeyEditText?.text?.toString() ?: "",
        password = passwordEditText?.text?.toString() ?: "",
        localProxyPort = localProxyPortEditText?.text?.toString() ?: "",
        dns = dnsEditText?.text?.toString() ?: ""
    )

    /** Upserts the form into the store. Returns false if no store yet. */
    private fun saveFormProfile(): Boolean {
        val profile = collectForm()
        if (profile.name.isBlank()) profile.name = profile.serverIp
        val index = profiles.indexOfFirst { it.id == profile.id }
        if (index >= 0) profiles[index] = profile else profiles.add(profile)
        store?.saveAll(profiles) ?: return false
        profileTitleTextView?.text = profile.displayName()
        formSnapshot = snapshotForm()
        return true
    }

    // ------------------------------------------------------------- list actions

    private fun refreshList() {
        emptyListTextView?.visibility =
            if (profiles.isEmpty()) View.VISIBLE else View.GONE
        profileAdapter?.setProfiles(profiles, activeProfileId)
    }

    private fun onPlayStop(profile: Profile) {
        if (profile.id == activeProfileId) stopVpnService()
        else startProfile(profile)
    }

    private fun onDelete(profile: Profile) {
        if (profile.id == activeProfileId) {
            Toast.makeText(this, R.string.running_profile_cannot_be_deleted, Toast.LENGTH_SHORT)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.delete_confirm_title)
            .setMessage(getString(R.string.delete_confirm_message, profile.displayName()))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                profiles.removeAll { it.id == profile.id }
                store?.saveAll(profiles)
                refreshList()
            }
            .show()
    }

    // ------------------------------------------------------------- VPN control

    private fun startFromForm() {
        // Starting intentionally persists the form first.
        if (!saveFormProfile()) return
        val profile = profiles.firstOrNull { it.id == editingId } ?: collectForm()
        if (!profile.isComplete()) {
            Toast.makeText(this, R.string.fill_required_fields, Toast.LENGTH_SHORT).show()
            return
        }
        startProfile(profile)
    }

    private fun startProfile(profile: Profile) {
        // Starting a different profile stops the running one first,
        // exactly as if Stop had been pressed on it.
        if (activeProfileId != null && activeProfileId != profile.id) {
            stopVpnService()
        }
        if (VpnService.prepare(this) != null) {
            pendingStartProfile = profile
            startActivityForResult(VpnService.prepare(this), VPN_REQUEST_CODE)
        } else {
            startVpnWith(profile)
        }
    }

    private fun startVpnWith(profile: Profile) {
        val intent = Intent(this, SimpleProxyVpnService::class.java).apply {
            putExtra("SERVER_IP", profile.serverIp)
            putExtra("SERVER_PORT", profile.serverPort.toIntOrNull() ?: 7000)
            putExtra("XOR_KEY", (profile.xorKey.toIntOrNull(16) ?: 0xAB).toByte())
            putExtra("PASSWORD", profile.password)
        }
        startService(intent)
        setActiveProfileId(profile.id)
        isRunning = true
        currentStatus = "Connecting"
        updateStatus("Connecting...")
        updateRunningUI()
    }

    private fun stopVpnService() {
        val intent = Intent(this, SimpleProxyVpnService::class.java).apply {
            action = "STOP_VPN"
        }
        startService(intent)
        setActiveProfileId(null)
        isRunning = false
        currentStatus = "Disconnected"
        updateStatus("Disconnected")
        updateRunningUI()
    }

    private fun setActiveProfileId(id: String?) {
        activeProfileId = id
        store?.setActiveProfileId(id)
    }

    // ------------------------------------------------------------- UI helpers

    private fun updateRunningUI() {
        if (editingId != null) {
            startStopButton?.text =
                if (editingId == activeProfileId && isRunning)
                    getString(R.string.stop_button)
                else getString(R.string.start_button)
        } else {
            profileAdapter?.setProfiles(profiles, activeProfileId)
            emptyListTextView?.visibility =
                if (profiles.isEmpty()) View.VISIBLE else View.GONE
            val activeName = profiles.firstOrNull { it.id == activeProfileId }?.displayName()
            listStatusTextView?.text = if (isRunning && activeName != null)
                "Status: Running - $activeName"
            else "Status: $currentStatus"
        }
    }

    private fun updateStatus(status: String) {
        if (editingId != null) {
            statusTextView?.text = "Status: $status"
        } else {
            listStatusTextView?.text = "Status: $status"
        }
    }

    private fun appendLog(message: String) {
        val logs = logsTextView ?: return
        runOnUiThread {
            logs.append(message + "\n")
            logsScrollView?.post { logsScrollView?.fullScroll(ScrollView.FOCUS_DOWN) }
            if (logs.lineCount > 500) logs.text = ""
        }
    }

    private fun hideKeyboard() {
        currentFocus?.let { view ->
            (getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager)
                ?.hideSoftInputFromWindow(view.windowToken, 0)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE) {
            if (resultCode == RESULT_OK) {
                pendingStartProfile?.let { startVpnWith(it) }
            } else {
                Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
                updateStatus("Permission denied")
            }
            pendingStartProfile = null
        }
    }
}
