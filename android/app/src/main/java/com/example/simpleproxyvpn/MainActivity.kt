package com.example.simpleproxyvpn

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.widget.Button
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var serverIpEditText: EditText
    private lateinit var serverPortEditText: EditText
    private lateinit var xorKeyEditText: EditText
    private lateinit var passwordEditText: EditText
    private lateinit var localProxyPortEditText: EditText
    private lateinit var dnsEditText: EditText
    private lateinit var statusTextView: TextView
    private lateinit var startStopButton: Button
    private lateinit var logsTextView: TextView
    private lateinit var logsScrollView: ScrollView
    
    private var vpnService: SimpleProxyVpnService? = null
    private var serviceBound = false
    
    private val VPN_REQUEST_CODE = 123
    
    private val prefs by lazy {
        getSharedPreferences("SimpleProxyPrefs", Context.MODE_PRIVATE)
    }
    
    // Receiver for status/log broadcasts from the VPN service
    private val logReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                SimpleProxyVpnService.ACTION_STATUS -> {
                    val status = intent.getStringExtra(SimpleProxyVpnService.EXTRA_STATUS) ?: ""
                    updateStatus(status)
                    appendLog("[status] $status")
                    if (status.contains("Running", ignoreCase = true) ||
                        status.contains("Auth OK", ignoreCase = true)) {
                        startStopButton.text = "Stop"
                    } else if (status.contains("Disconnected", ignoreCase = true) ||
                        status.contains("Error", ignoreCase = true)) {
                        startStopButton.text = "Start"
                    }
                }
                SimpleProxyVpnService.ACTION_LOG -> {
                    val message = intent.getStringExtra(SimpleProxyVpnService.EXTRA_MESSAGE) ?: ""
                    appendLog(message)
                }
            }
        }
    }
    
    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            vpnService = (service as? SimpleProxyVpnService.LocalBinder)?.service
            serviceBound = true
        }
        
        override fun onServiceDisconnected(name: ComponentName?) {
            vpnService = null
            serviceBound = false
        }
    }
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        
        // Initialize UI components
        serverIpEditText = findViewById(R.id.server_ipEditText)
        serverPortEditText = findViewById(R.id.server_portEditText)
        xorKeyEditText = findViewById(R.id.xor_keyEditText)
        passwordEditText = findViewById(R.id.passwordEditText)
        localProxyPortEditText = findViewById(R.id.local_proxy_portEditText)
        dnsEditText = findViewById(R.id.dnsEditText)
        statusTextView = findViewById(R.id.statusTextView)
        startStopButton = findViewById(R.id.startStopButton)
        logsTextView = findViewById(R.id.logsTextView)
        logsScrollView = findViewById(R.id.logsScrollView)
        
        // Load saved preferences
        loadPreferences()
        
        // Set up button click listener
        startStopButton.setOnClickListener {
            if (startStopButton.text == "Start") {
                startVpnService()
            } else {
                stopVpnService()
            }
        }
        
        // Register log receiver
        val filter = IntentFilter().apply {
            addAction(SimpleProxyVpnService.ACTION_STATUS)
            addAction(SimpleProxyVpnService.ACTION_LOG)
        }
        registerReceiver(logReceiver, filter)
        
        // Bind to service if it is already running (to receive logs)
        bindService(
            Intent(this, SimpleProxyVpnService::class.java),
            serviceConnection,
            Context.BIND_AUTO_CREATE
        )
    }
    
    override fun onDestroy() {
        super.onDestroy()
        unregisterReceiver(logReceiver)
        if (serviceBound) {
            unbindService(serviceConnection)
            serviceBound = false
        }
    }
    
    private fun appendLog(message: String) {
        runOnUiThread {
            logsTextView.append(message + "\n")
            // Scroll to bottom
            logsScrollView.post {
                logsScrollView.fullScroll(ScrollView.FOCUS_DOWN)
            }
            // Keep log size bounded
            if (logsTextView.lineCount > 500) {
                logsTextView.text = ""
            }
        }
    }
    
    private fun loadPreferences() {
        serverIpEditText.setText(prefs.getString("SERVER_IP", "127.0.0.1"))
        serverPortEditText.setText(prefs.getString("SERVER_PORT", "7000"))
        xorKeyEditText.setText(prefs.getString("XOR_KEY", "AB"))
        passwordEditText.setText(prefs.getString("PASSWORD", "P@ssw0rd"))
        localProxyPortEditText.setText(prefs.getString("LOCAL_PROXY_PORT", "9000"))
        dnsEditText.setText(prefs.getString("DNS", "1.1.1.1"))
    }
    
    private fun savePreferences() {
        prefs.edit().apply {
            putString("SERVER_IP", serverIpEditText.text.toString())
            putString("SERVER_PORT", serverPortEditText.text.toString())
            putString("XOR_KEY", xorKeyEditText.text.toString())
            putString("PASSWORD", passwordEditText.text.toString())
            putString("LOCAL_PROXY_PORT", localProxyPortEditText.text.toString())
            putString("DNS", dnsEditText.text.toString())
            apply()
        }
    }
    
    private fun startVpnService() {
        // Save current preferences
        savePreferences()
        
        // Validate inputs
        val serverIp = serverIpEditText.text.toString()
        val serverPort = serverPortEditText.text.toString()
        val xorKey = xorKeyEditText.text.toString()
        val password = passwordEditText.text.toString()
        
        if (serverIp.isEmpty() || serverPort.isEmpty() || xorKey.isEmpty() || password.isEmpty()) {
            Toast.makeText(this, "Please fill all required fields", Toast.LENGTH_SHORT).show()
            return
        }
        
        // Check if VPN permission is granted
        if (VpnService.prepare(this) != null) {
            startActivityForResult(VpnService.prepare(this), VPN_REQUEST_CODE)
        } else {
            onStartVpnService()
        }
    }
    
    private fun onStartVpnService() {
        val serverIp = serverIpEditText.text.toString()
        val serverPort = serverPortEditText.text.toString().toIntOrNull() ?: 7000
        val xorKey = xorKeyEditText.text.toString().toIntOrNull(16) ?: 0xAB
        val password = passwordEditText.text.toString()
        
        val intent = Intent(this, SimpleProxyVpnService::class.java).apply {
            putExtra("SERVER_IP", serverIp)
            putExtra("SERVER_PORT", serverPort)
            putExtra("XOR_KEY", xorKey.toByte())
            putExtra("PASSWORD", password)
        }
        
        startService(intent)
        updateStatus("Connecting...")
        startStopButton.text = "Stop"
    }
    
    private fun stopVpnService() {
        val intent = Intent(this, SimpleProxyVpnService::class.java).apply {
            action = "STOP_VPN"
        }
        startService(intent)
        updateStatus("Disconnected")
        startStopButton.text = "Start"
    }
    
    private fun updateStatus(status: String) {
        statusTextView.text = "Status: $status"
    }
    
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE) {
            if (resultCode == RESULT_OK) {
                onStartVpnService()
            } else {
                Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
                updateStatus("Permission denied")
            }
        }
    }
}