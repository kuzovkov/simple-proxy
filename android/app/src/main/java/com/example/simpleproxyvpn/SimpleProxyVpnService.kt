package com.example.simpleproxyvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import java.io.FileDescriptor

class SimpleProxyVpnService : VpnService() {

    companion object {
        private const val TAG = "SimpleProxyVpnService"
        private const val CHANNEL_ID = "SimpleProxyVpnChannel"
        private const val NOTIFICATION_ID = 1
        
        // Broadcast actions for UI updates
        const val ACTION_STATUS = "com.example.simpleproxyvpn.ACTION_STATUS"
        const val ACTION_LOG = "com.example.simpleproxyvpn.ACTION_LOG"
        const val EXTRA_STATUS = "status"
        const val EXTRA_MESSAGE = "message"
        
        init {
            // Load the Go tun2socks bridge FIRST (it provides the real TCP/IP
            // stack + XOR tunnel dialing). The thin JNI shim
            // (libsimpleproxy_vpn.so) links against it via DT_NEEDED, but we
            // load it explicitly so the symbols are guaranteed to be present.
            System.loadLibrary("simpleproxy_bridge")
            System.loadLibrary("simpleproxy_vpn")
        }
    }
    
    // Binder for MainActivity to bind to the service
    inner class LocalBinder : android.os.Binder() {
        val service: SimpleProxyVpnService get() = this@SimpleProxyVpnService
    }
    
    private val binder = LocalBinder()
    
    override fun onBind(intent: Intent?): android.os.IBinder? = binder
    
    // Native method declarations - moved outside companion object
    external fun startNativeEngine(
        tunFd: Int,
        serverIp: String,
        serverPort: Int,
        password: String,
        xorKey: Byte
    ): Int
    
    external fun stopNativeEngine()
    
    // Callback for native code to protect sockets (avoid routing loops)
    fun protectSocket(fd: Int): Boolean {
        val result = protect(fd)
        Log.d(TAG, "protect(fd=$fd) -> $result")
        broadcastLog("protect(fd=$fd) -> $result")
        return result
    }
    
    // Broadcast a status update to the UI
    private fun broadcastStatus(status: String) {
        val intent = Intent(ACTION_STATUS).apply {
            putExtra(EXTRA_STATUS, status)
            `package` = packageName
        }
        sendBroadcast(intent)
    }
    
    // Broadcast a log message to the UI
    private fun broadcastLog(message: String) {
        Log.i(TAG, message)
        val intent = Intent(ACTION_LOG).apply {
            putExtra(EXTRA_MESSAGE, message)
            `package` = packageName
        }
        sendBroadcast(intent)
    }
    
    /** UI-only state query so MainActivity can reconcile the running
     *  profile highlight after reopening; no effect on the tunnel. */
    val isRunning: Boolean get() = vpnInterface != null

    private var vpnInterface: ParcelFileDescriptor? = null
    
    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }
    
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            "STOP_VPN" -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> {
                // Start VPN with the provided configuration
                val serverIp = intent?.getStringExtra("SERVER_IP") ?: "127.0.0.1"
                val serverPort = intent?.getIntExtra("SERVER_PORT", 7000) ?: 7000
                val password = intent?.getStringExtra("PASSWORD") ?: "P@ssw0rd"
                val xorKey = intent?.getByteExtra("XOR_KEY", 0xAB.toByte()) ?: 0xAB.toByte()
                
                startVpn(serverIp, serverPort, password, xorKey)
            }
        }
        return START_STICKY
    }
    
    private fun startVpn(serverIp: String, serverPort: Int, password: String, xorKey: Byte) {
        try {
            broadcastStatus("Connecting")
            broadcastLog("Starting VPN: server=$serverIp:$serverPort xorKey=${String.format("%02X", xorKey)}")
            
            // Build the VPN interface
            val builder = Builder()
                .setSession("SimpleProxyVPN")
                .addAddress("10.66.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                .setMtu(1360)
            
            // Exclude this app from the VPN so its own traffic (including the
            // tunnel to the VPS) bypasses TUN. Routing-loop protection for the
            // server socket is done separately via the native protectSocket()
            // callback -> VpnService.protect(fd).
            builder.addDisallowedApplication(packageName)
            
            // Establish the VPN connection
            vpnInterface = builder.establish()
            
            if (vpnInterface == null) {
                Log.e(TAG, "Failed to establish VPN connection")
                broadcastStatus("Error: TUN establish failed")
                broadcastLog("ERROR: Failed to establish VPN interface")
                stopSelf()
                return
            }
            
            broadcastLog("TUN interface established (fd=${vpnInterface!!.fd})")
            
            // Start the native engine (socket protection is done via protectSocket callback)
            val result = startNativeEngine(
                vpnInterface!!.fd,
                serverIp,
                serverPort,
                password,
                xorKey
            )
            
            if (result != 0) {
                Log.e(TAG, "Failed to start native engine")
                broadcastStatus("Error: native engine failed")
                broadcastLog("ERROR: Failed to start native engine (code=$result)")
                stopVpn()
                return
            }
            
            // Start foreground service
            startForeground(NOTIFICATION_ID, createNotification())
            
            broadcastStatus("Auth OK")
            broadcastLog("Native engine started, connecting to $serverIp:$serverPort")
            broadcastStatus("Running")
            broadcastLog("VPN service started successfully")
            
        } catch (e: Exception) {
            Log.e(TAG, "Error starting VPN service", e)
            broadcastStatus("Error: ${e.message}")
            broadcastLog("ERROR: ${e.message}")
            stopVpn()
        }
    }
    
    private fun stopVpn() {
        try {
            // Stop the native engine
            stopNativeEngine()
            
            // Close the VPN interface
            vpnInterface?.close()
            vpnInterface = null
            
            // Stop the foreground service
            @Suppress("DEPRECATION")
            stopForeground(true)
            
            // Stop the service
            stopSelf()
            
            broadcastStatus("Disconnected")
            broadcastLog("VPN service stopped")
            Log.i(TAG, "VPN service stopped")
            
        } catch (e: Exception) {
            Log.e(TAG, "Error stopping VPN service", e)
            broadcastLog("ERROR stopping VPN: ${e.message}")
        }
    }
    
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val name = "SimpleProxyVPN Service"
            val descriptionText = "Notification for SimpleProxyVPN service"
            val importance = NotificationManager.IMPORTANCE_LOW
            val channel = NotificationChannel(CHANNEL_ID, name, importance).apply {
                description = descriptionText
            }
            val notificationManager: NotificationManager =
                getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            notificationManager.createNotificationChannel(channel)
        }
    }
    
    private fun createNotification(): Notification {
        val stopIntent = Intent(this, SimpleProxyVpnService::class.java).apply {
            action = "STOP_VPN"
        }
        val pendingIntent = PendingIntent.getService(
            this, 0, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("SimpleProxyVPN")
            .setContentText("VPN connection is active")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Stop",
                pendingIntent
            )
            .build()
    }
    
    override fun onDestroy() {
        super.onDestroy()
        stopVpn()
    }
    
    override fun onRevoke() {
        super.onRevoke()
        stopVpn()
    }
}