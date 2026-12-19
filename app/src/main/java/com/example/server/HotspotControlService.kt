package com.example.server

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.example.HotspotApplication
import com.example.MainActivity
import com.example.R
import com.example.model.RestBindMode
import com.example.model.RestServerStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android 14+ (`specialUse`) Foreground Service keeping the embedded local HTTP REST API server
 * alive reliably while showing a persistent notification with a one-tap Stop action.
 */
class HotspotControlService : Service() {

  private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

  override fun onCreate() {
    super.onCreate()
    ensureNotificationChannel()
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    when (intent?.action) {
      ACTION_STOP_SERVER -> {
        serviceScope.launch {
          val app = applicationContext as? HotspotApplication
          app?.container?.restServer?.stop()
          stopForegroundCompat()
          stopSelf()
        }
        return START_NOT_STICKY
      }
      ACTION_START_OR_RESTART -> {
        val port = intent.getIntExtra(EXTRA_PORT, 5050).coerceIn(1024, 65535)
        val bindModeName = intent.getStringExtra(EXTRA_BIND_MODE) ?: RestBindMode.HOTSPOT_ONLY.name
        val bindMode = RestBindMode.entries.firstOrNull { it.name == bindModeName } ?: RestBindMode.HOTSPOT_ONLY
        val selectedIface = intent.getStringExtra(EXTRA_SELECTED_IFACE)
        val customBindIp = intent.getStringExtra(EXTRA_CUSTOM_BIND_IP)
        val selectedAddrs = intent.getStringArrayListExtra(EXTRA_SELECTED_IFACE_ADDRS).orEmpty()

        val container = (applicationContext as? HotspotApplication)?.container
        val currentServerState = container?.restServer?.state?.value
        if (currentServerState?.status == RestServerStatus.RUNNING) {
          val boundLabel = currentServerState.boundIp?.let { "$it:${currentServerState.boundPort ?: currentServerState.port}" }
            ?: (currentServerState.reachableUrl ?: "port ${currentServerState.port}")
          startForegroundWithNotification(
            "Listening on $boundLabel (${currentServerState.boundInterface ?: bindMode.name})"
          )
          container.restServer.updateForegroundFlag(active = true, missingNotifPerm = false)
          return START_STICKY
        }

        startForegroundWithNotification("Starting REST API on port $port...")
        if (container != null) {
          serviceScope.launch {
            container.tokenManager.ensureTokenInitialized()
            container.restServer.updateTokenMetadata(container.tokenManager.getMetadata())
            val started = container.restServer.start(port, bindMode, selectedIface, customBindIp, selectedAddrs)
            if (started) {
              val state = container.restServer.state.value
              container.restServer.updateForegroundFlag(active = true, missingNotifPerm = false)
              val boundLabel = state.boundIp?.let { "$it:${state.boundPort ?: port}" } ?: (state.reachableUrl ?: "port $port")
              updateNotification(
                "Listening on $boundLabel (${state.boundInterface ?: bindMode.name})"
              )
            } else {
              container.restServer.updateForegroundFlag(active = false, missingNotifPerm = false)
              stopForegroundCompat()
              stopSelf()
            }
          }
        } else {
          stopForegroundCompat()
          stopSelf()
        }
        return START_STICKY
      }
      else -> {
        stopForegroundCompat()
        stopSelf()
        return START_NOT_STICKY
      }
    }
  }

  override fun onBind(intent: Intent?): IBinder? = null

  override fun onDestroy() {
    val app = applicationContext as? HotspotApplication
    app?.container?.restServer?.updateForegroundFlag(active = false)
    serviceScope.cancel()
    super.onDestroy()
  }

  private fun startForegroundWithNotification(contentText: String) {
    val notification = buildNotification(contentText)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
  }

  private fun updateNotification(contentText: String) {
    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
    nm.notify(NOTIFICATION_ID, buildNotification(contentText))
  }

  private fun stopForegroundCompat() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
  }

  private fun ensureNotificationChannel() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
      if (nm.getNotificationChannel(CHANNEL_ID) == null) {
        val ch =
          NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_server_name),
            NotificationManager.IMPORTANCE_LOW,
          ).apply {
            description = getString(R.string.notif_channel_server_desc)
            setShowBadge(false)
          }
        nm.createNotificationChannel(ch)
      }
    }
  }

  private fun buildNotification(contentText: String): Notification {
    val openAppIntent =
      Intent(this, MainActivity::class.java).apply {
        flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
      }
    val openPending =
      PendingIntent.getActivity(
        this,
        100,
        openAppIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
      )

    val stopIntent =
      Intent(this, HotspotControlService::class.java).apply {
        action = ACTION_STOP_SERVER
      }
    val stopPending =
      PendingIntent.getService(
        this,
        101,
        stopIntent,
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
      )

    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(R.mipmap.ic_launcher)
      .setContentTitle(getString(R.string.notif_server_title))
      .setContentText(contentText)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setContentIntent(openPending)
      .addAction(0, getString(R.string.action_stop_server), stopPending)
      .build()
  }

  companion object {
    const val CHANNEL_ID = "hotspot_rest_server_channel"
    const val NOTIFICATION_ID = 5050
    const val ACTION_START_OR_RESTART = "com.aistudio.hotspotpoc.kxmpzq.ACTION_START_REST_SERVER"
    const val ACTION_STOP_SERVER = "com.aistudio.hotspotpoc.kxmpzq.ACTION_STOP_REST_SERVER"
    const val EXTRA_PORT = "extra_port"
    const val EXTRA_BIND_MODE = "extra_bind_mode"
    const val EXTRA_SELECTED_IFACE = "extra_selected_iface"
    const val EXTRA_SELECTED_IFACE_ADDRS = "extra_selected_iface_addrs"
    const val EXTRA_CUSTOM_BIND_IP = "extra_custom_bind_ip"
  }
}
