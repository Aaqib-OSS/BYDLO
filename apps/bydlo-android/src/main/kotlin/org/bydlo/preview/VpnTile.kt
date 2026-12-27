package org.bydlo.preview

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Read the same Rust session as the notification while Quick Settings is visible. */
class VpnTile : TileService() {
    private val handler = android.os.Handler(android.os.Looper.getMainLooper())
    private val refresh = object : Runnable {
        override fun run() {
            val current = if (BuildConfig.MOCK) TileStatus(0) else TunnelService.tileStatus()
            qsTile?.apply {
                state = if (current.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
                label = if (current.connecting) getString(R.string.vpn_connecting) else "BYDLO"
                updateTile()
            }
            handler.postDelayed(this, 500)
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        handler.removeCallbacks(refresh)
        refresh.run()
    }

    override fun onStopListening() {
        handler.removeCallbacks(refresh)
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    private fun toggle() {
        val tile = if (BuildConfig.MOCK) TileStatus(3) else TunnelService.tileStatus()
        val state = tile.phase
        if (tile.managed) return open(Intent(android.provider.Settings.ACTION_VPN_SETTINGS))
        if (state == 3 || android.net.VpnService.prepare(this) != null) {
            return open(Intent(this, MainActivity::class.java))
        }
        val intent = Intent(this, TunnelService::class.java)
        try {
            if (state == 0) startForegroundService(intent.setAction(TunnelService.TILE))
            else startService(intent.setAction(TunnelService.DISCONNECT))
        } catch (_: RuntimeException) {
            open(Intent(this, MainActivity::class.java))
        }
    }

    private fun open(intent: Intent) {
        val window = intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, window, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(window)
        }
    }
}
