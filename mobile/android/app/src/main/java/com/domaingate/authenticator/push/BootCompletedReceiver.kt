package com.domaingate.authenticator.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Restarts RelayWakeService automatically after device reboot when paired accounts exist
 * so instant background push notifications stay active without reopening the app.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED) {
            RelayWakeService.syncServiceState(context.applicationContext)
        }
    }
}
