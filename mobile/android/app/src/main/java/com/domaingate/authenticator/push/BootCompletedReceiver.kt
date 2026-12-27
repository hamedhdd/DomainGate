package com.domaingate.authenticator.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Reconciles background wake state after device reboot:
 * - When FCM is active, does nothing (FCM wakes the app automatically without a foreground service).
 * - On non-FCM devices, attempts to restart RelayWakeService; if Android 15 restricts starting a
 *   foreground service from BOOT_COMPLETED, records the stopped state and posts a quiet reminder so
 *   the user knows to open the app once to reconnect.
 */
class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_BOOT_COMPLETED) {
            RelayWakeService.syncServiceState(context.applicationContext, fromBoot = true)
        }
    }
}
