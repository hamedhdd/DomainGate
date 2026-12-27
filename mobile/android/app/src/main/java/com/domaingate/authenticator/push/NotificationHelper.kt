package com.domaingate.authenticator.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.domaingate.authenticator.MainActivity

/**
 * Lock-screen-safe notification dispatcher.
 * Never puts username, workstation name, or IP in lock-screen text — only displays "Sign-in request"
 * and opens MainActivity to decrypt and display the E2EE Approval dialog with FLAG_SECURE.
 */
object NotificationHelper {
    const val CHANNEL_ID = "dg_signin_requests"

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Sign-in Requests",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Time-sensitive Windows & Active Directory 2FA approval requests"
                lockscreenVisibility = NotificationCompat.VISIBILITY_PUBLIC
            }
            nm.createNotificationChannel(channel)
        }
    }

    fun showSignInRequestNotification(context: Context, challengeId: String) {
        ensureChannel(context)
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra("challengeId", challengeId)
        }
        val pi = PendingIntent.getActivity(
            context,
            challengeId.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Sign-in request")
            .setContentText("Tap to review and approve with biometrics.")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(challengeId.hashCode(), notif)
    }
}
