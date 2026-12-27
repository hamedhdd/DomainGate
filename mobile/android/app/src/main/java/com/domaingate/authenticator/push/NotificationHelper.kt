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
 * Lock-screen-safe high-priority notification dispatcher.
 * Never places username, workstation name, or IP in notification text — displays ONLY "Sign-in request"
 * and attaches a full-screen intent directly into MainActivity's FLAG_SECURE ApprovalScreen.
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
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("challengeId", challengeId)
            putExtra("fromWakeNotification", true)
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
            .setContentText("Tap to review and approve.")
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setTimeoutAfter(60_000L)
            .setContentIntent(pi)
            .setFullScreenIntent(pi, true)
            .build()

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(challengeId.hashCode(), notif)
    }
}
