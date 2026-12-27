package com.domaingate.authenticator.push

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.domaingate.authenticator.ApprovalActivity
import com.domaingate.authenticator.MainActivity
import com.domaingate.authenticator.R
import java.util.concurrent.ConcurrentHashMap

/**
 * Lock-screen-safe high-priority notification dispatcher.
 * - Never includes username, machine name, or IP in notification text.
 * - Routes strictly to isolated ApprovalActivity (never MainActivity).
 * - Uses CATEGORY_MESSAGE (Play policy compliant) and attaches full-screen intent ONLY when
 *   NotificationManager.canUseFullScreenIntent() permits it on Android 14+.
 * - Deduplicates notifications across FCM + Relay wake-stream by challengeId.
 */
object NotificationHelper {
    const val CHANNEL_ID = "dg_signin_requests"
    const val RELAY_SERVICE_CHANNEL_ID = "dg_relay_listener"
    const val RELAY_SERVICE_NOTIFICATION_ID = 41001
    const val LISTENER_STOPPED_NOTIFICATION_ID = 41002

    private val recentlyNotified = ConcurrentHashMap<String, Long>()

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            val alertChannel = NotificationChannel(
                CHANNEL_ID,
                "Sign-in Requests",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Time-sensitive Windows & Active Directory 2FA approval requests"
                lockscreenVisibility = NotificationCompat.VISIBILITY_PUBLIC
                enableVibration(true)
            }
            nm.createNotificationChannel(alertChannel)

            val serviceChannel = NotificationChannel(
                RELAY_SERVICE_CHANNEL_ID,
                "Background Push Connection",
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = "Keeps instant push notifications active when Firebase is not configured"
                setShowBadge(false)
                enableLights(false)
                enableVibration(false)
            }
            nm.createNotificationChannel(serviceChannel)
        }
    }

    fun buildRelayServiceNotification(context: Context, connectedCount: Int, totalCount: Int): Notification {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pi = PendingIntent.getActivity(
            context,
            RELAY_SERVICE_NOTIFICATION_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val text = if (connectedCount > 0) {
            "Ready for instant sign-in notifications ($connectedCount/$totalCount connected)"
        } else {
            "Connecting to DomainGate Relay…"
        }
        return NotificationCompat.Builder(context, RELAY_SERVICE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_shield)
            .setContentTitle("DomainGate Authenticator")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(pi)
            .build()
    }

    fun showSignInRequestNotification(context: Context, challengeId: String) {
        val normId = challengeId.replace("-", "").lowercase().trim()
        if (normId.isEmpty()) return

        // Deduplicate when both FCM and Relay wake-stream deliver the same wake within 45s
        val now = System.currentTimeMillis()
        recentlyNotified.entries.removeIf { now - it.value > 60_000L }
        val prev = recentlyNotified.putIfAbsent(normId, now)
        if (prev != null && now - prev < 45_000L) return

        ensureChannels(context)
        val intent = Intent(context, ApprovalActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(ApprovalActivity.EXTRA_CHALLENGE_ID, normId)
        }
        val pi = PendingIntent.getActivity(
            context,
            normId.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_shield)
            .setContentTitle("Sign-in request")
            .setContentText("Tap to review and approve.")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setTimeoutAfter(60_000L)
            .setContentIntent(pi)

        // Google Play policy compliance on Android 14+: only attach full-screen intent when allowed;
        // otherwise rely cleanly on the high-priority heads-up notification.
        val allowFullScreen = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            nm.canUseFullScreenIntent()
        } else {
            true
        }
        if (allowFullScreen) {
            builder.setFullScreenIntent(pi, true)
        }

        nm.notify(normId.hashCode(), builder.build())
    }

    fun cancelNotification(context: Context, challengeId: String) {
        val normId = challengeId.replace("-", "").lowercase().trim()
        if (normId.isEmpty()) return
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(normId.hashCode())
    }

    fun showListenerStoppedNotification(context: Context, reason: String) {
        ensureChannels(context)
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val pi = PendingIntent.getActivity(
            context,
            LISTENER_STOPPED_NOTIFICATION_ID,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notif = NotificationCompat.Builder(context, RELAY_SERVICE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_shield)
            .setContentTitle("Background listener stopped — open app")
            .setContentText(reason)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setContentIntent(pi)
            .build()
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(LISTENER_STOPPED_NOTIFICATION_ID, notif)
    }

    fun cancelListenerStoppedNotification(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(LISTENER_STOPPED_NOTIFICATION_ID)
    }
}
