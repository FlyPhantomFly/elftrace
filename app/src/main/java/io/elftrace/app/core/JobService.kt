package io.elftrace.app.core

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
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import io.elftrace.app.AppActivity
import io.elftrace.app.R
import io.elftrace.app.viewmodel.RunningJob

/**
 * Keeps the app's process running while a long job goes on behind the user's
 * back, and says so in a notification. It starts when the user leaves the app
 * during such a job and ends with the job or when they return. Android gives
 * this kind of service six hours a day, far more than an export needs.
 */
class JobService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            ServiceCompat.startForeground(
                this, ID, running(this, title, detail, progress),
                if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
            )
            // The job ended before Android got here.
            if (!wanted) stopSelf()
        } catch (_: RuntimeException) {
            stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) = stopSelf()

    companion object {
        private const val CHANNEL = "jobs"
        private const val ID = 0x0E1F_7003
        private const val DONE_ID = 0x0E1F_7004

        @Volatile private var wanted = false
        private var title = ""
        private var detail = ""
        private var progress: Float? = null

        /** Shows [jobs] while the app is out of sight; an empty list ends the notification. */
        fun show(context: Context, jobs: List<RunningJob>) {
            val job = jobs.firstOrNull()
            if (job == null) {
                if (wanted) context.stopService(Intent(context, JobService::class.java))
                wanted = false
                return
            }
            title = job.title
            detail = job.detail
            progress = job.progress
            channel(context)
            if (wanted) {
                notify(context, ID, running(context, title, detail, progress))
            } else {
                wanted = true
                // Android may refuse a start from the background; the job then
                // simply goes on as long as the process is left alone.
                runCatching {
                    androidx.core.content.ContextCompat.startForegroundService(
                        context, Intent(context, JobService::class.java)
                    )
                }.onFailure { wanted = false }
            }
        }

        /** Says how a job ended that the user did not see end. */
        fun finished(context: Context, text: String) {
            channel(context)
            // A title is one line and cuts off; the expanded text shows it all.
            val notification = base(context)
                .setContentTitle("ELFTrace")
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .build()
            notify(context, DONE_ID, notification)
        }

        fun clearFinished(context: Context) = NotificationManagerCompat.from(context).cancel(DONE_ID)

        private fun running(context: Context, title: String, detail: String, progress: Float?): Notification =
            base(context)
                .setContentTitle(title)
                .setContentText(detail)
                .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                // Android otherwise holds it back for ten seconds.
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                .setProgress(100, ((progress ?: 0f) * 100).toInt(), progress == null)
                .build()

        private fun base(context: Context) = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_elftrace)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(
                PendingIntent.getActivity(
                    context, 2,
                    Intent(context, AppActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
            )

        private fun channel(context: Context) {
            if (Build.VERSION.SDK_INT < 26) return
            context.getSystemService(NotificationManager::class.java)?.createNotificationChannel(
                NotificationChannel(CHANNEL, "Running jobs", NotificationManager.IMPORTANCE_LOW)
            )
        }

        /** Without the permission the job still runs, just without its notification. */
        @android.annotation.SuppressLint("MissingPermission")
        private fun notify(context: Context, id: Int, notification: Notification) {
            runCatching { NotificationManagerCompat.from(context).notify(id, notification) }
        }
    }
}
