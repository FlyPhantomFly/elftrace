package io.elftrace.app.core

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.edit
import io.elftrace.app.AppActivity
import io.elftrace.app.BuildConfig
import io.elftrace.app.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * How often the user wants to hear, and how often the check asks Android to run
 * for that. Android runs a periodic job once in each period, at a moment it
 * picks, so a 24-hour period let two checks be almost 48 hours apart: Daily
 * asks for every 6 hours, and a release is heard of the same day.
 */
enum class UpdateInterval(val days: Int, val periodHours: Int, val label: String) {
    Daily(1, 6, "Daily"),
    Weekly(7, 7 * 24, "Weekly");

    companion object {
        fun ofDays(days: Int): UpdateInterval = entries.firstOrNull { it.days == days } ?: Weekly
    }
}

/** What the last background check found, for the Updates tab. */
data class LastUpdateCheck(val atMillis: Long, val outcome: String)

/**
 * The update-notification settings and what the background check remembers
 * between runs: GitHub's ETag for a free conditional request, the release it
 * described, and the newest version already announced, so each release is
 * announced once.
 */
class UpdateSettings(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    var notify: Boolean
        get() = prefs.getBoolean(KEY_NOTIFY, false)
        set(value) = prefs.edit { putBoolean(KEY_NOTIFY, value) }

    var interval: UpdateInterval
        get() = UpdateInterval.ofDays(prefs.getInt(KEY_INTERVAL, UpdateInterval.Weekly.days))
        set(value) = prefs.edit { putInt(KEY_INTERVAL, value.days) }

    var lastCheck: LastUpdateCheck?
        get() {
            val at = prefs.getLong(KEY_LAST_AT, 0)
            val outcome = prefs.getString(KEY_LAST_OUTCOME, null)
            return if (at > 0 && outcome != null) LastUpdateCheck(at, outcome) else null
        }
        set(value) = prefs.edit {
            if (value == null) {
                remove(KEY_LAST_AT)
                remove(KEY_LAST_OUTCOME)
            } else {
                putLong(KEY_LAST_AT, value.atMillis)
                putString(KEY_LAST_OUTCOME, value.outcome)
            }
        }

    /** The newest version a notification (or the user's own check) already showed. */
    var announced: String?
        get() = prefs.getString(KEY_ANNOUNCED, null)
        set(value) = prefs.edit { putString(KEY_ANNOUNCED, value) }

    /** GitHub's ETag and the release it belongs to, or null. */
    var cached: CachedRelease?
        get() {
            val etag = prefs.getString(KEY_ETAG, null) ?: return null
            val tag = prefs.getString(KEY_ETAG_TAG, null) ?: return null
            val url = prefs.getString(KEY_ETAG_URL, null) ?: return null
            return CachedRelease(etag, tag, url)
        }
        set(value) = prefs.edit {
            if (value == null) {
                remove(KEY_ETAG)
                remove(KEY_ETAG_TAG)
                remove(KEY_ETAG_URL)
            } else {
                putString(KEY_ETAG, value.etag)
                putString(KEY_ETAG_TAG, value.tag)
                putString(KEY_ETAG_URL, value.htmlUrl)
            }
        }

    data class CachedRelease(val etag: String, val tag: String, val htmlUrl: String)

    companion object {
        const val FILE = "elftrace_updates"
        private const val KEY_NOTIFY = "notify"
        private const val KEY_INTERVAL = "interval_days"
        private const val KEY_LAST_AT = "last_check_at"
        private const val KEY_LAST_OUTCOME = "last_check_outcome"
        private const val KEY_ANNOUNCED = "announced_version"
        private const val KEY_ETAG = "etag"
        private const val KEY_ETAG_TAG = "etag_tag"
        private const val KEY_ETAG_URL = "etag_url"
    }
}

/**
 * The periodic job. Android's JobScheduler runs it when the phone has a
 * network, at most once per interval and at a time that suits the battery,
 * and keeps it across reboots; nothing is scheduled unless the user turned
 * notifications on.
 */
object UpdateSchedule {
    const val JOB_ID = 0x0E1F_7001

    /** Matches the job to the settings; leaves a matching job's timer alone. */
    fun apply(context: Context, settings: UpdateSettings = UpdateSettings(context)) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        if (!settings.notify) {
            scheduler.cancel(JOB_ID)
            return
        }
        val period = settings.interval.periodHours * HOUR_MILLIS
        val pending = scheduler.getPendingJob(JOB_ID)
        if (pending != null && pending.intervalMillis == period) return
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, UpdateCheckJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPersisted(true)
            .setPeriodic(period)
            .build()
        scheduler.schedule(job)
    }

    private const val HOUR_MILLIS = 60L * 60 * 1000
}

/**
 * Runs after an update of the app: the job that the version before scheduled
 * stays with Android, so it is matched to this version without waiting for the
 * user to open the app.
 */
class UpdateScheduleReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) UpdateSchedule.apply(context)
    }
}

/** The background check itself, without Android in the way so it can be tested. */
object BackgroundUpdateCheck {
    /** What one run did. */
    sealed interface Result {
        data class Announce(val version: String, val htmlUrl: String) : Result
        data class Quiet(val outcome: String) : Result
        data class Failed(val message: String) : Result
    }

    fun run(
        settings: UpdateSettings,
        currentVersion: String,
        now: Long = System.currentTimeMillis(),
        fetch: (etag: String?) -> LatestRelease = { etag ->
            AppUpdateChecker.fetchLatestReleaseIfChanged(currentVersion, etag)
        }
    ): Result {
        val cached = settings.cached
        val latest = try {
            when (val answer = fetch(cached?.etag)) {
                is LatestRelease.Fresh -> {
                    val release = answer.release
                    settings.cached = answer.etag?.let {
                        UpdateSettings.CachedRelease(it, release.tag, release.htmlUrl)
                    }
                    release.tag to release.htmlUrl
                }
                // Only sent for the ETag of the cached release.
                LatestRelease.NotModified -> cached!!.tag to cached.htmlUrl
            }
        } catch (e: UpdateCheckException) {
            val message = e.message ?: "Could not check for updates"
            settings.lastCheck = LastUpdateCheck(now, "Failed: $message")
            return Result.Failed(message)
        }
        val (tag, url) = latest
        val version = AppUpdateChecker.versionOfTag(tag) ?: tag
        val result = if (AppUpdateChecker.isNewerVersion(version, currentVersion)) {
            settings.lastCheck = LastUpdateCheck(now, "Version $version is available")
            val seen = settings.announced
            if (seen != null && !AppUpdateChecker.isNewerVersion(version, seen)) {
                Result.Quiet("Version $version is available")
            } else {
                Result.Announce(version, url)
            }
        } else {
            settings.lastCheck = LastUpdateCheck(now, "Up to date")
            Result.Quiet("Up to date")
        }
        return result
    }
}

/** The notification that says a new version is out. */
object UpdateNotification {
    const val CHANNEL_ID = "updates"
    const val NOTIFICATION_ID = 0x0E1F_7002

    /** The intent action that opens Settings at the Updates tab. */
    const val ACTION_OPEN_UPDATES = "io.elftrace.app.action.OPEN_UPDATES"

    /** False when Android would drop the notification: permission or switch off. */
    fun canPost(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        val manager = NotificationManagerCompat.from(context)
        if (!manager.areNotificationsEnabled()) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = context.getSystemService(NotificationManager::class.java)
                ?.getNotificationChannel(CHANNEL_ID)
            if (channel != null && channel.importance == NotificationManager.IMPORTANCE_NONE) return false
        }
        return true
    }

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        context.getSystemService(NotificationManager::class.java)?.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "App updates", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "A new version of ELFTrace is on GitHub"
            }
        )
    }

    /** Posts the notification; false when Android would not show it. */
    fun post(context: Context, version: String): Boolean {
        ensureChannel(context)
        if (!canPost(context)) return false
        val open = PendingIntent.getActivity(
            context,
            2,
            Intent(context, AppActivity::class.java)
                .setAction(ACTION_OPEN_UPDATES)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val text = "Version $version is available. Tap to see what changed and install it."
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_elftrace)
            .setContentTitle("ELFTrace update")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build()
        return try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
            true
        } catch (_: SecurityException) {
            false
        }
    }

    /** Android's notification settings for this app, where the user turns them back on. */
    fun settingsIntent(context: Context): Intent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(android.net.Uri.fromParts("package", context.packageName, null))
        }.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
}

/** Runs [BackgroundUpdateCheck] for JobScheduler and posts what it found. */
class UpdateCheckJob : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var running: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val settings = UpdateSettings(this)
        if (!settings.notify) return false
        running = scope.launch {
            val result = BackgroundUpdateCheck.run(settings, BuildConfig.VERSION_NAME)
            if (result is BackgroundUpdateCheck.Result.Announce &&
                UpdateNotification.post(applicationContext, result.version)
            ) {
                settings.announced = result.version
            }
            jobFinished(params, false)
        }
        return true
    }

    /** Android stopped the job (network gone, battery): drop this run, keep the schedule. */
    override fun onStopJob(params: JobParameters): Boolean {
        running?.cancel()
        return false
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
