package io.elftrace.app.core

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** The opt-in background check: when it runs, what it remembers, and its notification. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class UpdateNotificationsTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private lateinit var settings: UpdateSettings

    private val url = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.1.0"
    private fun release(version: String) = ReleaseInfo(
        tag = "v$version",
        version = version,
        name = "ELFTrace $version",
        htmlUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v$version"
    )

    @Before
    fun clean() {
        context.getSharedPreferences(UpdateSettings.FILE, Context.MODE_PRIVATE).edit().clear().commit()
        settings = UpdateSettings(context)
    }

    @Test
    fun `notifications are off until the user turns them on`() {
        assertFalse(settings.notify)
        assertEquals(UpdateInterval.Weekly, settings.interval)
        UpdateSchedule.apply(context, settings)
        assertNull(context.getSystemService(JobScheduler::class.java).getPendingJob(UpdateSchedule.JOB_ID))
    }

    @Test
    fun `turning them on schedules a persisted job with a network, and off cancels it`() {
        val scheduler = context.getSystemService(JobScheduler::class.java)
        settings.notify = true
        UpdateSchedule.apply(context, settings)
        val weekly = scheduler.getPendingJob(UpdateSchedule.JOB_ID)
        assertNotNull(weekly)
        assertEquals(7L * 24 * 60 * 60 * 1000, weekly!!.intervalMillis)
        assertTrue(weekly.isPersisted)
        assertTrue(weekly.isPeriodic)
        assertEquals(UpdateCheckJob::class.java.name, weekly.service.className)

        // The same settings again leave the job, and its timer, alone.
        UpdateSchedule.apply(context, settings)
        assertEquals(1, scheduler.allPendingJobs.size)

        // Daily asks for every 6 hours: one run in 24 could leave two almost 48 hours apart.
        settings.interval = UpdateInterval.Daily
        UpdateSchedule.apply(context, settings)
        assertEquals(6L * 60 * 60 * 1000, scheduler.getPendingJob(UpdateSchedule.JOB_ID)!!.intervalMillis)

        settings.notify = false
        UpdateSchedule.apply(context, settings)
        assertNull(scheduler.getPendingJob(UpdateSchedule.JOB_ID))
    }

    /** The job 4.6.0 and earlier left for Daily: once in 24 hours. */
    private fun scheduleTheOldDailyJob() {
        val job = JobInfo.Builder(UpdateSchedule.JOB_ID, ComponentName(context, UpdateCheckJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPersisted(true)
            .setPeriodic(24L * 60 * 60 * 1000)
            .build()
        context.getSystemService(JobScheduler::class.java).schedule(job)
    }

    @Test
    fun `an update replaces the job of the version before without the app being opened`() {
        val scheduler = context.getSystemService(JobScheduler::class.java)
        settings.notify = true
        settings.interval = UpdateInterval.Daily
        scheduleTheOldDailyJob()

        UpdateScheduleReceiver().onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
        assertEquals(24L * 60 * 60 * 1000, scheduler.getPendingJob(UpdateSchedule.JOB_ID)!!.intervalMillis)

        UpdateScheduleReceiver().onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
        assertEquals(6L * 60 * 60 * 1000, scheduler.getPendingJob(UpdateSchedule.JOB_ID)!!.intervalMillis)
        assertEquals(1, scheduler.allPendingJobs.size)
    }

    @Test
    fun `an update schedules nothing when notifications are off`() {
        UpdateScheduleReceiver().onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
        assertNull(context.getSystemService(JobScheduler::class.java).getPendingJob(UpdateSchedule.JOB_ID))
    }

    @Test
    fun `Android is told to send the app its own updates`() {
        val update = Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setPackage(context.packageName)
        val receivers = context.packageManager.queryBroadcastReceivers(update, 0)
        assertEquals(
            listOf(UpdateScheduleReceiver::class.java.name),
            receivers.map { it.activityInfo.name }.filter { it.startsWith("io.elftrace") }
        )
    }

    @Test
    fun `a new version is announced once, and the ETag is kept`() {
        val first = BackgroundUpdateCheck.run(settings, "4.0.0", now = 1000) { etag ->
            assertNull(etag)
            LatestRelease.Fresh(release("4.1.0"), "\"e1\"")
        }
        assertEquals(BackgroundUpdateCheck.Result.Announce("4.1.0", url), first)
        assertEquals(UpdateSettings.CachedRelease("\"e1\"", "v4.1.0", url), settings.cached)
        assertEquals(LastUpdateCheck(1000, "Version 4.1.0 is available"), settings.lastCheck)
        settings.announced = "4.1.0"

        // GitHub says nothing changed: the cached release answers, without a second notification.
        val second = BackgroundUpdateCheck.run(settings, "4.0.0", now = 2000) { etag ->
            assertEquals("\"e1\"", etag)
            LatestRelease.NotModified
        }
        assertEquals(BackgroundUpdateCheck.Result.Quiet("Version 4.1.0 is available"), second)

        // A still newer release is announced again.
        val third = BackgroundUpdateCheck.run(settings, "4.0.0", now = 3000) {
            LatestRelease.Fresh(release("4.2.0"), null)
        }
        assertTrue(third is BackgroundUpdateCheck.Result.Announce)
        assertNull("a reply without an ETag drops the old one", settings.cached)
    }

    @Test
    fun `up to date and failures are recorded without a notification`() {
        val same = BackgroundUpdateCheck.run(settings, "4.0.0", now = 10) {
            LatestRelease.Fresh(release("4.0.0"), null)
        }
        assertEquals(BackgroundUpdateCheck.Result.Quiet("Up to date"), same)
        assertEquals(LastUpdateCheck(10, "Up to date"), settings.lastCheck)

        val failed = BackgroundUpdateCheck.run(settings, "4.0.0", now = 20) {
            throw UpdateCheckException("GitHub rate limit reached")
        }
        assertEquals(BackgroundUpdateCheck.Result.Failed("GitHub rate limit reached"), failed)
        assertEquals(LastUpdateCheck(20, "Failed: GitHub rate limit reached"), settings.lastCheck)
    }

    @Test
    fun `the notification opens Settings at Updates`() {
        shadowOf(context as Application).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        assertTrue(UpdateNotification.post(context, "4.1.0"))
        val manager = context.getSystemService(NotificationManager::class.java)
        val posted = shadowOf(manager).allNotifications.single()
        assertEquals(UpdateNotification.CHANNEL_ID, posted.channelId)
        val intent = shadowOf(posted.contentIntent).savedIntent
        assertEquals(UpdateNotification.ACTION_OPEN_UPDATES, intent.action)
        assertEquals("io.elftrace.app.AppActivity", intent.component?.className)
        assertTrue(shadowOf(posted.contentIntent).isActivityIntent)
        assertNotNull(manager.getNotificationChannel(UpdateNotification.CHANNEL_ID))
    }

    @Test
    @Config(sdk = [34])
    fun `without the permission nothing is posted and the tab can say so`() {
        shadowOf(context as Application).denyPermissions(Manifest.permission.POST_NOTIFICATIONS)
        assertFalse(UpdateNotification.canPost(context))
        assertFalse(UpdateNotification.post(context, "4.1.0"))
        val manager = context.getSystemService(NotificationManager::class.java)
        assertTrue(shadowOf(manager).allNotifications.isEmpty())
    }

    @Test
    fun `a blocked channel counts as blocked`() {
        shadowOf(context as Application).grantPermissions(Manifest.permission.POST_NOTIFICATIONS)
        UpdateNotification.ensureChannel(context)
        assertTrue(UpdateNotification.canPost(context))
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.getNotificationChannel(UpdateNotification.CHANNEL_ID).importance = NotificationManager.IMPORTANCE_NONE
        manager.createNotificationChannel(
            manager.getNotificationChannel(UpdateNotification.CHANNEL_ID).apply {
                importance = NotificationManager.IMPORTANCE_NONE
            }
        )
        assertFalse(UpdateNotification.canPost(context))
    }
}
