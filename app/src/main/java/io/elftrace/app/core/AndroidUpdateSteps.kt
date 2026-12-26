package io.elftrace.app.core

import android.content.Context
import androidx.core.content.pm.PackageInfoCompat
import io.elftrace.app.BuildConfig
import io.elftrace.app.viewmodel.UpdateSteps
import java.io.File
import java.net.HttpURLConnection

/** The update steps on a phone: GitHub over https, apksig, PackageManager and its installer. */
class AndroidUpdateSteps(context: Context) : UpdateSteps {
    private val app = context.applicationContext
    private val packages = PackageInstall(app)
    private val userAgent = "ELFTrace/${BuildConfig.VERSION_NAME}"

    override val directory: File = UpdateDownload.directory(app.cacheDir)

    override fun checksums(release: ReleaseInfo, onConnection: (HttpURLConnection) -> Unit): String {
        val asset = release.checksums
            ?: throw UpdateDownloadException("This release has no SHA256SUMS to check the APK against")
        return UpdateDownload.fetchChecksums(asset, userAgent, onConnection)
    }

    override fun download(
        release: ReleaseInfo,
        target: File,
        onProgress: (Long, Long) -> Unit,
        onConnection: (HttpURLConnection) -> Unit
    ): String {
        val asset = release.apk ?: throw UpdateDownloadException("This release has no APK to install")
        return UpdateDownload.downloadApk(asset, target, userAgent, onProgress, onConnection)
    }

    override fun verify(apk: File, release: ReleaseInfo): String? {
        @Suppress("DEPRECATION")
        val info = app.packageManager.getPackageArchiveInfo(apk.path, 0)
            ?: return "The download is not an app Android can read"
        return verdict(
            packageName = info.packageName,
            versionName = info.versionName,
            versionCode = PackageInfoCompat.getLongVersionCode(info),
            release = release,
            ownPackage = app.packageName,
            ownVersionCode = BuildConfig.VERSION_CODE.toLong(),
            sameSigner = {
                UpdateDownload.sameSigner(
                    UpdateDownload.signers(apk).map { it.encoded },
                    packages.ownSigners()
                )
            }
        )
    }

    override fun mayInstall(): Boolean = packages.mayInstall()

    override fun askToAllowInstalls() = packages.askToAllowInstalls()

    override suspend fun install(apk: File): String? = packages.installFiles(app.packageName, listOf(apk))

    companion object {
        /** Why [release]'s APK must not be installed over this app, or null when it may. */
        fun verdict(
            packageName: String?,
            versionName: String?,
            versionCode: Long,
            release: ReleaseInfo,
            ownPackage: String,
            ownVersionCode: Long,
            sameSigner: () -> Boolean
        ): String? = when {
            packageName != ownPackage -> "The download is not ELFTrace"
            versionName != release.version ->
                "The download is version ${versionName ?: "unknown"}, not ${release.version}"
            versionCode <= ownVersionCode -> "The download is not newer than the installed version"
            !sameSigner() ->
                "The download is signed with another key than the installed app, so Android " +
                    "would not install it over this copy"
            else -> null
        }
    }
}
