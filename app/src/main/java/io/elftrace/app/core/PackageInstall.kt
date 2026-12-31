package io.elftrace.app.core

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import androidx.core.net.toUri
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

/** This device's own key for rebuilt apps. It is made once and cannot leave the Keystore. */
object RebuildKey {
    private const val STORE = "AndroidKeyStore"
    private const val ALIAS = "elftrace_rebuilt_apps"
    private const val YEARS = 30L

    @Synchronized
    fun get(): SigningKey {
        val store = KeyStore.getInstance(STORE).apply { load(null) }
        if (!store.containsAlias(ALIAS)) create()
        return SigningKey(store.getKey(ALIAS, null) as PrivateKey, store.getCertificate(ALIAS) as X509Certificate)
    }

    private fun create() {
        val now = System.currentTimeMillis()
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA1, KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setCertificateSubject(X500Principal("CN=Rebuilt with ELFTrace"))
            .setCertificateSerialNumber(BigInteger.valueOf(now))
            .setCertificateNotBefore(Date(now - 86_400_000L))
            .setCertificateNotAfter(Date(now + YEARS * 365 * 86_400_000L))
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, STORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }
}

/** What Android says about installing a rebuilt app. */
class PackageInstall(private val context: Context) {
    enum class Existing {
        None,

        /** Signed with this device's key: it is updated in place. */
        Ours,

        /** Signed by someone else: Android refuses until it is uninstalled. */
        Other
    }

    fun existing(name: String, certificate: X509Certificate): Existing {
        val packages = context.packageManager
        val signatures: List<Signature> = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packages.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES)
                    .signingInfo?.apkContentsSigners.orEmpty().toList()
            } else {
                @Suppress("DEPRECATION")
                packages.getPackageInfo(name, PackageManager.GET_SIGNATURES).signatures.orEmpty().toList()
            }
        } catch (_: PackageManager.NameNotFoundException) {
            return Existing.None
        }
        val ours = signatures.any { it.toByteArray().contentEquals(certificate.encoded) }
        return if (ours) Existing.Ours else Existing.Other
    }

    /** Opens Android's own question; it removes the app and its data only on a yes. */
    fun askToUninstall(name: String) {
        context.startActivity(
            Intent(Intent.ACTION_DELETE, "package:$name".toUri()).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
    }

    /** Hands the files to Android, which asks the user. Null when installed, else the reason. */
    suspend fun install(rebuilt: RebuiltPackage): String? = installFiles(rebuilt.packageName, rebuilt.files)

    /**
     * Every certificate this app is signed with now or was before a key
     * rotation; an update must carry one of them.
     */
    fun ownSigners(): List<ByteArray> {
        val packages = context.packageManager
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = packages.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
                ?: return emptyList()
            val signers = info.apkContentsSigners?.toList().orEmpty() +
                info.signingCertificateHistory?.toList().orEmpty()
            signers.map { it.toByteArray() }
        } else {
            @Suppress("DEPRECATION")
            packages.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
                .signatures.orEmpty().map { it.toByteArray() }
        }
    }

    /**
     * False when Android will not let this app install others until the user
     * allows it under Install unknown apps (Android 8 and later).
     */
    fun mayInstall(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || context.packageManager.canRequestPackageInstalls()

    /** Opens the Install unknown apps switch for this app. */
    fun askToAllowInstalls() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        context.startActivity(
            Intent(
                android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                "package:${context.packageName}".toUri()
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
    }

    /** Writes [files] into one install session for [packageName]; see [install]. */
    suspend fun installFiles(packageName: String, files: List<java.io.File>): String? {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(packageName)
        val id = installer.createSession(params)
        var committed = false
        var canceled = false
        try {
            return installer.openSession(id).use { session ->
                files.forEach { file ->
                    session.openWrite(file.name, 0, file.length()).use { out ->
                        file.inputStream().use { it.copyTo(out) }
                        session.fsync(out)
                    }
                }
                suspendCancellableCoroutine { waiting ->
                    val receiver = object : BroadcastReceiver() {
                        override fun onReceive(from: Context, intent: Intent) {
                            when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
                                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                                    val question = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                                    // Without its question the answer would never come.
                                    val asked = runCatching {
                                        // Android would otherwise bring back an earlier, withdrawn
                                        // question and drop this one, whose answer we wait for.
                                        context.startActivity(
                                            question!!.addFlags(
                                                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
                                            )
                                        )
                                    }
                                    if (asked.isFailure) finish("Android could not open its question")
                                }
                                else -> finish(
                                    installFailure(status, intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE))
                                )
                            }
                        }

                        private fun finish(failure: String?) {
                            context.unregisterReceiver(this)
                            if (waiting.isActive) waiting.resume(failure)
                        }
                    }
                    val action = "${context.packageName}.INSTALL_$id"
                    ContextCompat.registerReceiver(context, receiver, IntentFilter(action), ContextCompat.RECEIVER_NOT_EXPORTED)
                    waiting.invokeOnCancellation {
                        runCatching { context.unregisterReceiver(receiver) }
                    }
                    // The installer fills in the answer, so the intent has to be mutable.
                    val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                    val answer = Intent(action).setPackage(context.packageName)
                    session.commit(PendingIntent.getBroadcast(context, id, answer, flags).intentSender)
                    committed = true
                }
            }
        } catch (e: CancellationException) {
            canceled = true
            throw e
        } finally {
            // A canceled wait also withdraws the session, so Android stops asking about it.
            if (!committed || canceled) runCatching { installer.abandonSession(id) }
        }
    }
}

/** Android's verdict as a sentence, or null when the app is installed. */
internal fun installFailure(status: Int, message: String?): String? = when (status) {
    PackageInstaller.STATUS_SUCCESS -> null
    PackageInstaller.STATUS_FAILURE_ABORTED -> "The installation was canceled"
    PackageInstaller.STATUS_FAILURE_CONFLICT -> "The app on this device has another signature: uninstall it first"
    PackageInstaller.STATUS_FAILURE_STORAGE -> "There is not enough free space to install it"
    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "The app does not run on this device"
    else -> "Android refused it" + (message?.let { ": $it" } ?: "")
}
