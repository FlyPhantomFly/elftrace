package io.elftrace.app.core

import android.annotation.SuppressLint
import com.android.apksig.ApkSigner
import com.android.apksig.apk.ApkUtils
import com.android.apksig.util.DataSources
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

/** The key a rebuilt app is signed with. */
class SigningKey(val key: PrivateKey, val certificate: X509Certificate)

/** A signed package ready to install: the base APK and its splits, if any. */
data class RebuiltPackage(val packageName: String, val files: List<File>)

/** Where a library or bundle came from: [member] of [apk], `split.apk!/lib/…` in a split bundle. */
data class PackageMember(val apk: String, val member: String)

/** Puts a changed file back into its app and signs every part with one key. */
object ApkBuilder {
    /** Pages of 16 KB, which newer devices need for libraries loaded from the APK. */
    private const val PAGE = 16 * 1024
    private const val JAR_SIGNATURE_BELOW = 24

    /**
     * [apks] are the parts of the app or one split bundle (.apks, .xapk, .apkm).
     * Everything is written to [folder], which is emptied first.
     */
    fun build(
        apks: List<File>, target: PackageMember, bytes: ByteArray, key: SigningKey, folder: File,
        progress: (String) -> Unit = {}, check: () -> Unit = {}
    ): RebuiltPackage = build(apks, listOf(target to bytes), key, folder, progress, check)

    /**
     * Every member in [changes] replaced, each part signed. In a split bundle
     * the members all name its parts (`split.apk!/classes.dex`).
     */
    fun build(
        apks: List<File>, changes: List<Pair<PackageMember, ByteArray>>, key: SigningKey, folder: File,
        progress: (String) -> Unit = {}, check: () -> Unit = {}
    ): RebuiltPackage {
        require(changes.isNotEmpty()) { "Nothing to change" }
        folder.deleteRecursively()
        if (!folder.mkdirs()) throw IOException("There is no room to work in")
        // One unsigned part at a time, beside the signed ones.
        requireRoom(folder, apks.sumOf { it.length() } * 2 + changes.sumOf { it.second.size.toLong() })

        val first = changes.first().first
        val bundle = File(first.apk).takeIf { "!/" in first.member && holdsApks(it) }
        val parts = if (bundle != null) unpack(bundle, folder, progress, check) else apks.map { it.name to it }
        // Part name (in a bundle) or APK path, then member name to new bytes.
        val byPart = changes.groupBy(
            { (target, _) -> if (bundle != null) target.member.substringBefore("!/") else target.apk },
            { (target, bytes) -> (if (bundle != null) target.member.substringAfter("!/") else target.member) to bytes }
        ).mapValues { (_, list) -> list.toMap() }
        val names = HashSet<String>()
        val done = HashSet<String>()
        val signed = parts.mapIndexed { index, (name, apk) ->
            check()
            val part = if (bundle != null) name else apk.path
            val members = byPart[part]
            val out = File(folder, unique(name.substringAfterLast('/'), names))
            val plain = File(folder, "part$index.tmp")
            if (members != null) {
                progress("Replacing " + members.keys.joinToString(", ") { it.substringAfterLast('/') })
                ApkRewriter.replace(apk, members, plain, check)
                done += part
            }
            progress(if (parts.size == 1) "Signing" else "Signing ${index + 1} of ${parts.size}")
            sign(if (members != null) plain else apk, out, key)
            plain.delete()
            if (bundle != null) apk.delete()
            out
        }
        (byPart.keys - done).firstOrNull()?.let { throw IOException("The package no longer holds ${File(it).name}") }
        return RebuiltPackage(packageName(signed.first()), signed)
    }

    /** True for a ZIP of APKs: it has some, and no manifest of its own. */
    fun holdsApks(file: File): Boolean = ZipFile(file).use { zip ->
        zip.getEntry("AndroidManifest.xml") == null && zip.entries().asSequence().any { isApk(it.name) }
    }

    /** Only a check: space that Android could free by clearing other apps' caches is not counted. */
    @SuppressLint("UsableSpace")
    private fun requireRoom(folder: File, needed: Long) {
        if (folder.usableSpace < needed) throw IOException("Not enough free space: this needs ${needed / 1_000_000} MB")
    }

    private fun isApk(name: String) = name.endsWith(".apk", ignoreCase = true)

    private fun unpack(bundle: File, folder: File, progress: (String) -> Unit, check: () -> Unit): List<Pair<String, File>> {
        progress("Unpacking the splits")
        return ZipFile(bundle).use { zip ->
            val all = zip.entries().asSequence().filter { !it.isDirectory && isApk(it.name) }.toList()
            // bundletool puts complete APKs for old devices beside the splits.
            val splits = all.filter { it.name.startsWith("splits/") }.ifEmpty { all }
            // Twice: unpacked, and then signed.
            requireRoom(folder, splits.sumOf { it.size.coerceAtLeast(0) } * 2)
            splits.mapIndexed { index, entry ->
                check()
                // The name in the bundle is only a label here, never a path.
                val file = File(folder, "split$index.tmp")
                zip.getInputStream(entry).use { from -> file.outputStream().use { from.copyTo(it) } }
                entry.name to file
            }
        }
    }

    private fun unique(name: String, used: MutableSet<String>): String {
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").removeSuffix(".apk").trimStart('.').ifEmpty { "base" }
        return generateSequence(1) { it + 1 }.map { if (it == 1) "$safe.apk" else "$safe-$it.apk" }.first(used::add)
    }

    private fun sign(input: File, output: File, key: SigningKey) {
        val signer = ApkSigner.SignerConfig.Builder("ELFTRACE", key.key, listOf(key.certificate)).build()
        ApkSigner.Builder(listOf(signer))
            .setInputApk(input)
            .setOutputApk(output)
            // Reading and hashing every member again only helps Android 6 and older.
            .setV1SigningEnabled(minSdk(input) < JAR_SIGNATURE_BELOW)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .setV4SigningEnabled(false)
            .setAlignmentPreserved(false)
            .setLibraryPageAlignmentBytes(PAGE)
            .build()
            .sign()
    }

    private fun minSdk(apk: File): Int = manifest(apk) { ApkUtils.getMinSdkVersionFromBinaryAndroidManifest(it) }

    private fun packageName(apk: File): String = manifest(apk) { ApkUtils.getPackageNameFromBinaryAndroidManifest(it) }

    private fun <T> manifest(apk: File, read: (java.nio.ByteBuffer) -> T): T =
        RandomAccessFile(apk, "r").use { read(ApkUtils.getAndroidManifest(DataSources.asDataSource(it))) }
}
