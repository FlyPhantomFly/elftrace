package io.elftrace.app.core

import android.annotation.SuppressLint
import com.android.apksig.ApkSigner
import com.android.apksig.apk.ApkUtils
import com.android.apksig.util.DataSources
import com.google.gson.Gson
import com.google.gson.JsonObject
import io.elftrace.app.core.models.ManifestDiff
import io.elftrace.app.core.models.ManifestEdits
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

/** The `.apk` files a manifest edit runs on, mapped back for [ApkBuilder.build]. */
class PreparedManifestParts internal constructor(
    private val sourceApks: List<File>,
    /** Real `.apk` files in part order (unpacked from the bundle for a bundle). */
    val files: List<File>,
    /** Zip entry names of [files] when the package came from a split bundle. */
    private val entryNames: List<String>,
    private val isBundle: Boolean,
    /** Part names shown in difference lines (bundle entry names or file names). */
    val labels: List<String> = sourceApks.map { it.name }
) {
    internal fun toPackageMember(partIndex: Int, member: String): PackageMember {
        if (partIndex !in files.indices) throw IOException("A manifest part is missing")
        return if (isBundle) {
            PackageMember(sourceApks.single().path, "${entryNames[partIndex]}!/$member")
        } else {
            PackageMember(files[partIndex].path, member)
        }
    }
}

/** New member bytes a manifest edit adds to [ApkBuilder.build]'s [changes]. */
data class ManifestPartChanges(
    val changes: List<Pair<PackageMember, ByteArray>> = emptyList(),
    val additions: List<Pair<PackageMember, ByteArray>> = emptyList()
)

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
     * Every member in [changes] replaced, each part signed; without changes the
     * package is only signed. In a split bundle
     * the members all name its parts (`split.apk!/classes.dex`).
     */
    fun build(
        apks: List<File>, changes: List<Pair<PackageMember, ByteArray>>, key: SigningKey, folder: File,
        progress: (String) -> Unit = {}, check: () -> Unit = {},
        additions: List<Pair<PackageMember, ByteArray>> = emptyList()
    ): RebuiltPackage {
        folder.deleteRecursively()
        if (!folder.mkdirs()) throw IOException("There is no room to work in")
        // One unsigned part at a time, beside the signed ones.
        val newBytesTotal = (changes.asSequence() + additions.asSequence()).sumOf { it.second.size.toLong() }
        requireRoom(folder, apks.sumOf { it.length() } * 2 + newBytesTotal)

        val firstTarget = changes.firstOrNull()?.first ?: additions.firstOrNull()?.first
        val bundle = if (firstTarget == null) {
            apks.singleOrNull()?.takeIf(::holdsApks)
        } else {
            File(firstTarget.apk).takeIf { "!/" in firstTarget.member && holdsApks(it) }
        }
        val parts = if (bundle != null) unpack(bundle, folder, progress, check) else apks.map { it.name to it }
        fun partKey(target: PackageMember) =
            if (bundle != null) target.member.substringBefore("!/") else target.apk
        fun memberKey(target: PackageMember) =
            if (bundle != null) target.member.substringAfter("!/") else target.member
        // Part name (in a bundle) or APK path, then member name to new bytes.
        val byPart = changes.groupBy({ partKey(it.first) }, { memberKey(it.first) to it.second })
            .mapValues { (_, list) -> list.toMap() }
        val addByPart = additions.groupBy({ partKey(it.first) }, { memberKey(it.first) to it.second })
            .mapValues { (_, list) -> list.toMap() }
        val names = HashSet<String>()
        val done = HashSet<String>()
        val signed = parts.mapIndexed { index, (name, apk) ->
            check()
            val part = if (bundle != null) name else apk.path
            val members = byPart[part]
            val added = addByPart[part]
            val out = File(folder, unique(name.substringAfterLast('/'), names))
            val plain = File(folder, "part$index.tmp")
            if (members != null || added != null) {
                val shown = (members.orEmpty().keys + added.orEmpty().keys).joinToString(", ") { it.substringAfterLast('/') }
                progress("Replacing $shown")
                ApkRewriter.replace(apk, members.orEmpty(), plain, check, added.orEmpty())
                done += part
            }
            val touched = members != null || added != null
            progress(if (parts.size == 1) "Signing" else "Signing ${index + 1} of ${parts.size}")
            sign(if (touched) plain else apk, out, key)
            plain.delete()
            if (bundle != null) apk.delete()
            out
        }
        ((byPart.keys + addByPart.keys) - done).firstOrNull()
            ?.let { throw IOException("The package no longer holds ${File(it).name}") }
        return RebuiltPackage(packageName(signed.first()), signed)
    }

    /**
     * Real `.apk` files to run manifest switches on, with a mapping back to
     * `PackageMember`s for [build]. When [apks] is one split bundle (.apks,
     * .xapk, .apkm), its APK entries are unpacked into [unpackDir]; the caller
     * removes [unpackDir] afterwards.
     */
    fun prepareManifestParts(apks: List<File>, unpackDir: File, check: () -> Unit = {}): PreparedManifestParts {
        if (apks.isEmpty()) throw IOException("The package has no APK files to edit")
        if (apks.size == 1 && holdsApks(apks.single())) {
            unpackDir.deleteRecursively()
            if (!unpackDir.mkdirs()) throw IOException("There is no room to work in")
            val entries = unpack(apks.single(), unpackDir, {}, check)
            return PreparedManifestParts(
                apks, entries.map { it.second }, entries.map { it.first }, isBundle = true,
                labels = entries.map { it.first }
            )
        }
        return PreparedManifestParts(apks, apks, emptyList(), isBundle = false)
    }

    /** The difference [edits] would make to the manifests and network security config. */
    fun manifestPreview(parts: PreparedManifestParts, edits: ManifestEdits, token: Long): ManifestDiff {
        if (edits.isEmpty) return ManifestDiff()
        val json = JNIBridge.manifestPreview(parts.files.map { it.absolutePath }, parts.labels, gson.toJson(edits), token)
        val obj = readObject(json)
        return ManifestDiff(lines = stringList(obj, "lines"), notes = stringList(obj, "notes"))
    }

    /**
     * Writes the manifest, resource table and network security config members
     * [edits] change and maps them for [build] (`changes` and `additions`).
     * The engine re-reads [parts] from disk, so they must be the same files the
     * user previewed.
     */
    fun manifestChanges(
        parts: PreparedManifestParts, edits: ManifestEdits, outDir: File, token: Long
    ): ManifestPartChanges {
        if (edits.isEmpty) return ManifestPartChanges()
        val json = JNIBridge.manifestApply(
            parts.files.map { it.absolutePath }, parts.labels, outDir.absolutePath, gson.toJson(edits), token
        )
        val obj = readObject(json)
        val rows = obj.getAsJsonArray("files") ?: return ManifestPartChanges()
        val changes = mutableListOf<Pair<PackageMember, ByteArray>>()
        val additions = mutableListOf<Pair<PackageMember, ByteArray>>()
        for (element in rows) {
            val row = element.asJsonObject
            val target = parts.toPackageMember(row.get("part").asInt, row.get("member").asString)
            val bytes = File(row.get("path").asString).readBytes()
            if (row.get("add").asBoolean) additions += target to bytes else changes += target to bytes
        }
        return ManifestPartChanges(changes, additions)
    }

    private fun readObject(json: String): JsonObject {
        val obj = runCatching { gson.fromJson(json, JsonObject::class.java) }.getOrNull()
            ?: throw IOException("The engine gave no answer for the manifest edit")
        val error = obj.get("error")
        if (error != null && !error.isJsonNull) throw IOException(error.asString)
        return obj
    }

    private fun stringList(obj: JsonObject, key: String): List<String> =
        obj.getAsJsonArray(key)?.map { it.asString } ?: emptyList()

    private val gson by lazy { Gson() }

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
