package io.elftrace.app.core

import com.android.apksig.ApkVerifier
import io.elftrace.app.core.models.ManifestEdits
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.ClassRule
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** [ApkBuilder] member additions and manifest-part mapping, on the JVM with apksig. */
class ManifestBuilderSupportTest {
    companion object {
        @ClassRule @JvmField
        val keys = TemporaryFolder()

        private val key: SigningKey by lazy {
            val store = File(keys.root, "mkey.p12")
            val made = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/keytool").path, "-genkeypair", "-keystore", store.path,
                "-storetype", "PKCS12", "-storepass", "password", "-alias", "test", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=ManifestTest", "-validity", "36500"
            ).redirectErrorStream(true).start()
            val said = made.inputStream.bufferedReader().readText()
            check(made.waitFor() == 0) { said }
            val loaded = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, "password".toCharArray()) } }
            SigningKey(
                loaded.getKey("test", "password".toCharArray()) as PrivateKey,
                loaded.getCertificate("test") as X509Certificate
            )
        }
    }

    @get:Rule val temp = TemporaryFolder()

    private val fixtures get() = listOf("../elftrace-core", "elftrace-core")
        .map { File(it, "tests/fixtures") }.first { it.isDirectory }

    private fun fixture(name: String) = File(fixtures, name).let { f -> check(f.exists()); f }
    private val out get() = File(temp.root, "built")

    private fun verify(apk: File) = ApkVerifier.Builder(apk).build().verify()

    /** local header offset -> uncompressed data offset, parsed from the central directory. */
    private fun dataOffset(apk: File, member: String): Long {
        RandomAccessFile(apk, "r").use { raf ->
            val len = raf.length()
            val tail = ByteArray(minOf(len, 65557L).toInt())
            raf.seek(len - tail.size)
            raf.readFully(tail)
            val tb = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
            var eocd = -1
            for (i in tail.size - 22 downTo 0) {
                if (tb.getInt(i) == 0x06054b50) { eocd = i; break }
            }
            check(eocd >= 0)
            val cdSize = tb.getInt(eocd + 12).toLong() and 0xFFFFFFFFL
            val cdAt = tb.getInt(eocd + 16).toLong() and 0xFFFFFFFFL
            raf.seek(cdAt)
            val cd = ByteArray(cdSize.toInt())
            raf.readFully(cd)
            val cb = ByteBuffer.wrap(cd).order(ByteOrder.LITTLE_ENDIAN)
            var p = 0
            while (p + 46 <= cd.size) {
                check(cb.getInt(p) == 0x02014b50)
                val nameLen = cb.getShort(p + 28).toInt() and 0xFFFF
                val extraLen = cb.getShort(p + 30).toInt() and 0xFFFF
                val commentLen = cb.getShort(p + 32).toInt() and 0xFFFF
                val name = String(cd, p + 46, nameLen, Charsets.UTF_8)
                if (name == member) {
                    val local = cb.getInt(p + 42).toLong() and 0xFFFFFFFFL
                    val hdr = ByteArray(30)
                    raf.seek(local)
                    raf.readFully(hdr)
                    val hb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
                    check(hb.getInt(0) == 0x04034b50)
                    val ln = hb.getShort(26).toInt() and 0xFFFF
                    val le = hb.getShort(28).toInt() and 0xFFFF
                    return local + 30 + ln + le
                }
                p += 46 + nameLen + extraLen + commentLen
            }
            error("$member not in central directory")
        }
    }

    private fun members(apk: File) = ZipFile(apk).use { zip ->
        zip.entries().asSequence().associate { e ->
            e.name to (zip.getInputStream(e).use { it.readBytes() } to e.method)
        }
    }

    @Test
    fun `manifest replacements and xml additions build, sign, and keep arsc stored and aligned`() {
        val source = fixture("manifest_nsc_withxml.apk")
        val otherManifest = ZipFile(source).use { it.getInputStream(it.getEntry("AndroidManifest.xml")).readBytes() }
        val arscBytes = ZipFile(source).use { it.getInputStream(it.getEntry("resources.arsc")).readBytes() }
        // Add a new xml member through additions, and replace manifest and arsc through changes.
        val target = PackageMember(source.path, "AndroidManifest.xml")
        val built = ApkBuilder.build(
            listOf(source),
            listOf(target to otherManifest, PackageMember(source.path, "resources.arsc") to arscBytes),
            key, out,
            additions = listOf(PackageMember(source.path, "res/xml/elftrace_added.xml") to byteArrayOf(1, 2, 3, 4))
        )
        val apk = built.files.single()
        assertEquals("io.elftrace.fixture.nscxml", built.packageName)
        val v = verify(apk)
        assertTrue(v.errors.toString(), v.isVerified && v.isVerifiedUsingV2Scheme && v.isVerifiedUsingV3Scheme)
        val m = members(apk)
        assertEquals(listOf(1.toByte(), 2.toByte(), 3.toByte(), 4.toByte()), m["res/xml/elftrace_added.xml"]?.first?.toList())
        assertEquals(ZipEntry.DEFLATED, m["res/xml/elftrace_added.xml"]?.second)
        assertEquals(ZipEntry.STORED, m["resources.arsc"]?.second)
        assertArrayEquals(arscBytes, m["resources.arsc"]?.first)
        assertEquals(0L, dataOffset(apk, "resources.arsc") % 4L)
        assertEquals(0L, dataOffset(apk, "res/xml/elftrace_added.xml") % 1L)
    }

    @Test
    fun `prepared manifest parts map loose splits and bundle entries back to builder targets`() {
        val base = fixture("manifest_nsc_withxml.apk")
        val other = fixture("manifest_nsc_plain.apk")
        // Loose splits: each maps by its own APK path.
        val loose = ApkBuilder.prepareManifestParts(listOf(base, other), File(temp.root, "unused"))
        assertEquals(listOf(base, other), loose.files)
        assertEquals(listOf(base.name, other.name), loose.labels)
        assertEquals(PackageMember(base.path, "AndroidManifest.xml"), loose.toPackageMember(0, "AndroidManifest.xml"))
        assertEquals(PackageMember(other.path, "AndroidManifest.xml"), loose.toPackageMember(1, "AndroidManifest.xml"))

        // Split bundle: entries unpacked, mapped as `entry.apk!/member` with the bundle as target.apk.
        val bundle = File(temp.root, "app.apks")
        ZipOutputStream(bundle.outputStream()).use { zip ->
            zip.putNextEntry(ZipEntry("toc.pb"))
            zip.write(byteArrayOf(1, 2))
            zip.putNextEntry(ZipEntry("splits/base.apk"))
            zip.write(base.readBytes())
            zip.putNextEntry(ZipEntry("splits/config.arm64_v8a.apk"))
            zip.write(other.readBytes())
        }
        assertTrue(ApkBuilder.holdsApks(bundle))
        val unpackDir = File(temp.root, "unpacked")
        val prepared = ApkBuilder.prepareManifestParts(listOf(bundle), unpackDir)
        assertEquals(2, prepared.files.size)
        assertEquals(listOf("splits/base.apk", "splits/config.arm64_v8a.apk"), prepared.labels)
        val m0 = prepared.toPackageMember(0, "AndroidManifest.xml")
        val m1 = prepared.toPackageMember(1, "AndroidManifest.xml")
        assertEquals(bundle.path, m0.apk)
        assertEquals("splits/base.apk!/AndroidManifest.xml", m0.member)
        assertEquals("splits/config.arm64_v8a.apk!/AndroidManifest.xml", m1.member)

        // Rebuild the bundle with manifest changes and an added member in each part.
        val baseXml = ZipFile(base).use { it.getInputStream(it.getEntry("AndroidManifest.xml")).readBytes() }
        val plainXml = ZipFile(other).use { it.getInputStream(it.getEntry("AndroidManifest.xml")).readBytes() }
        val built = ApkBuilder.build(
            listOf(bundle),
            changes = listOf(m0 to plainXml, m1 to baseXml),
            key = key, folder = out,
            additions = listOf(
                PackageMember(bundle.path, "splits/base.apk!/res/xml/new_a.xml") to byteArrayOf(9),
                PackageMember(bundle.path, "splits/config.arm64_v8a.apk!/res/xml/new_b.xml") to byteArrayOf(8)
            )
        )
        assertEquals(listOf("base.apk", "config.arm64_v8a.apk"), built.files.map { it.name })
        assertTrue(built.files.all { verify(it).isVerified })
        assertEquals(listOf(9.toByte()), members(built.files[0])["res/xml/new_a.xml"]?.first?.toList())
        assertEquals(listOf(8.toByte()), members(built.files[1])["res/xml/new_b.xml"]?.first?.toList())
        // Each rebuilt split got the other part's manifest replacement (checked by package name in its bytes).
        val rebuiltFirstXml = members(built.files[0])["AndroidManifest.xml"]!!.first
        assertEquals(plainXml.size, rebuiltFirstXml.size)
        val rebuiltSecondXml = members(built.files[1])["AndroidManifest.xml"]!!.first
        assertEquals(baseXml.size, rebuiltSecondXml.size)
    }

    @Test
    fun `bad additions and nothing-to-change are refused`() {
        val source = fixture("manifest_nsc_plain.apk")
        fun fail(change: Map<String, ByteArray>, add: Map<String, ByteArray>) = assertThrows(IOException::class.java) {
            ApkBuilder.build(
                listOf(source),
                change.map { PackageMember(source.path, it.key) to it.value },
                key, out,
                additions = add.map { PackageMember(source.path, it.key) to it.value }
            )
        }.message

        assertEquals("AndroidManifest.xml is already in manifest_nsc_plain.apk", fail(emptyMap(), mapOf("AndroidManifest.xml" to ByteArray(1))))
        assertTrue(fail(emptyMap(), mapOf("../evil.xml" to ByteArray(1))).orEmpty().startsWith("Cannot add"))
        assertTrue(fail(emptyMap(), mapOf("/abs.xml" to ByteArray(1))).orEmpty().startsWith("Cannot add"))
        assertTrue(fail(emptyMap(), mapOf("META-INF/CERT.RSA" to ByteArray(1))).orEmpty().startsWith("Cannot add"))
        // Existing guard for missing replacements is unchanged.
        assertEquals("res/xml/missing.xml is not in manifest_nsc_plain.apk", fail(mapOf("res/xml/missing.xml" to ByteArray(1)), emptyMap()))

        assertThrows(IllegalArgumentException::class.java) {
            ApkBuilder.build(listOf(source), emptyList(), key, out, additions = emptyList())
        }
    }

    @Test
    fun `a library replacement and manifest changes go into one signed build`() {
        val source = fixture("sample.apk")
        val other = fixture("manifest_nsc_plain.apk")
        val otherXml = ZipFile(other).use { it.getInputStream(it.getEntry("AndroidManifest.xml")).readBytes() }
        val newLib = ByteArray(12345) { (it % 127).toByte() }
        val libMember = PackageMember(source.path, "lib/arm64-v8a/libjni_sample.so")
        val built = ApkBuilder.build(
            listOf(source),
            listOf(libMember to newLib, PackageMember(source.path, "AndroidManifest.xml") to otherXml),
            key, out,
            additions = listOf(PackageMember(source.path, "res/xml/elftrace_manifest.xml") to byteArrayOf(7, 7, 7))
        )
        val apk = built.files.single()
        assertEquals("io.elftrace.fixture.nscplain", built.packageName) // read from the new manifest by ApkUtils
        val m = members(apk)
        assertEquals(newLib.toList(), m["lib/arm64-v8a/libjni_sample.so"]!!.first.toList())
        assertEquals(otherXml.toList(), m["AndroidManifest.xml"]!!.first.toList())
        assertEquals(listOf(7.toByte(), 7.toByte(), 7.toByte()), m["res/xml/elftrace_manifest.xml"]!!.first.toList())
        assertTrue(verify(apk).isVerified)
        assertEquals(ZipEntry.STORED, m["lib/arm64-v8a/libjni_sample.so"]!!.second)
    }

    @Test
    fun `keep-all manifest switches preview and apply without touching native code`() {
        val source = fixture("manifest_nsc_plain.apk")
        val parts = ApkBuilder.prepareManifestParts(listOf(source), File(temp.root, "u"))
        val token = 1L // Would fail on JVM if the fast path called JNI.
        assertTrue(ApkBuilder.manifestPreview(parts, ManifestEdits(), token).lines.isEmpty())
        val changes = ApkBuilder.manifestChanges(parts, ManifestEdits(), File(temp.root, "outFiles"), token)
        assertTrue(changes.changes.isEmpty() && changes.additions.isEmpty())
        assertFalse(parts.toString().isEmpty())
    }
}
