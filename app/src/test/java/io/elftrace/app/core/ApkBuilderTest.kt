package io.elftrace.app.core

import com.android.apksig.ApkVerifier
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.CRC32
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

class ApkBuilderTest {
    companion object {
        private const val LIBRARY = "lib/arm64-v8a/libjni_sample.so"

        @ClassRule @JvmField
        val keys = TemporaryFolder()

        /** A throwaway key, made by the JDK the tests run on. */
        private val key: SigningKey by lazy {
            val store = File(keys.root, "test.p12")
            val made = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/keytool").path, "-genkeypair", "-keystore", store.path,
                "-storetype", "PKCS12", "-storepass", "password", "-alias", "test", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=Test", "-validity", "36500"
            ).redirectErrorStream(true).start()
            val said = made.inputStream.bufferedReader().readText()
            check(made.waitFor() == 0) { said }
            val loaded = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, "password".toCharArray()) } }
            SigningKey(loaded.getKey("test", "password".toCharArray()) as PrivateKey, loaded.getCertificate("test") as X509Certificate)
        }
    }

    @get:Rule val temp = TemporaryFolder()

    /** `io.elftrace.fixture`, the engine tests' own sample. */
    private val fixture = listOf("../elftrace-core", "elftrace-core")
        .map { File(it, "tests/fixtures/sample.apk") }.first { it.exists() }
    private val out get() = File(temp.root, "out")

    private fun verify(apk: File, minSdk: Int? = null) = ApkVerifier.Builder(apk).apply {
        minSdk?.let { setMinCheckedPlatformVersion(it) }
    }.build().verify()

    private fun members(apk: File) = ZipFile(apk).use { zip ->
        zip.entries().asSequence().associate { it.name to zip.getInputStream(it).readBytes().toList() }
    }

    /** The fixture's members with others added, stored or deflated as asked. */
    private fun apk(name: String, stored: Map<String, ByteArray> = emptyMap(), packed: Map<String, ByteArray> = emptyMap()): File {
        val file = File(temp.root, name)
        ZipOutputStream(file.outputStream()).use { zip ->
            ZipFile(fixture).use { from ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(from.getInputStream(from.getEntry("AndroidManifest.xml")).readBytes())
            }
            packed.forEach { (path, bytes) ->
                zip.putNextEntry(ZipEntry(path))
                zip.write(bytes)
            }
            stored.forEach { (path, bytes) ->
                zip.putNextEntry(
                    ZipEntry(path).apply {
                        method = ZipEntry.STORED
                        size = bytes.size.toLong()
                        crc = CRC32().apply { update(bytes) }.value
                    }
                )
                zip.write(bytes)
            }
        }
        return file
    }

    @Test
    fun `the member is replaced, the rest is kept, and the signature holds`() {
        val bytes = ByteArray(50_000) { (it * 7).toByte() }
        val steps = mutableListOf<String>()
        val built = ApkBuilder.build(listOf(fixture), PackageMember(fixture.path, LIBRARY), bytes, key, out, steps::add)
        assertEquals("io.elftrace.fixture", built.packageName)
        val apk = built.files.single()
        val result = verify(apk)
        assertTrue(result.errors.toString(), result.isVerified && result.isVerifiedUsingV2Scheme && result.isVerifiedUsingV3Scheme)
        assertEquals(key.certificate, result.signerCertificates.single())
        assertEquals(members(fixture) + (LIBRARY to bytes.toList()), members(apk))
        assertEquals(listOf("Replacing libjni_sample.so", "Signing"), steps)
        assertEquals("nothing is left beside the result", listOf(apk), out.listFiles()?.toList())
    }

    @Test
    fun `several members of several parts change in one build`() {
        val base = apk("base.apk", packed = mapOf("classes.dex" to ByteArray(40), "classes2.dex" to ByteArray(40)))
        val split = apk("split_a.apk", packed = mapOf("classes.dex" to ByteArray(30)))
        val steps = mutableListOf<String>()
        val built = ApkBuilder.build(
            listOf(base, split),
            listOf(
                PackageMember(base.path, "classes.dex") to ByteArray(40) { 1 },
                PackageMember(base.path, "classes2.dex") to ByteArray(40) { 2 },
                PackageMember(split.path, "classes.dex") to ByteArray(30) { 3 }
            ),
            key, out, steps::add
        )
        val (newBase, newSplit) = built.files
        assertEquals(List(40) { 1.toByte() }, members(newBase)["classes.dex"])
        assertEquals(List(40) { 2.toByte() }, members(newBase)["classes2.dex"])
        assertEquals(List(30) { 3.toByte() }, members(newSplit)["classes.dex"])
        assertTrue(verify(newBase).isVerified && verify(newSplit).isVerified)
        assertEquals("Replacing classes.dex, classes2.dex", steps.first())

        // A DEX of the package screen names its file when there are several.
        assertEquals(PackageMember(split.path, "classes.dex"), io.elftrace.app.viewmodel.dexMember("split_a.apk!/classes.dex", listOf(base, split)))
        assertEquals(PackageMember(base.path, "classes2.dex"), io.elftrace.app.viewmodel.dexMember("classes2.dex", listOf(base)))
        assertThrows(IOException::class.java) { io.elftrace.app.viewmodel.dexMember("gone.apk!/classes.dex", listOf(base, split)) }
    }

    @Test
    fun `a library stored in the APK stays stored, on a 16 KB page`() {
        val source = apk("app.apk", stored = mapOf("assets/a" to ByteArray(3), "lib/arm64-v8a/liba.so" to ByteArray(9000) { 1 }))
        val changed = ByteArray(9001) { 2 }
        val built = ApkBuilder.build(listOf(source), PackageMember(source.path, "lib/arm64-v8a/liba.so"), changed, key, out)
        val apk = built.files.single()
        ZipFile(apk).use { assertEquals(ZipEntry.STORED, it.getEntry("lib/arm64-v8a/liba.so").method) }
        val at = apk.readBytes().let { all -> (0..all.size - 9001).first { i -> (0 until 9001).all { all[i + it] == 2.toByte() } } }
        assertEquals(0, at % 16384)
        assertTrue(verify(apk).isVerified)
    }

    @Test
    fun `the old signature is dropped and other files of META-INF stay`() {
        val old = mapOf(
            "META-INF/MANIFEST.MF" to ByteArray(4), "META-INF/CERT.SF" to ByteArray(4), "META-INF/CERT.RSA" to ByteArray(4),
            "META-INF/services/x.Y" to ByteArray(4), "stamp-cert-sha256" to ByteArray(32), "assets/index.android.bundle" to ByteArray(80)
        )
        val source = apk("signed.apk", packed = old)
        val built = ApkBuilder.build(listOf(source), PackageMember(source.path, "assets/index.android.bundle"), ByteArray(9), key, out)
        assertEquals(
            setOf("AndroidManifest.xml", "META-INF/services/x.Y", "assets/index.android.bundle"),
            members(built.files.single()).keys
        )
    }

    @Test
    fun `every split gets the same key and only one is changed`() {
        val base = apk("base.apk")
        val split = apk("split_config.arm64_v8a.apk", packed = mapOf("lib/arm64-v8a/liba.so" to ByteArray(100)))
        val built = ApkBuilder.build(
            listOf(base, split), PackageMember(split.path, "lib/arm64-v8a/liba.so"), ByteArray(7), key, out
        )
        assertEquals(listOf("base.apk", "split_config.arm64_v8a.apk"), built.files.map { it.name })
        assertEquals(key.certificate, built.files.map { verify(it).signerCertificates.single() }.distinct().single())
        assertEquals(7, members(built.files[1])["lib/arm64-v8a/liba.so"]?.size)
    }

    @Test
    fun `without changes a package is signed as it is`() {
        val base = apk("base.apk")
        val split = apk("split.apk", packed = mapOf("lib/arm64-v8a/liba.so" to ByteArray(100)))
        val bundle = File(temp.root, "app.apks")
        ZipOutputStream(bundle.outputStream()).use { zip ->
            listOf(base, split).forEach { part ->
                zip.putNextEntry(ZipEntry(part.name))
                zip.write(part.readBytes())
            }
        }
        for ((source, names) in listOf(base to listOf("base.apk"), bundle to listOf("base.apk", "split.apk"))) {
            val built = ApkBuilder.build(listOf(source), emptyList(), key, out)
            assertEquals(names, built.files.map { it.name })
            assertTrue(built.files.all { verify(it).isVerified })
            assertEquals(members(base), members(built.files.first()))
        }
    }

    @Test
    fun `a split bundle is unpacked, and names inside it cannot leave the folder`() {
        val base = apk("b.apk").readBytes()
        val split = apk("s.apk", packed = mapOf("lib/arm64-v8a/liba.so" to ByteArray(100))).readBytes()
        val bundle = File(temp.root, "app.apks")
        ZipOutputStream(bundle.outputStream()).use { zip ->
            mapOf("toc.pb" to ByteArray(2), "splits/base.apk" to base, "splits/../../evil.apk" to split, "standalones/all.apk" to base)
                .forEach { (name, bytes) ->
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(bytes)
                }
        }
        val target = PackageMember(bundle.path, "splits/../../evil.apk!/lib/arm64-v8a/liba.so")
        val built = ApkBuilder.build(listOf(bundle), target, ByteArray(5), key, out)
        assertEquals(listOf("base.apk", "evil.apk"), built.files.map { it.name })
        assertTrue(built.files.all { it.parentFile == out && verify(it).isVerified })
        assertFalse(File(temp.root, "evil.apk").exists())
        assertEquals(5, members(built.files[1])["lib/arm64-v8a/liba.so"]?.size)
    }

    @Test
    fun `an app for Android 7 and newer needs no JAR signature`() {
        val built = ApkBuilder.build(listOf(fixture), PackageMember(fixture.path, LIBRARY), ByteArray(9), key, out)
        assertFalse(members(built.files.single()).keys.any { it.startsWith("META-INF/") })
    }

    @Test
    fun `what cannot be rebuilt is said`() {
        fun failure(source: File, member: String = LIBRARY) = assertThrows(IOException::class.java) {
            ApkBuilder.build(listOf(source), PackageMember(source.path, member), ByteArray(1), key, out)
        }.message
        assertEquals("lib/x.so is not in sample.apk", failure(fixture, "lib/x.so"))
        val cut = File(temp.root, "cut.apk").apply { writeBytes(fixture.readBytes().let { it.copyOf(it.size - 30) }) }
        assertEquals("This is not a readable APK", failure(cut))
        val odd = File(temp.root, "odd.apk").apply { writeBytes(fixture.readBytes()) }
        RandomAccessFile(odd, "rw").use { file ->
            val all = odd.readBytes()
            val at = (0 until all.size - 4).first { all[it] == 'P'.code.toByte() && all[it + 1] == 'K'.code.toByte() && all[it + 2] == 1.toByte() && all[it + 3] == 2.toByte() }
            file.seek(at + 10L)
            file.write(99)
        }
        assertTrue(failure(odd).orEmpty().endsWith("is packed in a way this app cannot copy"))
    }

    @Test
    fun `the copy is exact for members of both kinds`() {
        val packed = ByteArray(200_000) { (it % 251).toByte() }
        val source = apk("both.apk", stored = mapOf("s" to packed), packed = mapOf("p" to packed, "é" to ByteArray(0)))
        val copy = File(temp.root, "copy.apk")
        ApkRewriter.replace(source, "s", packed, copy)
        assertEquals(members(source), members(copy))
        assertArrayEquals(packed, ZipFile(copy).use { it.getInputStream(it.getEntry("s")).readBytes() })
    }

    @Test
    fun `Android's verdicts read as sentences`() {
        assertEquals(null, installFailure(0, null))
        assertTrue(installFailure(5, null).orEmpty().contains("uninstall it first"))
        assertEquals("Android refused it: INSTALL_FAILED_X", installFailure(1, "INSTALL_FAILED_X"))
    }
}
