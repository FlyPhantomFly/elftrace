package io.elftrace.app.core

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.ClassRule
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Downloading the release APK and proving it before Android sees it. */
class UpdateDownloadTest {
    companion object {
        @ClassRule @JvmField
        val keys = TemporaryFolder()

        private fun key(alias: String): SigningKey {
            val store = File(keys.root, "$alias.p12")
            val made = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/keytool").path, "-genkeypair", "-keystore", store.path,
                "-storetype", "PKCS12", "-storepass", "password", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                "-dname", "CN=$alias", "-validity", "36500"
            ).redirectErrorStream(true).start()
            val said = made.inputStream.bufferedReader().readText()
            check(made.waitFor() == 0) { said }
            val loaded = KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, "password".toCharArray()) } }
            return SigningKey(
                loaded.getKey(alias, "password".toCharArray()) as PrivateKey,
                loaded.getCertificate(alias) as X509Certificate
            )
        }

        private val release by lazy { key("release") }
        private val other by lazy { key("other") }
    }

    @get:Rule val temp = TemporaryFolder()

    /** The tests' server speaks http under the https link the code insists on. */
    private val local: (URL) -> HttpURLConnection = {
        URL(it.toString().replaceFirst("https://", "http://")).openConnection() as HttpURLConnection
    }

    private val fixture = listOf("../elftrace-core", "elftrace-core")
        .map { File(it, "tests/fixtures/sample.apk") }.first { it.exists() }

    private val hash = "b431b8fe9a500a5d3ae7357137da33330e451d51746448b906a14c777952210a"
    private val sums = """
        $hash  ELFTrace_4.0.0.apk
        4cd884e24a66dd35e3e4da9bdc2bddb61a4cfef894ccd5c518691c44bce835bf  elftrace-mcp-4.0.0-linux-arm64.tar.gz
        266905e5a01d94e41da8fc45186f7ec55ee66ba0dff7ad66ddcf7f5a109c8ff3  lib/arm64-v8a/libelftrace.so
    """.trimIndent()

    private fun releaseWith(apk: ReleaseAsset?) = ReleaseInfo(
        tag = "v4.0.0",
        version = "4.0.0",
        name = "ELFTrace 4.0.0",
        htmlUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0",
        apk = apk,
        checksums = ReleaseAsset("SHA256SUMS", "https://example.invalid/SHA256SUMS", 696)
    )

    private fun apkAsset(url: String = "https://example.invalid/ELFTrace_4.0.0.apk", size: Long = 16109462, sha256: String? = null) =
        ReleaseAsset("ELFTrace_4.0.0.apk", url, size, sha256)

    @Test
    fun `SHA256SUMS is read as sha256sum writes it`() {
        val parsed = UpdateDownload.parseChecksums(sums + "\n\n# note\nnot a line\n${"A".repeat(64)} *Binary.apk\n")
        assertEquals(hash, parsed["ELFTrace_4.0.0.apk"])
        assertEquals("a".repeat(64), parsed["Binary.apk"])
        assertEquals(4, parsed.size)
    }

    @Test
    fun `the expected hash needs SHA256SUMS and agrees with GitHub's digest`() {
        assertEquals(hash, UpdateDownload.expectedHash(releaseWith(apkAsset()), sums))
        assertEquals(hash, UpdateDownload.expectedHash(releaseWith(apkAsset(sha256 = hash)), sums))
        val disagree = assertThrows(UpdateDownloadException::class.java) {
            UpdateDownload.expectedHash(releaseWith(apkAsset(sha256 = "0".repeat(64))), sums)
        }
        assertEquals("SHA256SUMS and GitHub disagree about ELFTrace_4.0.0.apk", disagree.message)
        val unlisted = assertThrows(UpdateDownloadException::class.java) {
            UpdateDownload.expectedHash(releaseWith(apkAsset()), "$hash  other.apk")
        }
        assertEquals("SHA256SUMS does not list ELFTrace_4.0.0.apk", unlisted.message)
        assertThrows(UpdateDownloadException::class.java) {
            UpdateDownload.expectedHash(releaseWith(null), sums)
        }
    }

    @Test
    fun `the download arrives whole with its hash and progress`() {
        val body = ByteArray(300_000) { (it * 31).toByte() }
        val expected = MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it) }
        withServer(200, body) { url ->
            val target = File(temp.root, "updates/ELFTrace_4.0.0.apk")
            val progress = mutableListOf<Pair<Long, Long>>()
            val actual = UpdateDownload.downloadApk(
                apkAsset(url = url, size = body.size.toLong()),
                target,
                "ELFTrace/3.6.4",
                onProgress = { received, total -> progress += received to total },
                openConnection = local
            )
            assertEquals(expected, actual)
            assertArrayEquals(body, target.readBytes())
            assertEquals(body.size.toLong() to body.size.toLong(), progress.last())
            assertTrue(progress.zipWithNext().all { (a, b) -> b.first > a.first })
        }
    }

    @Test
    fun `a short, long or refused download leaves nothing behind`() {
        val body = ByteArray(10_000) { 7 }
        val target = File(temp.root, "updates/ELFTrace_4.0.0.apk")
        withServer(200, body) { url ->
            val long = assertThrows(UpdateDownloadException::class.java) {
                UpdateDownload.downloadApk(apkAsset(url = url, size = 5_000), target, "ELFTrace/3.6.4", openConnection = local)
            }
            assertEquals("The download is larger than announced", long.message)
            assertFalse(target.exists())
            val short = assertThrows(UpdateDownloadException::class.java) {
                UpdateDownload.downloadApk(apkAsset(url = url, size = 20_000), target, "ELFTrace/3.6.4", openConnection = local)
            }
            assertEquals("The download stopped early", short.message)
            assertFalse(target.exists())
        }
        withServer(404, ByteArray(0)) { url ->
            val gone = assertThrows(UpdateDownloadException::class.java) {
                UpdateDownload.downloadApk(apkAsset(url = url, size = 10), target, "ELFTrace/3.6.4", openConnection = local)
            }
            assertEquals("GitHub no longer has this file", gone.message)
            assertFalse(target.exists())
        }
        val huge = assertThrows(UpdateDownloadException::class.java) {
            UpdateDownload.downloadApk(apkAsset(size = UpdateDownload.MAX_APK_BYTES + 1), target, "ELFTrace/3.6.4")
        }
        assertEquals("The APK is too large to download", huge.message)
    }

    @Test
    fun `plain http and oversized checksum files are refused`() {
        withServer(200, sums.toByteArray()) { url ->
            assertEquals(
                sums,
                UpdateDownload.fetchChecksums(ReleaseAsset("SHA256SUMS", url, 696), "ELFTrace/3.6.4", openConnection = local)
            )
            // The local test server is http, which a real download must never use.
            val error = assertThrows(UpdateDownloadException::class.java) {
                UpdateDownload.fetchChecksums(
                    ReleaseAsset("SHA256SUMS", url.replace("https://", "http://"), 696),
                    "ELFTrace/3.6.4"
                )
            }
            assertEquals("The download link is not https", error.message)
        }
        withServer(200, ByteArray(100_000) { 'a'.code.toByte() }) { url ->
            val error = assertThrows(UpdateDownloadException::class.java) {
                UpdateDownload.fetchChecksums(ReleaseAsset("SHA256SUMS", url, 696), "ELFTrace/3.6.4", openConnection = local)
            }
            assertEquals("SHA256SUMS is too large", error.message)
        }
    }

    @Test
    fun `the signer of a real APK is read and compared`() {
        val out = File(temp.root, "signed")
        val signed = ApkBuilder.build(
            listOf(fixture),
            PackageMember(fixture.path, "lib/arm64-v8a/libjni_sample.so"),
            ByteArray(1_000) { 1 },
            release,
            out
        ) {}.files.single()
        val signers = UpdateDownload.signers(signed).map { it.encoded }
        assertArrayEquals(release.certificate.encoded, signers.single())
        assertTrue(UpdateDownload.sameSigner(signers, listOf(other.certificate.encoded, release.certificate.encoded)))
        assertFalse(UpdateDownload.sameSigner(signers, listOf(other.certificate.encoded)))
        assertFalse(UpdateDownload.sameSigner(signers, emptyList()))

        val garbage = File(temp.root, "garbage.apk").apply { writeBytes(ByteArray(100) { 3 }) }
        assertEquals(
            "The download is not a valid APK",
            assertThrows(UpdateDownloadException::class.java) { UpdateDownload.signers(garbage) }.message
        )
    }

    @Test
    fun `the install verdict checks package, version and signer`() {
        val release = releaseWith(apkAsset())
        fun verdict(
            name: String? = "io.elftrace.app",
            versionName: String? = "4.0.0",
            code: Long = 4000,
            same: Boolean = true
        ) = AndroidUpdateSteps.verdict(name, versionName, code, release, "io.elftrace.app", 3604, { same })
        assertNull(verdict())
        assertEquals("The download is not ELFTrace", verdict(name = "com.example"))
        assertEquals("The download is version 4.0.1, not 4.0.0", verdict(versionName = "4.0.1"))
        assertEquals("The download is not newer than the installed version", verdict(code = 3604))
        assertTrue(verdict(same = false)!!.startsWith("The download is signed with another key"))
    }

    @Test
    fun `old downloads are cleared`() {
        val dir = UpdateDownload.directory(temp.root)
        File(dir, "ELFTrace_3.6.4.apk").apply { parentFile.mkdirs() }.writeText("x")
        UpdateDownload.clear(temp.root)
        assertFalse(dir.exists())
    }

    /** A local server; its URL says https for the link check, [local] connects over http. */
    private fun withServer(status: Int, body: ByteArray, block: (url: String) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/file") { exchange ->
            if (body.isEmpty()) {
                exchange.sendResponseHeaders(status, -1)
                exchange.close()
            } else {
                exchange.sendResponseHeaders(status, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
        }
        server.start()
        try {
            block("https://127.0.0.1:${server.address.port}/file")
        } finally {
            server.stop(0)
        }
    }
}
