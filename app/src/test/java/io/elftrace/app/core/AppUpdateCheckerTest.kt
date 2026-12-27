package io.elftrace.app.core

import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Parsing, version order and the HTTP exchange of the manual update check. */
class AppUpdateCheckerTest {
    private val releaseUrl = "https://github.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0"

    private fun releaseJson(
        tag: String = "v4.0.0",
        url: String = releaseUrl,
        name: String = "ELFTrace 4.0.0"
    ) = """
        {
          "tag_name": "$tag",
          "name": "$name",
          "html_url": "$url",
          "body": "## 4.0.0\n- A new thing.",
          "draft": false,
          "prerelease": false
        }
    """.trimIndent()

    @Test
    fun `reads the release fields the app shows`() {
        val release = AppUpdateChecker.parseLatestRelease(releaseJson())
        assertEquals("v4.0.0", release.tag)
        assertEquals("4.0.0", release.version)
        assertEquals("ELFTrace 4.0.0", release.name)
        assertEquals(releaseUrl, release.htmlUrl)
    }

    @Test
    fun `a missing release name falls back to the version`() {
        val release = AppUpdateChecker.parseLatestRelease(
            """{"tag_name":"v4.0.0","html_url":"$releaseUrl"}"""
        )
        assertEquals("ELFTrace 4.0.0", release.name)
    }

    @Test
    fun `bad releases are refused`() {
        val cases = listOf(
            "",
            "not json",
            "[]",
            """{"html_url":"$releaseUrl"}""",
            """{"tag_name":"v4.0.0"}""",
            """{"tag_name":"nightly","html_url":"$releaseUrl"}""",
            """{"tag_name":"v4.0.0","html_url":"http://example.com/release"}""",
            """{"tag_name":"v4.0.0","html_url":"https://example.com/FlyPhantomFly/elftrace/releases/tag/v4.0.0"}""",
            """{"tag_name":"vv4.0.0","html_url":"$releaseUrl"}""",
            """{"tag_name":"v 4.0.0","html_url":"$releaseUrl"}"""
        )
        for (json in cases) {
            assertThrows(json, UpdateCheckException::class.java) {
                AppUpdateChecker.parseLatestRelease(json)
            }
        }
    }

    @Test
    fun `versions compare by number and not by text`() {
        assertTrue(AppUpdateChecker.isNewerVersion("4.0.0", "3.6.4"))
        assertTrue(AppUpdateChecker.isNewerVersion("v3.10.0", "3.9.9"))
        assertTrue(AppUpdateChecker.isNewerVersion("4.0.0", "3.99.99"))
        assertFalse(AppUpdateChecker.isNewerVersion("3.6.4", "3.6.4"))
        assertFalse(AppUpdateChecker.isNewerVersion("3.6.3", "3.6.4"))
        assertFalse(AppUpdateChecker.isNewerVersion("4.0.0", "v4.0.0"))
        assertFalse(AppUpdateChecker.isNewerVersion("nightly", "3.6.4"))
        assertFalse(AppUpdateChecker.isNewerVersion("4.0.0", "dev"))
    }

    @Test
    fun `fetch sends the GitHub headers and reads the release`() {
        val seen = AtomicReference<Map<String, String>>()
        withServer(
            status = 200,
            body = releaseJson(),
            onRequest = { headers ->
                seen.set(
                    mapOf(
                        "Accept" to headers.getFirst("Accept"),
                        "User-Agent" to headers.getFirst("User-Agent"),
                        "X-GitHub-Api-Version" to headers.getFirst("X-GitHub-Api-Version")
                    ).mapValues { it.value.orEmpty() }
                )
            }
        ) { base ->
            val release = AppUpdateChecker.fetchLatestRelease("3.6.4", url = "$base/release")
            assertEquals("4.0.0", release.version)
            assertEquals("ELFTrace 4.0.0", release.name)
            assertEquals(
                mapOf(
                    "Accept" to "application/vnd.github+json",
                    "User-Agent" to "ELFTrace/3.6.4",
                    "X-GitHub-Api-Version" to "2022-11-28"
                ),
                seen.get()
            )
        }
    }

    @Test
    fun `HTTP failures become short messages`() {
        for ((status, message) in listOf(
            403 to "GitHub rate limit reached",
            429 to "GitHub rate limit reached",
            404 to "No release found on GitHub",
            500 to "GitHub returned HTTP 500"
        )) {
            withServer(status = status, body = "{}") { base ->
                val error = assertThrows(UpdateCheckException::class.java) {
                    AppUpdateChecker.fetchLatestRelease("3.6.4", url = "$base/release")
                }
                assertEquals(message, error.message)
                assertEquals(status, error.status)
            }
        }
    }

    @Test
    fun `an unreachable host is reported without an exception trace`() {
        val error = assertThrows(UpdateCheckException::class.java) {
            AppUpdateChecker.fetchLatestRelease("3.6.4", url = "http://127.0.0.1/release") {
                throw IOException("connection refused")
            }
        }
        assertEquals("Could not reach GitHub", error.message)
    }

    @Test
    fun `an oversized reply is refused while reading`() {
        val huge = "x".repeat(600 * 1024)
        withServer(status = 200, body = huge) { base ->
            val error = assertThrows(UpdateCheckException::class.java) {
                AppUpdateChecker.fetchLatestRelease("3.6.4", url = "$base/release")
            }
            assertEquals("GitHub returned a reply that was too large", error.message)
        }
    }

    @Test
    fun `a server reply that is not our release fails cleanly`() {
        withServer(status = 200, body = "not json") { base ->
            val error = assertThrows(UpdateCheckException::class.java) {
                AppUpdateChecker.fetchLatestRelease("3.6.4", url = "$base/release")
            }
            assertEquals("GitHub returned an unexpected reply", error.message)
        }
    }

    private val download = "https://github.com/FlyPhantomFly/elftrace/releases/download/v4.0.0"
    private val apkHash = "b431b8fe9a500a5d3ae7357137da33330e451d51746448b906a14c777952210a"

    private fun assetsJson(vararg assets: String) = """
        {"tag_name":"v4.0.0","html_url":"$releaseUrl","assets":[${assets.joinToString(",")}]}
    """.trimIndent()

    private fun asset(
        name: String,
        url: String = "$download/$name",
        size: Long = 16109462,
        digest: String? = null
    ) = """{"name":"$name","browser_download_url":"$url","size":$size""" +
        (digest?.let { ""","digest":"$it"""" } ?: "") + "}"

    @Test
    fun `the APK and SHA256SUMS of the release are found with GitHub's digest`() {
        val release = AppUpdateChecker.parseLatestRelease(
            assetsJson(
                asset("device_smoke_4.0.0.json", size = 2198),
                asset("ELFTrace_4.0.0.apk", digest = "sha256:$apkHash"),
                asset("SHA256SUMS", size = 696)
            )
        )
        assertEquals(
            ReleaseAsset("ELFTrace_4.0.0.apk", "$download/ELFTrace_4.0.0.apk", 16109462, apkHash),
            release.apk
        )
        assertEquals(ReleaseAsset("SHA256SUMS", "$download/SHA256SUMS", 696, null), release.checksums)
        assertTrue(release.installable)
    }

    @Test
    fun `assets from elsewhere or for another version are not offered for install`() {
        val cases = listOf(
            asset("ELFTrace_4.0.0.apk", url = "https://example.com/ELFTrace_4.0.0.apk"),
            asset("ELFTrace_4.0.0.apk", url = "http://github.com/FlyPhantomFly/elftrace/releases/download/v4.0.0/ELFTrace_4.0.0.apk"),
            asset("ELFTrace_4.0.0.apk", url = "https://github.com/FlyPhantomFly/elftrace/releases/download/v3.6.4/ELFTrace_4.0.0.apk"),
            asset("ELFTrace_3.6.4.apk"),
            asset("ELFTrace_4.0.0.apk", size = 0),
            """{"name":"ELFTrace_4.0.0.apk"}"""
        )
        for (apk in cases) {
            val release = AppUpdateChecker.parseLatestRelease(assetsJson(apk, asset("SHA256SUMS", size = 696)))
            assertEquals(apk, null, release.apk)
            assertFalse(apk, release.installable)
        }
        val noSums = AppUpdateChecker.parseLatestRelease(assetsJson(asset("ELFTrace_4.0.0.apk")))
        assertFalse(noSums.installable)
        // A digest that is not SHA-256 is dropped, not trusted.
        val oddDigest = AppUpdateChecker.parseLatestRelease(
            assetsJson(asset("ELFTrace_4.0.0.apk", digest = "md5:abc"))
        )
        assertEquals(null, oddDigest.apk?.sha256)
    }

    @Test
    fun `a conditional request sends the ETag and reads 304 as unchanged`() {
        val sent = AtomicReference<String?>()
        withServer(status = 304, body = "", onRequest = { sent.set(it.getFirst("If-None-Match")) }) { base ->
            val result = AppUpdateChecker.fetchLatestReleaseIfChanged("3.6.4", "\"abc\"", url = "$base/release")
            assertEquals(LatestRelease.NotModified, result)
            assertEquals("\"abc\"", sent.get())
        }
        withServer(status = 200, body = releaseJson(), headers = mapOf("ETag" to "\"def\"")) { base ->
            val result = AppUpdateChecker.fetchLatestReleaseIfChanged("3.6.4", null, url = "$base/release")
            result as LatestRelease.Fresh
            assertEquals("4.0.0", result.release.version)
            assertEquals("\"def\"", result.etag)
        }
        // Without an ETag a 304 is not a valid answer.
        withServer(status = 304, body = "") { base ->
            assertThrows(UpdateCheckException::class.java) {
                AppUpdateChecker.fetchLatestRelease("3.6.4", url = "$base/release")
            }
        }
    }

    private fun withServer(
        status: Int,
        body: String,
        onRequest: (com.sun.net.httpserver.Headers) -> Unit = {},
        headers: Map<String, String> = emptyMap(),
        block: (baseUrl: String) -> Unit
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/release") { exchange ->
            onRequest(exchange.requestHeaders)
            headers.forEach { (name, value) -> exchange.responseHeaders.add(name, value) }
            val bytes = body.toByteArray(Charsets.UTF_8)
            if (bytes.isEmpty()) {
                exchange.sendResponseHeaders(status, -1)
                exchange.close()
                return@createContext
            }
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }
        server.start()
        try {
            block("http://127.0.0.1:${server.address.port}")
        } finally {
            server.stop(0)
        }
    }
}
