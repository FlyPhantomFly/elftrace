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

    private fun withServer(
        status: Int,
        body: String,
        onRequest: (com.sun.net.httpserver.Headers) -> Unit = {},
        block: (baseUrl: String) -> Unit
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/release") { exchange ->
            onRequest(exchange.requestHeaders)
            val bytes = body.toByteArray(Charsets.UTF_8)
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
