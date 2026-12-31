package io.elftrace.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Links shown in Settings stay on the installed version and point at this repository. */
class AppLinksTest {
    @Test
    fun `docs and changelog are pinned to the installed release tag`() {
        assertEquals(
            "https://github.com/FlyPhantomFly/elftrace/blob/v3.6.4/docs/README.md",
            AppLinks.documentation("3.6.4")
        )
        assertEquals(
            "https://github.com/FlyPhantomFly/elftrace/blob/v3.6.4/CHANGELOG.md",
            AppLinks.changelog("3.6.4")
        )
        assertEquals("https://github.com/FlyPhantomFly/elftrace", AppLinks.REPOSITORY)
        assertEquals("https://github.com/FlyPhantomFly/elftrace/issues", AppLinks.ISSUES)
    }

    @Test
    fun `help opens the installed release's page about what is open`() {
        assertEquals(AppLinks.documentation("3.6.4"), AppLinks.guide("3.6.4", GuideTopic.Contents))
        GuideTopic.entries.forEach { topic ->
            assertEquals(
                "https://github.com/FlyPhantomFly/elftrace/blob/v3.6.4/docs/${topic.page}",
                AppLinks.guide("3.6.4", topic)
            )
            assertTrue("${topic.page} is in docs/", java.io.File("../docs/${topic.page}").isFile)
        }
    }

    @Test
    fun `an already prefixed version does not get a second v`() {
        assertEquals("v3.6.4", AppLinks.tag("v3.6.4"))
        assertEquals("v3.6.4", AppLinks.tag(" 3.6.4 "))
        assertTrue(AppLinks.documentation("3.6.4").contains("/blob/v3.6.4/"))
        assertFalse(AppLinks.documentation("3.6.4").contains("/blob/vv"))
    }

    @Test
    fun `release tags map to versions only when they are x y z`() {
        assertEquals("3.6.4", AppUpdateChecker.versionOfTag("v3.6.4"))
        assertEquals("3.6.4", AppUpdateChecker.versionOfTag("3.6.4"))
        assertNull(AppUpdateChecker.versionOfTag("v3.6.4-rc1"))
        assertNull(AppUpdateChecker.versionOfTag("latest"))
        assertNull(AppUpdateChecker.versionOfTag("vv3.6.4"))
        assertNull(AppUpdateChecker.versionOfTag("v 3.6.4"))
        assertNull(AppUpdateChecker.versionOfTag("v3.99999999999999999999.0"))
    }

    @Test
    fun `only https addresses with a host are opened`() {
        assertTrue(AppLinks.isHttps("https://github.com/FlyPhantomFly/elftrace/releases/tag/v3.6.4"))
        assertFalse(AppLinks.isHttps("http://github.com/FlyPhantomFly/elftrace"))
        assertFalse(AppLinks.isHttps("file:///etc/passwd"))
        assertFalse(AppLinks.isHttps("intent://scan/#Intent;scheme=zxing;end"))
        assertFalse(AppLinks.isHttps("https://"))
        assertFalse(AppLinks.isHttps("not a url"))
    }
}
