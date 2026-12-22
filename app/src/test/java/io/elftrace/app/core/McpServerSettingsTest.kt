package io.elftrace.app.core

import android.content.Context
import io.elftrace.app.ui.components.LICENSES_ASSET
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Who can reach the server under each combination of saved settings. */
@RunWith(RobolectricTestRunner::class)
class McpServerSettingsTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    @Test
    fun `a new install asks for the token and stays on loopback`() {
        assertTrue(McpServer.tokenRequired(context))
        assertTrue(McpServer.activeToken(context).length >= 32)
        assertFalse(McpServer.lanEnabled(context))
        assertEquals("127.0.0.1", McpServer.bindHost(context))
    }

    @Test
    fun `an install that had turned the token on keeps its LAN access`() {
        McpServer.setTokenRequired(context, true)
        assertEquals("0.0.0.0", McpServer.bindHost(context))
        McpServer.setLanEnabled(context, false)
        assertEquals("127.0.0.1", McpServer.bindHost(context))
    }

    @Test
    fun `the LAN is never open without the token`() {
        McpServer.setLanEnabled(context, true)
        assertEquals("0.0.0.0", McpServer.bindHost(context))
        McpServer.setTokenRequired(context, false)
        assertEquals("127.0.0.1", McpServer.bindHost(context))
        assertEquals("", McpServer.activeToken(context))
    }

    @Test
    fun `the licenses of the packed components ship with the app`() {
        val text = context.assets.open(LICENSES_ASSET).bufferedReader().use { it.readText() }
        for (part in listOf("Ghidra decompiler", "unicorn-engine", "GNU GENERAL PUBLIC LICENSE")) {
            assertTrue(part, text.contains(part))
        }
    }
}
