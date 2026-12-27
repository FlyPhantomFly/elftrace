package io.elftrace.app.core

import android.content.Context
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** How the server's token is kept on disk. */
@RunWith(RobolectricTestRunner::class)
class McpTokenStoreTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val saved get() = context.getSharedPreferences("mcp_server", Context.MODE_PRIVATE)
    private val original = McpServer.tokenKey

    private fun newKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Before
    fun aKeyStandsInForTheKeystore() {
        val key = newKey()
        McpServer.tokenKey = { key }
    }

    @After
    fun back() {
        McpServer.tokenKey = original
    }

    @Test
    fun `the token is stored encrypted and reads back`() {
        val token = McpServer.token(context)
        assertEquals(48, token.length)
        assertNotEquals(token, saved.getString("token", null))
        assertTrue(saved.getString("token_iv", "").orEmpty().isNotEmpty())
        assertEquals(token, McpServer.token(context))
    }

    @Test
    fun `a token stored in the clear is kept and encrypted`() {
        saved.edit().putString("token", "0123456789abcdef").commit()
        assertEquals("0123456789abcdef", McpServer.token(context))
        assertNotEquals("0123456789abcdef", saved.getString("token", null))
        assertEquals("0123456789abcdef", McpServer.token(context))
    }

    @Test
    fun `a token that cannot be decrypted is replaced`() {
        val first = McpServer.token(context)
        val key = newKey()
        McpServer.tokenKey = { key }
        val second = McpServer.token(context)
        assertNotEquals(first, second)
        assertEquals(second, McpServer.token(context))
    }

    @Test
    fun `without a working key the server still has a token`() {
        McpServer.tokenKey = { error("no keystore") }
        val token = McpServer.token(context)
        assertEquals(token, saved.getString("token", null))
        assertNull(saved.getString("token_iv", null))
        assertEquals(token, McpServer.token(context))
    }

    @Test
    fun `a new token replaces the old one`() {
        val first = McpServer.token(context)
        val second = McpServer.regenerateToken(context)
        assertNotEquals(first, second)
        assertEquals(second, McpServer.token(context))
    }
}
