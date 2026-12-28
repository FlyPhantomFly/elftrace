package io.elftrace.app.core

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PluginBundleTest {
    private val first = """{
        "id": "a",
        "name": "A",

        "script": "fn run() {\n\n}"
    }"""
    private val second = """{"id":"b","name":"B"}"""

    private fun ids(text: String) = PluginBundle.split(text).map {
        JsonParser.parseString(it).asJsonObject["id"].asString
    }

    @Test
    fun `what Share copies, Import reads back`() {
        val shared = PluginBundle.join(listOf(first, second))
        assertEquals(listOf("a", "b"), ids(shared))
        val script = JsonParser.parseString(PluginBundle.split(shared).first()).asJsonObject["script"].asString
        assertEquals("fn run() {\n\n}", script)
    }

    @Test
    fun `one object or several after each other are read too`() {
        assertEquals(listOf("a"), ids(first))
        assertEquals(listOf("a", "b"), ids("$first\n$second"))
        assertEquals(listOf("a", "b"), ids("$first\n\n$second"))
    }

    @Test
    fun `text that is not a plugin gives nothing`() {
        assertTrue(PluginBundle.split("").isEmpty())
        assertTrue(PluginBundle.split("see {this} later").isEmpty())
        assertTrue(PluginBundle.split("[1, 2]").isEmpty())
    }

    @Test
    fun `reading stops at a broken part and keeps what came before`() {
        assertEquals(listOf("b"), ids("$second\n{\"id\": "))
    }
}
