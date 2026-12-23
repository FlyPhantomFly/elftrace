package io.elftrace.app.core

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class PluginShelfTest {
    @get:Rule val temp = TemporaryFolder()

    @Test
    fun `plugins outlive the object that saved them, whatever their id is`() {
        val folder = File(temp.root, "plugins")
        assertEquals(emptyList<String>(), PluginShelf(folder).all())
        PluginShelf(folder).save("../../evil", "{1}")
        PluginShelf(folder).save("b", "{2}")
        PluginShelf(folder).save("b", "{3}")
        assertEquals(setOf("{1}", "{3}"), PluginShelf(folder).all().toSet())
        assertEquals("only the folder itself", listOf("plugins"), temp.root.list()?.toList())
        PluginShelf(folder).remove("b")
        assertEquals(listOf("{1}"), PluginShelf(folder).all())
    }
}
