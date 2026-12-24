package io.elftrace.app.core

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/** What Android's backup leaves out. Over 25 MB it drops the whole backup, notes included. */
class BackupRulesTest {

    private fun excluded(file: String, section: String): Set<String> {
        val root = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File("src/main/res/xml/$file")).documentElement
        val part = if (root.tagName == section) root else root.getElementsByTagName(section).item(0) as Element
        val rules = part.getElementsByTagName("exclude")
        return (0 until rules.length).map { rules.item(it) as Element }
            .map { "${it.getAttribute("domain")}/${it.getAttribute("path")}" }
            .toSet()
    }

    private val cloud = excluded("data_extraction_rules.xml", "cloud-backup")

    @Test
    fun `large files stay out of the cloud backup and the user's work does not`() {
        assertEquals(
            setOf(
                "sharedpref/mcp_server.xml",
                "file/il2cpp",
                "file/pinned",
                "file/signatures",
                "file/sleigh"
            ),
            cloud
        )
    }

    @Test
    fun `older Android versions follow the same rules`() {
        assertEquals(cloud, excluded("backup_rules.xml", "full-backup-content"))
    }

    @Test
    fun `a transfer to a new phone leaves out only the access token`() {
        assertEquals(setOf("sharedpref/mcp_server.xml"), excluded("data_extraction_rules.xml", "device-transfer"))
    }

    @Test
    fun `the excluded folders are the ones the app writes to`() {
        val code = File("src/main/java").walk().filter { it.extension == "kt" }.joinToString("") { it.readText() }
        cloud.filter { it.startsWith("file/") }.map { it.removePrefix("file/") }.forEach { folder ->
            assertTrue(folder, code.contains("filesDir, \"$folder\")"))
        }
    }
}
