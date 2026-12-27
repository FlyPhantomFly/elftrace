package io.elftrace.app.viewmodel

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SignatureFilesTest {
    private val json = """{"library":"zlib","signatures":[]}"""

    private fun gzip(text: String) = ByteArrayOutputStream().also { bytes ->
        GZIPOutputStream(bytes).use { it.write(text.toByteArray()) }
    }.toByteArray()

    @Test
    fun `plain and packed files read the same`() {
        val plain = readSignatures("zlib.sig.json", json.byteInputStream())
        val packed = readSignatures("zlib.sigz", gzip(json).inputStream())
        assertEquals(PickedSignatures("zlib", json), plain)
        assertEquals(plain, packed)
    }

    @Test
    fun `a file over the limit is refused, packed or not`() {
        val long = "x".repeat(100)
        assertThrows(IOException::class.java) { readSignatures("a.json", long.byteInputStream(), limit = 99) }
        assertThrows(IOException::class.java) { readSignatures("a.sigz", gzip(long).inputStream(), limit = 99) }
        assertEquals(long, readSignatures("a.json", long.byteInputStream(), limit = 100).text)
    }

    @Test
    fun `an empty name keeps the file name`() {
        assertEquals(".sig", readSignatures(".sig", "{}".byteInputStream()).name)
    }
}
