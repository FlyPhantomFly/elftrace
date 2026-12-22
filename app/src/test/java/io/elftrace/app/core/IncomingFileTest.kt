package io.elftrace.app.core

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.core.content.FileProvider
import io.elftrace.app.MainActivity
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.io.ByteArrayInputStream
import java.io.File

/**
 * Pins how files handed over from another app are classified, how intent
 * streams are read back out of VIEW/SEND intents, and that the manifest really
 * claims .so/.apk/.hbc while the FileProvider can serve a cached copy.
 */
@RunWith(RobolectricTestRunner::class)
class IncomingFileTest {

    private val context: Context = RuntimeEnvironment.getApplication()

    private val elfMagic = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    private val zipMagic = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val hermesMagic = byteArrayOf(
        0xC6.toByte(), 0x1F, 0xBC.toByte(), 0x03,
        0xC1.toByte(), 0x03, 0x19, 0x1F
    )

    @Test
    fun `classify routes ELF, ZIP, Hermes names and Hermes magic`() {
        assertEquals(InputCache.Kind.ELF, InputCache.classify("libfoo.so", elfMagic))
        assertEquals(InputCache.Kind.ZIP, InputCache.classify("base.apk", zipMagic))
        assertEquals(InputCache.Kind.HERMES, InputCache.classify("index.android.bundle", byteArrayOf()))
        assertEquals(InputCache.Kind.HERMES, InputCache.classify("app.HBC", byteArrayOf()))
        assertEquals(InputCache.Kind.HERMES, InputCache.classify("download.bin", hermesMagic))
        // A bundle name wins over the bytes; an unrelated file stays OTHER so
        // the ELF loader reports the unsupported format.
        assertEquals(InputCache.Kind.HERMES, InputCache.classify("x.hbc", elfMagic))
        assertEquals(InputCache.Kind.OTHER, InputCache.classify("download.bin", byteArrayOf(1, 2, 3, 4)))
        assertEquals(InputCache.Kind.OTHER, InputCache.classify("download.bin", byteArrayOf()))
        // A truncated Hermes header is not a Hermes header.
        assertEquals(InputCache.Kind.OTHER, InputCache.classify("download.bin", hermesMagic.copyOf(7)))
    }

    @Test
    fun `display names keep only the last path component`() {
        assertEquals("x", InputCache.sanitizeDisplayName("../databases/x"))
        assertEquals("libfoo.so", InputCache.sanitizeDisplayName("a\\b\\libfoo.so"))
        assertEquals("libfoo.so", InputCache.sanitizeDisplayName("  libfoo.so  "))
        assertNull(InputCache.sanitizeDisplayName(null))
        assertNull(InputCache.sanitizeDisplayName("   "))
        assertNull(InputCache.sanitizeDisplayName("dir/"))
    }

    @Test
    fun `incomingFromIntent reads VIEW data and SEND stream or clip`() {
        val uri = Uri.parse("content://com.example.provider/doc/1")
        val view = Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/x-sharedlib")
        val fromView = InputCache.incomingFromIntent(view)
        assertNotNull(fromView)
        assertEquals(uri, fromView!!.uri)
        assertEquals("target.so", fromView.fallbackName)

        val apk = Uri.parse("content://com.example.provider/doc/2")
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_STREAM, apk)
        }
        val fromSend = InputCache.incomingFromIntent(send)
        assertNotNull(fromSend)
        assertEquals(apk, fromSend!!.uri)
        assertEquals("target.apk", fromSend.fallbackName)

        // Some senders only fill ClipData; the first item is the stream.
        val clipped = Uri.parse("content://com.example.provider/doc/3")
        val sendClip = Intent(Intent.ACTION_SEND).apply {
            type = "application/octet-stream"
            clipData = ClipData.newRawUri("bundle", clipped)
        }
        val fromClip = InputCache.incomingFromIntent(sendClip)
        assertNotNull(fromClip)
        assertEquals(clipped, fromClip!!.uri)
        assertEquals("target.bin", fromClip.fallbackName)

        // Another app must not make this one read its own private files.
        val own = Uri.fromFile(File(context.filesDir, "secret"))
        assertNull(InputCache.incomingFromIntent(Intent(Intent.ACTION_VIEW, own)))
        assertNull(
            InputCache.incomingFromIntent(
                Intent(Intent.ACTION_SEND).setType("*/*").putExtra(Intent.EXTRA_STREAM, own)
            )
        )

        assertNull(InputCache.incomingFromIntent(null))
        assertNull(InputCache.incomingFromIntent(Intent(Intent.ACTION_MAIN)))
        assertNull(InputCache.incomingFromIntent(Intent(Intent.ACTION_SEND).setType("*/*")))
    }

    @Test
    fun `store copies bytes and deduplicates identical content`() {
        val bytes = "hello-elf".toByteArray()
        val first = InputCache.store(context, ByteArrayInputStream(bytes), "../evil/libfoo.so")
        val second = InputCache.store(context, ByteArrayInputStream(bytes), "libfoo.so")
        assertEquals(first.absolutePath, second.absolutePath)
        assertEquals("so", first.extension)
        assertArrayEquals(bytes, first.readBytes())
        // A file:// URI without provider metadata falls back to its path name.
        assertEquals(first.name, InputCache.displayName(context, Uri.fromFile(first)))
    }

    @Test
    fun `view and send intents resolve to MainActivity for so apk and hbc`() {
        for (mime in listOf(
            "application/vnd.android.package-archive",
            "application/x-sharedlib",
            "application/octet-stream"
        )) {
            assertTrue("VIEW $mime", resolvesView(mime))
            assertTrue("SEND $mime", resolvesSend(mime))
        }
        // The app must not claim every file type or non-content VIEW.
        assertFalse(resolvesView("image/png"))
        assertFalse(resolvesSend("text/plain"))
        assertFalse(resolvesHttpView("application/vnd.android.package-archive"))
    }

    @Test
    fun `file provider serves cached inputs only`() {
        val dir = File(context.cacheDir, "inputs").apply { mkdirs() }
        val file = File(dir, "sample.hbc").apply { writeBytes(byteArrayOf(1, 2, 3, 4)) }
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
        assertEquals("content", uri.scheme)
        assertEquals("${context.packageName}.files", uri.authority)
        val read = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), read)

        val outside = File(context.filesDir, "outside.so").apply { writeBytes(byteArrayOf(9)) }
        val refused = runCatching {
            FileProvider.getUriForFile(context, "${context.packageName}.files", outside)
        }
        assertTrue("filesDir is outside the cache-path root", refused.isFailure)
    }

    private fun resolvesView(mime: String): Boolean {
        val uri = Uri.parse("content://com.example.provider/document/1")
        val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
        return resolves(intent)
    }

    private fun resolvesHttpView(mime: String): Boolean {
        val uri = Uri.parse("https://example.com/lib.so")
        val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, mime)
        return resolves(intent)
    }

    private fun resolvesSend(mime: String): Boolean {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, Uri.parse("content://com.example.provider/document/2"))
        }
        return resolves(intent)
    }

    private fun resolves(intent: Intent): Boolean =
        context.packageManager
            .queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
            .any { it.activityInfo?.name == MainActivity::class.java.name }
}
