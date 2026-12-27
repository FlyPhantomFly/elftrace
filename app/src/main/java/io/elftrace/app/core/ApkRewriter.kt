package io.elftrace.app.core

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * Copies an APK with one member replaced. Every other member keeps its
 * compressed bytes, so nothing the app checks about its own files changes by
 * accident. The old signature is left out: it no longer holds, and the result
 * has to be signed and aligned before Android takes it.
 */
object ApkRewriter {
    private const val LOCAL = 0x04034b50
    private const val CENTRAL = 0x02014b50
    private const val END = 0x06054b50
    private const val STORED = 0
    private const val DEFLATED = 8
    private const val UTF8 = 0x800
    private const val MAX_SIZE = 0xFFFFFFFEL

    private class Member(
        val name: ByteArray,
        val flags: Int,
        val method: Int,
        val time: Int,
        val crc: Int,
        val packed: Long,
        val size: Long,
        val offset: Long
    )

    /** Throws an [IOException] with a sentence for the user. [check] may throw to stop. */
    fun replace(source: File, member: String, bytes: ByteArray, out: File, check: () -> Unit = {}) =
        replace(source, mapOf(member to bytes), out, check)

    /**
     * [changes] maps member names to their new bytes; every one must be in
     * [source]. [additions] maps new member names (not yet in [source]) to their
     * bytes, written deflated beside them.
     */
    fun replace(
        source: File, changes: Map<String, ByteArray>, out: File, check: () -> Unit = {},
        additions: Map<String, ByteArray> = emptyMap()
    ) {
        RandomAccessFile(source, "r").use { input ->
            val members = members(input)
            changes.keys.firstOrNull { name -> members.none { String(it.name) == name } }
                ?.let { throw IOException("$it is not in ${source.name}") }
            additions.keys.firstOrNull { name -> members.any { String(it.name) == name } }
                ?.let { throw IOException("$it is already in ${source.name}") }
            additions.keys.firstOrNull { name ->
                name.isBlank() || name.startsWith("/") || name.split('/').contains("..") || isSignature(name)
            }?.let { throw IOException("Cannot add '$it' to ${source.name}") }
            RandomAccessFile(out, "rw").use { output ->
                output.setLength(0)
                val written = members.filterNot { isSignature(String(it.name)) }.map { old ->
                    check()
                    val replacement = changes[String(old.name)]
                    if (replacement != null) put(output, old, replacement) else copy(input, output, old)
                } + additions.map { (name, bytes) ->
                    check()
                    putNew(output, name.toByteArray(Charsets.UTF_8), bytes)
                }
                val start = output.filePointer
                written.forEach { output.write(central(it)) }
                val size = output.filePointer - start
                if (start > MAX_SIZE) throw IOException("The package would be larger than 4 GB")
                output.write(
                    record(22) {
                        putInt(END).putInt(0)
                        putShort(written.size.toShort()).putShort(written.size.toShort())
                        putInt(size.toInt()).putInt(start.toInt()).putShort(0)
                    }
                )
            }
        }
    }

    /** A JAR signature or a source stamp; the rest of `META-INF` belongs to the app. */
    internal fun isSignature(name: String): Boolean {
        if (name == "stamp-cert-sha256") return true
        val file = name.uppercase().takeIf { it.startsWith("META-INF/") }?.substring(9) ?: return false
        return '/' !in file &&
            (file == "MANIFEST.MF" || file.startsWith("SIG-") || listOf(".SF", ".RSA", ".DSA", ".EC").any(file::endsWith))
    }

    private fun members(input: RandomAccessFile): List<Member> {
        val tail = ByteArray(minOf(input.length(), 22L + 0xFFFF).toInt())
        input.seek(input.length() - tail.size)
        input.readFully(tail)
        val end = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        val at = (tail.size - 22 downTo 0).firstOrNull {
            end.getInt(it) == END && it + 22 + u16(end, it + 20) <= tail.size
        } ?: throw IOException("This is not a readable APK")
        val count = u16(end, at + 10)
        val size = u32(end, at + 12)
        val start = u32(end, at + 16)
        if (count == 0xFFFF || start > MAX_SIZE) throw IOException("APKs in the ZIP64 format cannot be rebuilt")
        if (start + size > input.length()) throw IOException("The APK is damaged")
        val directory = ByteArray(size.toInt())
        input.seek(start)
        input.readFully(directory)
        val table = ByteBuffer.wrap(directory).order(ByteOrder.LITTLE_ENDIAN)
        var next = 0
        return List(count) {
            if (next + 46 > table.capacity() || table.getInt(next) != CENTRAL) throw IOException("The APK is damaged")
            val name = u16(table, next + 28)
            val length = 46 + name + u16(table, next + 30) + u16(table, next + 32)
            if (next + length > table.capacity()) throw IOException("The APK is damaged")
            Member(
                name = directory.copyOfRange(next + 46, next + 46 + name),
                flags = u16(table, next + 8) and UTF8,
                method = u16(table, next + 10),
                time = table.getInt(next + 12),
                crc = table.getInt(next + 16),
                packed = u32(table, next + 20),
                size = u32(table, next + 24),
                offset = u32(table, next + 42)
            ).also {
                if (it.method != STORED && it.method != DEFLATED) {
                    throw IOException("${String(it.name)} is packed in a way this app cannot copy")
                }
                next += length
            }
        }
    }

    private fun copy(input: RandomAccessFile, output: RandomAccessFile, member: Member): Member {
        val header = ByteArray(30)
        if (member.offset + 30 > input.length()) throw IOException("The APK is damaged")
        input.seek(member.offset)
        input.readFully(header)
        val local = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val start = member.offset + 30 + u16(local, 26) + u16(local, 28)
        if (local.getInt(0) != LOCAL || start + member.packed > input.length()) throw IOException("The APK is damaged")
        val copied = begin(output, member)
        input.seek(start)
        val buffer = ByteArray(1 shl 16)
        var left = member.packed
        while (left > 0) {
            val read = input.read(buffer, 0, minOf(left, buffer.size.toLong()).toInt())
            if (read < 0) throw IOException("The APK is damaged")
            output.write(buffer, 0, read)
            left -= read
        }
        return copied
    }

    private fun put(output: RandomAccessFile, old: Member, bytes: ByteArray): Member {
        val packed = if (old.method == STORED) bytes else deflate(bytes)
        val crc = CRC32().apply { update(bytes) }.value.toInt()
        val member = Member(old.name, old.flags, old.method, old.time, crc, packed.size.toLong(), bytes.size.toLong(), 0)
        return begin(output, member).also { output.write(packed) }
    }

    /** A new member, deflated, dated 1980-01-01 like a reproducible build. */
    private fun putNew(output: RandomAccessFile, name: ByteArray, bytes: ByteArray): Member {
        val packed = deflate(bytes)
        val crc = CRC32().apply { update(bytes) }.value.toInt()
        val member = Member(name, UTF8, DEFLATED, 0x00210000, crc, packed.size.toLong(), bytes.size.toLong(), 0)
        return begin(output, member).also { output.write(packed) }
    }

    /** Writes the local header; the sizes are known, so no descriptor follows the data. */
    private fun begin(output: RandomAccessFile, member: Member): Member {
        val offset = output.filePointer
        output.write(
            record(30 + member.name.size) {
                putInt(LOCAL).putShort(20)
                describe(member).putShort(0)
                put(member.name)
            }
        )
        return member.run { Member(name, flags, method, time, crc, packed, size, offset) }
    }

    private fun central(member: Member) = record(46 + member.name.size) {
        putInt(CENTRAL).putShort(20).putShort(20)
        describe(member)
        // No extra field, comment, disk number or attributes.
        position(42)
        putInt(member.offset.toInt())
        put(member.name)
    }

    /** The fields both headers share, up to the length of the name. */
    private fun ByteBuffer.describe(member: Member): ByteBuffer =
        putShort(member.flags.toShort()).putShort(member.method.toShort()).putInt(member.time)
            .putInt(member.crc).putInt(member.packed.toInt()).putInt(member.size.toInt())
            .putShort(member.name.size.toShort())

    private fun record(size: Int, fill: ByteBuffer.() -> Unit): ByteArray =
        ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN).apply(fill).array()

    private fun deflate(bytes: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        try {
            deflater.setInput(bytes)
            deflater.finish()
            val out = java.io.ByteArrayOutputStream(bytes.size / 2 + 64)
            val buffer = ByteArray(1 shl 16)
            while (!deflater.finished()) out.write(buffer, 0, deflater.deflate(buffer))
            return out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    private fun u16(from: ByteBuffer, at: Int) = from.getShort(at).toInt() and 0xFFFF
    private fun u32(from: ByteBuffer, at: Int) = from.getInt(at).toLong() and 0xFFFFFFFFL
}
