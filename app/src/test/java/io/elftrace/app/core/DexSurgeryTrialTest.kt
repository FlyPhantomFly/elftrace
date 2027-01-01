package io.elftrace.app.core

import com.v7878.dex.DexIO
import com.v7878.dex.DexVersion
import com.v7878.dex.WriteOptions
import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/** Trial of the Java DEX library the surgery builds on. */
class DexSurgeryTrialTest {
    @Test
    fun roundTripsAFixture() {
        val fixture = File("../elftrace-core/tests/fixtures/dexpatch/gate.dex")
        val bytes = fixture.readBytes()
        val version = DexVersion.forMagic(
            bytes.copyOfRange(0, 8).let { b ->
                var m = 0L
                for (i in b.indices) m = m or ((b[i].toLong() and 0xff) shl (8 * i))
                m
            }
        )
        val api = maxOf(version.minApi, 34)
        val ro = com.v7878.dex.ReadOptions.defaultOptions()
            .withTargetApi(api)
            .withTargetForArt(true)
            .withOdexInstructions(true)
        val dex = com.v7878.dex.immutable.Dex.raw(DexIO.readCache(ro, bytes, 0, 0, 0).classes)
        val options = WriteOptions.defaultOptions()
            .withDexVersion(version)
            .withTargetApi(api)
            .withTargetForArt(true)
        val out = DexIO.write(options, dex)
        assertTrue(out.size > 100)
        val again = DexIO.readCache(ro, out, 0, 0, 0)
        assertTrue(again.classes.isNotEmpty())
    }
}
