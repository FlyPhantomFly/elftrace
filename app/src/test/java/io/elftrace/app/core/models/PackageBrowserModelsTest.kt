package io.elftrace.app.core.models

import com.google.gson.Gson
import io.elftrace.app.viewmodel.linkedLibraryName
import io.elftrace.app.viewmodel.nativeImplementation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageBrowserModelsTest {
    private fun part(file: String, signer: String = "aa", verified: Boolean = true) = PackageSummary(
        path = "/data/app/x/$file",
        packageName = "com.example",
        signing = PackageSigning(
            schemes = listOf("v2"), signerSha256 = signer, verified = verified,
            verdict = if (verified) "verified" else "unverified",
            verificationError = if (verified) null else "digest differs",
            lineage = listOf(LineageSigner("00"), LineageSigner(signer))
        ),
        libraries = listOf(PackageLibrary("lib/arm64-v8a/lib$file.so", "arm64-v8a", 10)),
        dex = listOf(PackageDex("classes.dex", 5)),
        anomalies = listOf("odd")
    )

    @Test
    fun oneApkKeepsItsNames() {
        val merged = mergePackageSummaries(listOf(part("base.apk")))
        assertEquals("classes.dex", merged.dex.single().name)
        assertEquals(listOf("odd"), merged.anomalies)
        assertEquals("/data/app/x/base.apk", merged.libraries.single().apkPath)
        assertEquals(2, merged.signing.lineage.size)
    }

    @Test
    fun splitsAddTheirPartsAndKeepTheBasesIdentity() {
        val merged = mergePackageSummaries(listOf(part("base.apk"), part("split_config.apk")))
        assertTrue(merged.signing.verified)
        assertEquals(listOf("base.apk", "split_config.apk"), merged.splits)
        assertEquals("split_config.apk!/classes.dex", merged.dex[1].name)
        assertEquals("split_config.apk: odd", merged.anomalies[1])
        assertEquals("/data/app/x/split_config.apk", merged.libraries[1].apkPath)
    }

    @Test
    fun aSplitThatDoesNotVerifySpoilsTheVerdict() {
        val tampered = mergePackageSummaries(listOf(part("base.apk"), part("s.apk", verified = false)))
        assertFalse(tampered.signing.verified)
        assertEquals("s.apk: digest differs", tampered.signing.verificationError)
        assertTrue(tampered.signing.lineage.isEmpty())
        val foreign = mergePackageSummaries(listOf(part("base.apk"), part("s.apk", signer = "bb")))
        assertEquals("unverified", foreign.signing.verdict)
        assertTrue(foreign.signing.verificationError!!.contains("different certificate"))
    }

    @Test
    fun aSignatureThatCannotBeCheckedIsNotCalledWrong() {
        fun PackageSummary.unchecked() =
            copy(signing = signing.copy(verified = false, verdict = "unsupported"))
        val base = part("base.apk")
        val unchecked = part("s.apk").unchecked()
        assertEquals("unsupported", mergePackageSummaries(listOf(base, unchecked)).signing.verdict)
        val wrong = part("t.apk", verified = false)
        for (parts in listOf(listOf(base.unchecked(), wrong), listOf(base, unchecked, wrong))) {
            assertEquals("unverified", mergePackageSummaries(parts).signing.verdict)
        }
    }

    @Test
    fun theEnginesNamesAreRead() {
        val summary = Gson().fromJson(
            """{"package":"a.b","version_code":7,"min_sdk":24,"signing":{"signer_sha256":"cc",
               "verified":true,"lineage":[{"sha256":"dd","capabilities":["auth"]}]},
               "dex":[{"name":"classes.dex","checksum_ok":false}],"hermes_files":["assets/x.bundle"]}""",
            PackageSummary::class.java
        )
        assertEquals("a.b", summary.packageName)
        assertEquals(7L, summary.versionCode)
        assertEquals("dd", summary.signing.lineage.single().sha256)
        assertFalse(summary.dex.single().checksumOk)
        assertEquals("assets/x.bundle", mergePackageSummaries(listOf(summary)).bundles.single().name)
        val row = Gson().fromJson(
            """{"class":"La;","source_file":"A.kt","method_list":[{"name":"f","access":"public native"}]}""",
            DexClass::class.java
        )
        assertEquals("La;", row.descriptor)
        assertTrue(row.methodList.single().isNative)
    }

    @Test
    fun aNativeMethodOpensItsArm64CodeAndNeverAnotherOverload() {
        fun row(abi: String, signature: String = "()V", address: Long = 16) = NativeLinkRow(
            className = "com/example/N", methodName = "go", signature = signature,
            abi = abi, library = "libn.so", address = address
        )
        val rows = listOf(row("x86_64"), row("armeabi-v7a"), row("arm64-v8a"), row("arm64-v8a", "(I)V"))
        assertEquals("arm64-v8a", nativeImplementation(rows, "com/example/N", "go", "()V")?.abi)
        assertNull(nativeImplementation(rows, "com/example/N", "go", "(J)V"))
        assertNull(nativeImplementation(listOf(row("", address = 0)), "com/example/N", "go", "()V"))
    }

    @Test
    fun twoAppsNeverShareAnUnpackedLibrary() {
        val one = linkedLibraryName("/data/app/one/base.apk", "libflutter.so", "arm64-v8a")
        assertNotEquals(one, linkedLibraryName("/data/app/two/base.apk", "libflutter.so", "arm64-v8a"))
        assertNotEquals(one, linkedLibraryName("/data/app/one/base.apk", "libflutter.so", "x86_64"))
        assertFalse("/" in linkedLibraryName("k", "../lib/x.so", "a/b"))
    }
}
