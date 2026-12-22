package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.Density
import io.elftrace.app.core.DexTarget
import io.elftrace.app.core.models.DexClass
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexField
import io.elftrace.app.core.models.DexInstruction
import io.elftrace.app.core.models.DexMethod
import io.elftrace.app.core.models.DexReference
import io.elftrace.app.core.models.DexString
import io.elftrace.app.core.models.LineageSigner
import io.elftrace.app.core.models.PackageDex
import io.elftrace.app.core.models.PackageFingerprint
import io.elftrace.app.core.models.PackageLibrary
import io.elftrace.app.core.models.PackageManifest
import io.elftrace.app.core.models.PackageSigning
import io.elftrace.app.core.models.PackageSummary
import io.elftrace.app.ui.screens.PackageActions
import io.elftrace.app.ui.screens.PackageScreen
import io.elftrace.app.ui.screens.jumpTarget
import io.elftrace.app.ui.screens.oneLine
import io.elftrace.app.ui.screens.readableError
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.viewmodel.Loadable
import io.elftrace.app.viewmodel.PackagePlace
import io.elftrace.app.viewmodel.PackageTab
import io.elftrace.app.viewmodel.PackageUiState
import io.elftrace.app.viewmodel.PagedRows
import io.elftrace.app.viewmodel.UsesQuery
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The package screen rendered on the JVM, one place at a time. PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class PackageScreenTest {
    @get:Rule
    val compose = createComposeRule()

    private val signer = "3f1a".repeat(16)
    private val older = "9c07".repeat(16)

    private val summary = PackageSummary(
        path = "/data/app/demo/base.apk",
        packageName = "com.example.wallet",
        versionName = "4.12.0",
        versionCode = 41200,
        minSdk = 26,
        targetSdk = 36,
        signing = PackageSigning(
            schemes = listOf("v2", "v3"), signerSha256 = signer, verified = true, verdict = "verified",
            lineage = listOf(LineageSigner(older, listOf("installed_data", "permission")), LineageSigner(signer))
        ),
        manifest = PackageManifest(
            launcher = "com.example.wallet.MainActivity",
            surface = listOf("The app allows cleartext HTTP traffic")
        ),
        fingerprints = listOf(
            PackageFingerprint("React Native", "framework", "lib/arm64-v8a/libreactnativejni.so"),
            PackageFingerprint("Example Guard", "protection", "lib/arm64-v8a/libguard.so")
        ),
        anomalies = listOf("entry 'classes.dex' is in the directory twice"),
        splits = listOf("base.apk", "split_config.arm64_v8a.apk"),
        dex = listOf(
            PackageDex("base.apk!/classes.dex", 8_912_000, "039", 9120, 61022, 70011),
            PackageDex("base.apk!/classes2.dex", 402_000, "039", 812, 4021, 9001, signatureOk = false)
        ),
        libraries = listOf(PackageLibrary("lib/arm64-v8a/libguard.so", "arm64-v8a", 1_204_000, "/s.apk"))
    )

    private val vault = "Lcom/example/wallet/crypto/Vault;"
    private val detail = DexClass(
        dex = "classes.dex", descriptor = vault, access = "public final",
        superclass = "Lcom/example/wallet/BaseVault;", interfaces = listOf("Ljava/io/Closeable;"),
        sourceFile = "Vault.kt", fields = 1, methods = 3,
        fieldList = listOf(DexField("key", "[B", "private final")),
        methodList = listOf(
            DexMethod("<init>", "(Landroid/content/Context;)V", "public constructor", 42),
            DexMethod("unseal", "([BLjava/lang/String;)[B", "public final native"),
            DexMethod("name", "()Ljava/lang/String;", "public abstract")
        )
    )
    private val code = DexCode(
        descriptor = vault, name = "<init>", signature = "(Landroid/content/Context;)V",
        access = "public constructor", registers = 4, total = 6,
        instructions = listOf(
            DexInstruction(0, "invoke-direct", "{p0}, Ljava/lang/Object;-><init>()V"),
            DexInstruction(3, "const-string", "v0, \"AES/GCM/NoPadding\""),
            DexInstruction(
                5, "invoke-static",
                "{v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
            ),
            DexInstruction(8, "move-result-object", "v0"),
            DexInstruction(9, "if-eqz", "v0, 0x000d"),
            DexInstruction(13, "return-void", "")
        ),
        handlers = listOf("0x0000..0x0008 -> Ljava/lang/Exception; 0x000d")
    )

    private fun at(vararg places: PackagePlace) = PackageUiState(
        label = "Example Wallet", open = true, history = places.toList(), overview = Loadable(summary)
    )

    private fun root(tab: PackageTab) = PackagePlace.Root(tab)

    private fun show(
        state: PackageUiState,
        actions: PackageActions = PackageActions(),
        dark: Boolean = true,
        fontScale: Float = 1f,
        opening: String? = null
    ) = compose.setContent {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
            ELFTraceTheme(darkTheme = dark) {
                Surface(Modifier.fillMaxSize()) { PackageScreen(state, opening, actions) }
            }
        }
    }

    private fun save(name: String) {
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        val file = File("build/reports/screenshots/package_$name.png")
        file.parentFile?.mkdirs()
        file.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun theOverviewLeadsWithTheSignature() {
        var library: PackageLibrary? = null
        show(at(root(PackageTab.Overview)), PackageActions(openLibrary = { library = it }))
        compose.onNodeWithText("Signature verified").assertIsDisplayed()
        compose.onNodeWithText(signer).assertIsDisplayed()
        compose.onNodeWithText("still trusted for installed data, permission").assertIsDisplayed()
        save("overview_dark")
        val list = compose.onNode(hasScrollToNodeAction())
        list.performScrollToNode(hasText("libguard.so"))
        compose.onNodeWithText("The SHA-1 is wrong", substring = true).assertExists()
        save("overview_end_dark")
        compose.onNodeWithText("libguard.so").performClick()
        assertEquals("/s.apk", library?.apkPath)
    }

    @Test
    fun aBadSignatureSaysWhyAndClaimsNothing() {
        val bad = summary.copy(
            signing = PackageSigning(
                schemes = listOf("v2"), signerSha256 = signer, verdict = "unverified",
                verificationError = "v2: content digest does not match the signed digest"
            ),
            fingerprints = emptyList()
        )
        show(at(root(PackageTab.Overview)).copy(overview = Loadable(bad)), dark = false)
        compose.onNodeWithText("Signature does not verify").assertIsDisplayed()
        compose.onNodeWithText("content digest does not match", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Claimed certificate SHA-256").assertIsDisplayed()
        save("overview_bad_light")
    }

    @Test
    fun aSignatureThatCannotBeCheckedIsNotShownAsWrong() {
        val unchecked = summary.copy(
            signing = PackageSigning(
                schemes = listOf("v2"), signerSha256 = signer, verdict = "unsupported",
                verificationError = "v2: this build cannot check this kind of signature (algorithm 0x0421)"
            )
        )
        show(at(root(PackageTab.Overview)).copy(overview = Loadable(unchecked)), dark = false)
        compose.onNodeWithText("Signature not checked").assertIsDisplayed()
        compose.onNodeWithText("0x0421", substring = true).assertIsDisplayed()
        save("overview_unchecked_light")
    }

    @Test
    fun classesAreListedByNameWithTheirPackage() {
        var opened: String? = null
        val rows = listOf(
            detail,
            DexClass(descriptor = "Lcom/example/wallet/Kind;", access = "public final enum", methods = 1),
            DexClass(descriptor = "La;", access = "", methods = 0)
        )
        show(
            at(root(PackageTab.Classes)).copy(classes = PagedRows(rows, 9120, true), classFilter = "wallet"),
            PackageActions(openClass = { opened = it })
        )
        compose.onNodeWithText("9,120 classes").assertIsDisplayed()
        compose.onNodeWithText("enum").assertIsDisplayed()
        compose.onNodeWithText("1 method").assertIsDisplayed()
        save("classes_dark")
        compose.onNodeWithText("Vault").performClick()
        assertEquals(vault, opened)
    }

    @Test
    fun aClassOffersCodeForSomeMethodsAndALibraryForNativeOnes() {
        var native: String? = null
        var bytecode: String? = null
        var parent: String? = null
        show(
            at(root(PackageTab.Classes), PackagePlace.ClassPage(vault)).copy(classDetail = Loadable(detail)),
            PackageActions(
                openNative = { _, method -> native = method.name },
                openMethod = { _, name, _, _ -> bytecode = name },
                openClass = { parent = it }
            )
        )
        save("class_dark")
        compose.onNodeWithText("unseal").performClick()
        assertEquals("unseal", native)
        compose.onNodeWithText("<init>").performClick()
        assertEquals("<init>", bytecode)
        compose.onNodeWithText("name", useUnmergedTree = false).assertHasNoClickAction()
        compose.onNodeWithText("com.example.wallet.BaseVault").performClick()
        assertEquals("Lcom/example/wallet/BaseVault;", parent)
        compose.onNodeWithText("Fields (1)").performClick()
        compose.onNodeWithText("key: byte[]").assertIsDisplayed()
    }

    @Test
    fun anInstructionLeadsToWhatItNames() {
        var asked: DexTarget? = null
        var opened: String? = null
        show(
            at(root(PackageTab.Uses), PackagePlace.MethodPage(vault, "<init>", code.signature, 5))
                .copy(code = Loadable(code)),
            PackageActions(
                findUses = { target, exact -> asked = target.takeIf { exact } },
                openMethod = { owner, name, _, _ -> opened = "$owner $name" }
            )
        )
        save("code_dark")
        compose.onNodeWithText("AES/GCM/NoPadding", substring = true).performClick()
        compose.onNodeWithText("Open Method").assertDoesNotExist()
        compose.onNodeWithText("Find Uses").performClick()
        assertEquals(DexTarget(DexTarget.Kind.Text, "AES/GCM/NoPadding"), asked)
        compose.onNodeWithText("Cipher.getInstance(String): Cipher", substring = true).performClick()
        compose.onNodeWithText("Open Method").performClick()
        assertEquals("Ljavax/crypto/Cipher; getInstance", opened)
    }

    @Test
    fun aSearchIsSentFromTheKeyboardAsPartOfAName() {
        var asked: Pair<DexTarget, Boolean>? = null
        show(at(root(PackageTab.Uses)), PackageActions(findUses = { target, exact -> asked = target to exact }))
        compose.onNodeWithText("Find every instruction", substring = true).assertIsDisplayed()
        save("uses_idle_dark")
        compose.onNodeWithText("String").performClick()
        compose.onNode(hasSetTextAction()).performTextReplacement("https://")
        assertNull("typing alone must not search the whole bytecode", asked)
        compose.onNode(hasSetTextAction()).performImeAction()
        assertEquals(DexTarget(DexTarget.Kind.Text, "https://") to false, asked)
    }

    @Test
    fun usesOpenTheMethodAtTheInstruction() {
        var offset: Int? = null
        val query = UsesQuery(DexTarget(DexTarget.Kind.Method, "Cipher->getInstance"), false)
        val row = DexReference(
            "classes.dex", vault, "<init>", code.signature, 5, "invoke-static",
            "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;"
        )
        show(
            at(root(PackageTab.Uses), PackagePlace.UsesPage(query))
                .copy(usesQuery = query, uses = PagedRows(listOf(row))),
            PackageActions(openMethod = { _, _, _, at -> offset = at }),
            dark = false
        )
        compose.onNodeWithText("1 use").assertIsDisplayed()
        save("uses_light")
        compose.onNodeWithText("Vault.<init>").performClick()
        assertEquals(5, offset)
    }

    @Test
    fun stringsStayOnOneRowAndErrorsAreInPlainWords() {
        var exact: Boolean? = null
        val strings = listOf(DexString("classes.dex", 0, "first\nsecond"), DexString("classes.dex", 1, ""))
        show(
            at(root(PackageTab.Strings)).copy(strings = PagedRows(strings, 2)),
            PackageActions(findUses = { _, isExact -> exact = isExact })
        )
        compose.onNodeWithText("(empty)").assertIsDisplayed()
        compose.onNodeWithText("first\\nsecond").performClick()
        assertEquals(true, exact)
    }

    @Test
    fun aFrameworkClassIsNotAnError() {
        show(
            at(root(PackageTab.Classes), PackagePlace.ClassPage("Landroid/app/Activity;")).copy(
                classDetail = Loadable(error = "no class Landroid/app/Activity; in this package; list names")
            )
        )
        compose.onNodeWithText("not part of the package", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Retry").assertDoesNotExist()
        compose.onNodeWithContentDescription("Back").assertIsDisplayed()
        assertEquals("boom", readableError("boom"))
    }

    @Test
    fun largeTextKeepsEveryPlaceUsable() {
        show(at(root(PackageTab.Overview)), fontScale = 2f)
        compose.onNodeWithText("Signature verified").assertIsDisplayed()
        compose.onAllNodesWithText("Uses")[0].assertIsDisplayed()
        save("overview_font2")
    }

    @Test
    fun largeTextKeepsClassRowsReadable() {
        show(
            at(root(PackageTab.Classes), PackagePlace.ClassPage(vault)).copy(classDetail = Loadable(detail)),
            fontScale = 2f, dark = false
        )
        save("class_font2")
        compose.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("unseal"))
        compose.onNodeWithText("unseal").assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = "w800dp-h360dp-xhdpi")
    fun aShortWindowStillShowsTheListing() {
        show(
            at(root(PackageTab.Classes), PackagePlace.MethodPage(vault, "<init>", code.signature))
                .copy(code = Loadable(code))
        )
        save("code_landscape")
        compose.onNodeWithText("Signature").assertIsDisplayed()
    }

    @Test
    fun branchTargetsAndControlCharacters() {
        assertEquals(0x1f, jumpTarget("v0, 0x001f"))
        assertEquals(0x10, jumpTarget("0x0010"))
        assertNull(jumpTarget("v0, 31"))
        assertNull(jumpTarget("v0, 0x0010 {1: 0x0020}"))
        assertEquals("a\\tb·", oneLine("a\tb\u0001"))
    }
}
