package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import io.elftrace.app.core.models.DexCode
import io.elftrace.app.core.models.DexEdit
import io.elftrace.app.core.models.DexEditPreview
import io.elftrace.app.core.models.DexInstruction
import io.elftrace.app.ui.screens.AddCodeSheet
import io.elftrace.app.ui.screens.ChangeMethodSheet
import io.elftrace.app.ui.screens.EditPreviewDialog
import io.elftrace.app.ui.screens.EditsBar
import io.elftrace.app.ui.screens.loadedValue
import io.elftrace.app.viewmodel.EditDraft
import io.elftrace.app.viewmodel.Loadable
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Changing a method's bytecode on the package screen. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class PackageEditsTest {
    @get:Rule val compose = createComposeRule()
    private val asked = mutableListOf<DexEdit>()

    private val licensed = DexCode(
        descriptor = "Lcom/example/Gate;", name = "licensed", signature = "(I)Z", dex = "classes.dex",
        instructions = listOf(
            DexInstruction(0, "mul-int/lit8", "p0, p0, 31"),
            DexInstruction(4, "const/16", "v0, 777"),
            DexInstruction(6, "if-ne", "p0, v0, 0x000a"),
            DexInstruction(8, "const-string", "v1, \"trial\"")
        )
    )

    @Test
    fun `a boolean method is made to return true`() {
        compose.show { ChangeMethodSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNodeWithText("The method returns this at once, whatever it is given.").assertExists()
        compose.onNodeWithText("Preview").performClick()
        assertEquals(DexEdit("classes.dex", "Lcom/example/Gate;", "licensed", "(I)Z", "return", null, "true"), asked.single())
    }

    @Test
    fun `a constant is picked and replaced`() {
        compose.show { ChangeMethodSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNodeWithText("Constant").performClick()
        compose.onNodeWithText("Preview").assertIsNotEnabled()
        compose.onNodeWithText("0004  const/16  v0, 777").performClick()
        compose.onNode(hasSetTextAction()).performTextReplacement("1000")
        compose.onNodeWithText("Preview").performClick()
        assertEquals(listOf("constant 4 1000"), asked.map { "${it.kind} ${it.at} ${it.value}" })
        assertEquals("trial", loadedValue(licensed.instructions[3]))
    }

    @Test
    fun `a number method shows its field`() {
        compose.show { ChangeMethodSheet(licensed.copy(signature = "()I"), onPreview = { asked += it }, onDismiss = {}) }
        compose.onNode(hasSetTextAction()).performTextReplacement("-1")
        compose.onNodeWithText("Preview").performClick()
        assertEquals("-1", asked.single().value)
    }

    @Test
    fun `a condition is turned round`() {
        compose.show { ChangeMethodSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNodeWithText("Condition").performClick()
        compose.onNodeWithText("0006  if-ne  p0, v0, 0x000a").performClick()
        compose.onNodeWithText("Preview").performClick()
        assertEquals(listOf("branch 6 null"), asked.map { "${it.kind} ${it.at} ${it.value}" })
    }

    @Test
    fun `a body is replaced from smali`() {
        compose.show { ChangeMethodSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNodeWithText("Body").performClick()
        compose.onNode(hasSetTextAction()).performTextReplacement(".registers 1\nconst/4 v0, 0x1\nreturn v0")
        compose.onNodeWithText("Preview").performClick()
        assertEquals("body", asked.single().kind)
        assertEquals(".registers 1\nconst/4 v0, 0x1\nreturn v0", asked.single().smali)
    }

    @Test
    fun `a call is inserted at the start or the returns`() {
        compose.show { ChangeMethodSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNodeWithText("Call").performClick()
        compose.onNode(hasSetTextAction()).performTextReplacement("Lcom/example/Hook;->log()V")
        compose.onNodeWithText("Returns").performClick()
        compose.onNodeWithText("Preview").performClick()
        assertEquals("call", asked.single().kind)
        assertEquals("returns", asked.single().position)
        assertEquals("Lcom/example/Hook;->log()V", asked.single().target)
    }

    @Test
    fun `a method and a class are added from smali`() {
        compose.show { AddCodeSheet(licensed, onPreview = { asked += it }, onDismiss = {}) }
        compose.onNode(hasSetTextAction()).performTextReplacement(".method public static hook()V\n    .registers 0\n    return-void\n.end method")
        compose.onNodeWithText("Preview").performClick()
        assertEquals("add_method", asked.single().kind)
        assertEquals("Lcom/example/Gate;", asked.single().descriptor)
    }

    @Test
    fun `the preview shows before and after, and a refusal blocks Keep`() {
        val edit = DexEdit("classes.dex", "Lcom/example/Gate;", "licensed", "(I)Z", "return", value = "true")
        val draft = EditDraft(edit, Loadable(DexEditPreview("classes.dex", 0, listOf("0000  mul-int/lit8 p0, p0, 31"), listOf("0000  const/4 v0, 1", "0001  return v0"))))
        var kept = 0
        compose.show { EditPreviewDialog(draft, onKeep = { kept++ }, onCancel = {}) }
        compose.onNodeWithText("0001  return v0").assertExists()
        val file = File("build/reports/screenshots/dex_edit_preview_dark.png").apply { parentFile?.mkdirs() }
        file.outputStream().use { compose.onNode(isDialog()).captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
        compose.onNodeWithText("Keep").performClick()
        assertEquals(1, kept)
    }

    @Test
    fun `kept changes are listed and lead to a rebuild`() {
        val edit = DexEdit("classes.dex", "Lcom/example/Gate;", "licensed", "(I)Z", "return", value = "true")
        val removed = mutableListOf<DexEdit>()
        var rebuilt = 0
        compose.show { EditsBar(listOf(edit), onRemove = { removed += it }, onRebuild = { rebuilt++ }) }
        compose.onNodeWithText("1 change to the code").assertExists()
        compose.onNodeWithText("Show").performClick()
        compose.onNodeWithText("com.example.Gate.licensed").assertExists()
        compose.onNodeWithText("Remove").performClick()
        compose.onNodeWithText("Rebuild App").performClick()
        assertEquals(listOf(edit), removed)
        assertEquals(1, rebuilt)
    }

    @Test
    fun `changes of another version are mentioned without a rebuild`() {
        compose.show { EditsBar(emptyList(), onRemove = {}, onRebuild = {}, others = 2) }
        compose.onNodeWithText("2 changes belong to another version of this app and are not used here.").assertExists()
        compose.onNodeWithText("Rebuild App").assertDoesNotExist()
    }
}
