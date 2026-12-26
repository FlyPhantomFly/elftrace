package io.elftrace.app.ui

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.text.LinkAnnotation
import io.elftrace.app.core.db.VariableRecord
import io.elftrace.app.ui.screens.VariableCard
import io.elftrace.app.ui.screens.highlightPseudoC
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.viewmodel.CodeVariable
import io.elftrace.app.viewmodel.CodeVariables
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** Naming and typing a variable of the code on screen. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-xhdpi")
class VariableCardTest {
    @get:Rule val compose = createComposeRule()
    private val saved = mutableListOf<String>()

    private fun card(variable: CodeVariable, error: String? = null) = compose.show(true, 1f) {
        VariableCard(variable, error, onSave = { n, t -> saved += "$n:$t" }, onForget = { saved += "forget" }, onClose = { saved += "close" })
    }

    @Test
    fun `a new name and type are saved`() {
        card(CodeVariable(0x1000, "iVar1", "iVar1", ""))
        compose.onNodeWithText("Save").assertIsNotEnabled()
        compose.onNode(hasSetTextAction() and hasText("Name")).performTextReplacement("length ")
        compose.onNode(hasSetTextAction() and hasText("Type")).performTextReplacement("size_t")
        compose.onNodeWithText("Save").performClick()
        assertEquals(listOf("length:size_t"), saved)
        compose.onNodeWithText("Reset").assertDoesNotExist()
    }

    @Test
    fun `a renamed variable can go back, and a refusal is shown`() {
        card(CodeVariable(0x1000, "param_1", "ctx", "struct session *"), error = "'2x' is not a C name")
        compose.onNodeWithText("ctx  (param_1)").assertExists()
        compose.onNodeWithText("'2x' is not a C name").assertExists()
        compose.onNodeWithText("Reset").performClick()
        assertEquals(listOf("forget"), saved)
    }

    @Test
    fun `generated and saved names are variables, others are not`() {
        val vars = CodeVariables(0x1000, listOf(VariableRecord("k", 0x1000, "param_2", "key"), VariableRecord("k", 0x2000, "iVar1", "other")))
        assertEquals(CodeVariable(0x1000, "param_2", "key", ""), vars.find("key"))
        assertEquals("iVar1", vars.find("iVar1")?.original)
        assertEquals("a0", vars.find("a0")?.original)
        assertEquals("local_28", vars.find("local_28")?.original)
        assertNull("renamed, so not in the listing any more", vars.find("param_2"))
        assertNull(vars.find("strcmp"))
        assertNull("another function's name", vars.find("other"))

        var tapped: CodeVariable? = null
        val text = highlightPseudoC("key = strcmp(key,iVar1);", "", DarkThemeColors, variables = vars, onVariable = { tapped = it })
        val links = text.getLinkAnnotations(0, text.length)
        assertEquals(listOf("var:param_2", "var:param_2", "var:iVar1"), links.map { (it.item as LinkAnnotation.Clickable).tag })
        ((links.first().item as LinkAnnotation.Clickable).linkInteractionListener)?.onClick(links.first().item)
        assertEquals("key", tapped?.name)
    }
}
