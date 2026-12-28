package io.elftrace.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import io.elftrace.app.ui.theme.AppLanguage
import io.elftrace.app.ui.theme.ChoiceChip
import io.elftrace.app.ui.theme.DialogPrimaryButton
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.LocalUiLanguage
import io.elftrace.app.ui.theme.TRANSLATIONS
import io.elftrace.app.ui.theme.tr
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class TranslationsTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `every label has one row with each language and the same value places`() {
        val names = TRANSLATIONS.map { it.english }
        assertEquals("listed twice", emptyList<String>(), names.groupBy { it }.filter { it.value.size > 1 }.keys.toList())
        TRANSLATIONS.forEach { row ->
            val places = row.english.split("%s").size
            listOf(row.hindi, row.russian).forEach { text ->
                assertTrue(row.english, text.isNotBlank())
                assertEquals(row.english, places, text.split("%s").size)
                // Any other % would make format() throw on the phone.
                if (places > 1) assertTrue(row.english, '%' !in text.replace("%s", ""))
            }
        }
    }

    @Test
    fun `no row is left without the label it translates`() {
        val sources = File("src/main/java/io/elftrace/app").walk()
            .filter { it.extension == "kt" && it.name != "Translations.kt" }
            .joinToString("\n") { it.readText() }
        val unused = TRANSLATIONS.map { it.english }.filterNot { label ->
            val literal = "\"$label\""
            // Written as it is, or in capitals.
            literal in sources || literal.uppercase() in sources
        }
        assertEquals(emptyList<String>(), unused)
    }

    @Test
    fun `the shared parts draw their labels in the chosen language but not data`() {
        compose.setContent {
            CompositionLocalProvider(LocalUiLanguage provides AppLanguage.Russian) {
                ELFTraceTheme(language = AppLanguage.Russian) {
                    Column {
                        DialogPrimaryButton(label = "Save", onClick = {})
                        Eyebrow("RECENT")
                        ChoiceChip(label = "Open", selected = false, onClick = {}, translate = false)
                        androidx.compose.material3.Text(tr("Callers (%s)", 3))
                    }
                }
            }
        }
        compose.onNodeWithText("Сохранить").assertExists()
        compose.onNodeWithText("НЕДАВНИЕ").assertExists()
        compose.onNodeWithText("Open").assertExists()
        compose.onNodeWithText("Кто вызывает (3)").assertExists()
    }
}
