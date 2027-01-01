package io.elftrace.app.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.text.font.FontListFontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.test.core.app.ApplicationProvider
import io.elftrace.app.core.ImageColor
import io.elftrace.app.ui.components.AppearanceActions
import io.elftrace.app.ui.components.AppearanceSheet
import io.elftrace.app.ui.components.AppearanceUi
import io.elftrace.app.ui.components.ColorChoice
import io.elftrace.app.ui.components.ColorEditor
import io.elftrace.app.ui.components.parseHexColor
import io.elftrace.app.ui.theme.AccentPreset
import io.elftrace.app.ui.theme.AppLanguage
import io.elftrace.app.ui.theme.AppearanceState
import io.elftrace.app.ui.theme.CustomAppearance
import io.elftrace.app.ui.theme.ThemeMode
import io.elftrace.app.ui.theme.UiStrings
import io.elftrace.app.ui.theme.fileFontFamily
import java.io.ByteArrayOutputStream
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The appearance settings: what is stored, and the dialog that changes it. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class AppearanceTest {
    @get:Rule
    val compose = createComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Before
    fun forget() {
        for (file in listOf("appearance", "custom_appearance")) {
            context.getSharedPreferences(file, Context.MODE_PRIVATE).edit().clear().commit()
        }
    }

    @Test
    fun `the old dark switch becomes the theme until one is chosen`() {
        assertEquals(ThemeMode.Dark, AppearanceState.load(context).mode)
        forget()
        assertEquals(ThemeMode.Light, AppearanceState.load(context, legacyDark = false).mode)
        // Stored now, so the old switch no longer counts.
        assertEquals(ThemeMode.Light, AppearanceState.load(context, legacyDark = true).mode)
        AppearanceState.load(context).updateMode(ThemeMode.Auto)
        assertEquals(ThemeMode.Auto, AppearanceState.load(context, legacyDark = false).mode)
    }

    @Test
    fun `the light theme switches back to the dark one that was in use`() {
        val state = AppearanceState.load(context)
        assertEquals(ThemeMode.Dark, state.darkChoice)
        state.updateMode(ThemeMode.Amoled)
        state.updateMode(ThemeMode.Light)
        assertEquals(ThemeMode.Amoled, state.darkChoice)
        state.updateMode(ThemeMode.Auto)
        assertEquals(ThemeMode.Amoled, state.darkChoice)
    }

    @Test
    fun `a language has its own labels and falls back to English`() {
        assertEquals("Files", UiStrings.t("Files", AppLanguage.English))
        assertEquals("फ़ाइलें", UiStrings.t("Files", AppLanguage.Hindi))
        assertEquals("not listed", UiStrings.t("not listed", AppLanguage.Hindi))
        assertEquals("Файлы", UiStrings.t("Files", AppLanguage.Russian))
        // A heading or button in capitals uses the same row.
        assertEquals("ЗАКРЫТЬ", UiStrings.t("CLOSE", AppLanguage.Russian))
        assertEquals("nOt ReAl", UiStrings.t("nOt ReAl", AppLanguage.Russian))
        assertEquals(AppLanguage.Russian, AppLanguage.of("ru"))
        assertEquals(AppLanguage.English, AppLanguage.of("fr"))
    }

    @Test
    fun `the app starts green on a blue page, and a choice lasts`() {
        val state = AppearanceState.load(context)
        val custom = CustomAppearance.load(context)
        val blue = Color(0xFF2563EB)
        for (mode in listOf(ThemeMode.Dark, ThemeMode.Light, ThemeMode.Auto)) {
            state.updateMode(mode)
            assertEquals(AccentPreset.Green, state.accent)
            assertEquals(blue, custom.wallpaperFor(mode))
        }
        // These two keep their own page, and Phantom its own accent.
        assertNull(custom.wallpaperFor(ThemeMode.Amoled))
        assertNull(custom.wallpaperFor(ThemeMode.Phantom))
        state.updateMode(ThemeMode.Phantom)
        assertEquals(AccentPreset.Teal, state.accent)

        state.updateAccent(AccentPreset.Green)
        custom.setWallpaper(null)
        assertEquals(AccentPreset.Green, AppearanceState.load(context).accent)
        assertNull(CustomAppearance.load(context).wallpaperFor(ThemeMode.Dark))
        custom.setWallpaper(blue)
        assertEquals(blue, CustomAppearance.load(context).wallpaperFor(ThemeMode.Amoled))
    }

    @Test
    fun `hex text is a color only when whole`() {
        assertEquals(Color(0xFF2CA1B6), parseHexColor("#2ca1b6"))
        assertEquals(Color(0xFF000000), parseHexColor("000000"))
        assertNull(parseHexColor("#2CA1"))
        assertNull(parseHexColor("#-1CA1B"))
        assertNull(parseHexColor("#2CA1BG"))
    }

    @Test
    fun `an image gives its average color, kept legible`() {
        val bitmap = Bitmap.createBitmap(400, 200, Bitmap.Config.ARGB_8888)
        bitmap.eraseColor(AndroidColor.rgb(200, 40, 40))
        val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        assertEquals(AndroidColor.rgb(200, 40, 40), ImageColor.average { png.inputStream() })
        assertNull(ImageColor.average { "no picture".byteInputStream() })

        val hsv = FloatArray(3)
        AndroidColor.colorToHSV(ImageColor.legible(AndroidColor.rgb(10, 0, 0)), hsv)
        assertEquals(0.55f, hsv[2], 0.01f)
    }

    private val chosen = mutableListOf<String>()
    private val actions = AppearanceActions(
        onMode = { chosen += "mode $it" },
        onAccent = { chosen += "accent $it" },
        onAccentFromImage = { chosen += "image" },
        onWallpaper = { chosen += "wallpaper ${it != null}" },
        onImportFont = { chosen += "font" },
        onLanguage = { chosen += "language $it" }
    )

    private fun click(text: String) {
        compose.onNodeWithText(text).performScrollTo().performClick()
    }

    @Test
    fun `compact rows are stored and changed from the dialog`() {
        val state = AppearanceState.load(context)
        assertEquals(false, state.compactRows)
        state.updateCompactRows(true)
        assertEquals(true, AppearanceState.load(context).compactRows)
        val seen = mutableListOf<Boolean>()
        compose.show {
            AppearanceSheet(
                AppearanceUi(compactRows = false),
                AppearanceActions(onCompactRows = { seen += it }),
                onClose = {}
            )
        }
        compose.onNodeWithText("Compact rows").performScrollTo().performClick()
        compose.onNodeWithText("Comfortable").performScrollTo().performClick()
        assertEquals(listOf(true, false), seen)
    }

    @Test
    fun `a code font is made from its files and needs the regular one`() {
        val dir = ApplicationProvider.getApplicationContext<Context>().cacheDir
        assertNull(fileFontFamily(File(dir, "missing.ttf")))
        val font = File(dir, "present.ttf").apply { writeBytes(byteArrayOf(0)) }
        val regularOnly = fileFontFamily(font, File(dir, "missing-bold.ttf")) as FontListFontFamily
        assertEquals(listOf(FontWeight.Normal), regularOnly.fonts.map { it.weight })
        val both = fileFontFamily(font, font) as FontListFontFamily
        assertEquals(listOf(FontWeight.Normal, FontWeight.Bold), both.fonts.map { it.weight })
    }

    @Test
    fun `every control reports its choice`() {
        compose.show { AppearanceSheet(AppearanceUi(), actions, onClose = {}) }
        click("AMOLED")
        compose.onNodeWithContentDescription("Purple").performClick()
        compose.onNodeWithContentDescription("Green").assertIsSelected()
        compose.shot("appearance_top")
        click("Pick from image")
        // The colors sit in a row that scrolls sideways; this scrolls the page.
        compose.onNodeWithText("100% of the system font size").performScrollTo()
        compose.onNodeWithContentDescription("Green wallpaper").performScrollTo().performClick()
        compose.onNodeWithContentDescription("No tint").performClick()
        click("Import a font file…")
        click("Hindi · हिन्दी")
        click("Russian · Русский")
        compose.shot("appearance_bottom")
        assertEquals(
            listOf(
                "mode Amoled", "accent ${AccentPreset.Purple}", "image",
                "wallpaper true", "wallpaper false", "font", "language Hindi", "language Russian"
            ),
            chosen
        )
    }

    @Test
    fun `the color editor keeps half-typed text until it is a whole color`() {
        val choice = ColorChoice(Color(0xFF2CA1B6))
        compose.show { ColorEditor(choice) }
        compose.onNodeWithText("#2CA1B6").performTextReplacement("#FF0")
        compose.onNodeWithText("#FF0").assertExists()
        // The sliders still show the last whole color.
        assertEquals(189f, choice.hue, 1f)
        compose.onNodeWithText("#FF0").performTextReplacement("#FF0000")
        assertEquals(Color(0xFFFF0000), choice.color)
        assertEquals(0f, choice.hue, 0.01f)
        compose.shot("appearance_color_editor")
        choice.slide(hue = 120f)
        compose.onNodeWithText("#00FF00").assertExists()
        assertEquals(Color(0xFF00FF00), choice.color)
    }
}
