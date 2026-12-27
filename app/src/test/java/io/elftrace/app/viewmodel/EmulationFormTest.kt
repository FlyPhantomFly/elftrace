package io.elftrace.app.viewmodel

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class EmulationFormTest {
    private fun same(json: String, form: EmulationForm, withObject: Boolean = false) =
        assertEquals(JsonParser.parseString(json), JsonParser.parseString(form.toJson(withObject)))

    @Test
    fun `an empty form asks for nothing special`() {
        same("{}", EmulationForm())
        same("""{"construct_this": true}""", EmulationForm(java = listOf(JavaArgument())), withObject = true)
        assertEquals(0, EmulationForm().extras)
    }

    @Test
    fun `every input reaches the engine under its name`() {
        val form = EmulationForm(
            args = "0x1, 100,", stackString = "k", stopAt = 4096, buffer = "41 42", setup = " 0x84ed0 , 7",
            java = listOf(JavaArgument("2", " key "), JavaArgument("3", "android/content/Context ", isObject = true), JavaArgument()),
            app = JavaApp("com.example", "/data/app/base.apk")
        )
        assertNull(form.problem())
        assertEquals(5, form.extras)
        same(
            """{"args": ["0x1", "100"], "stack_string": "k", "stop_at": 4096, "input_bytes": "41 42", "output_len": 2,
                "string_args": [{"index": "2", "value": " key "}],
                "object_args": [{"index": "3", "class": "android/content/Context"}],
                "setup": {"address": "0x84ed0", "args": ["7"]},
                "java_env": {"package_name": "com.example", "code_path": "/data/app/base.apk"}}""",
            form
        )
    }

    @Test
    fun `text is sent as text and measured in bytes`() =
        same("""{"input_bytes_text": "é1", "output_len": 3}""", EmulationForm(buffer = "é1", bufferIsText = true))

    @Test
    fun `what is missing is said before the run`() {
        assertNotNull(EmulationForm(java = listOf(JavaArgument(text = "key"))).problem())
        assertNotNull(EmulationForm(java = listOf(JavaArgument("2", isObject = true))).problem())
        assertNotNull(EmulationForm(app = JavaApp("com.example")).problem())
        assertNull("an empty string is a value", EmulationForm(java = listOf(JavaArgument("2"))).problem())
    }

    @Test
    fun `stub returns take names, patterns and register values`() {
        same(
            """{"stub_returns": {"*printf": -1, "getenv": "on", "open": -1}, "stub_log": true}""",
            EmulationForm(stubReturns = "*printf=-1, getenv=on, open=0xFFFFFFFFFFFFFFFF", stubLog = true)
        )
        assertNull(stubReturnsJson("open"))
        assertNull(stubReturnsJson("open=0x1FFFFFFFFFFFFFFFF"))
    }

    @Test
    fun `an import log reads back with a call that never returned`() {
        val report = com.google.gson.Gson().fromJson(
            """{"return_value": -1, "stub_log": [
                {"name": "puts", "args": [-1], "return_value": -1, "handled": "override"},
                {"name": "abort", "args": [], "return_value": null, "handled": "aborted"}]}""",
            io.elftrace.app.core.models.EmulationReport::class.java
        )
        assertEquals(-1L, report.return_value)
        assertEquals(listOf(-1L, null), report.stub_log.map { it.return_value })
    }
}
