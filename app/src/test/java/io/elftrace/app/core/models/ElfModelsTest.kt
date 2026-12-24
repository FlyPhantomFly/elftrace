package io.elftrace.app.core.models

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import com.google.gson.Gson
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.interfaceRank
import io.elftrace.app.core.isCellularInterface
import io.elftrace.app.ui.components.McpServerDialog
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

class ElfModelsTest {

    private val gson = Gson()

    @Test
    fun `an address inside a function leads to its start`() {
        val syms = listOf(
            SymsDTO(sym = "imported", value = 0, size = 0x9000),
            SymsDTO(sym = "first", value = 0x1000, size = 0x20),
            SymsDTO(sym = "second", value = 0x1020, size = 0x10),
            SymsDTO(sym = "$" + "x", value = 0x1008),
            SymsDTO(sym = "unsized", value = 0x2000)
        )
        val info = ElfInfo(e_machine = 183, syms = syms)
        assertEquals(0x1000L, info.functionStart(0x1008))
        assertEquals(0x1000L, info.functionStart(0x101C))
        assertEquals(0x1020L, info.functionStart(0x1020))
        assertEquals("nothing known there", 0x1030L, info.functionStart(0x1030))
        assertEquals(0x2004L, info.functionStart(0x2004))
        assertEquals("a Thumb pointer", 0x1020L, ElfInfo(e_machine = 40, syms = syms).functionStart(0x1025))
    }

    // SymsDTO derived properties

    @Test
    fun `displayName prefers demangled then jni then raw symbol`() {
        assertEquals(
            "demangled",
            SymsDTO(sym = "raw", demangled = "demangled", jni_method = "m", jni_class = "C").displayName
        )
        assertEquals(
            "C -> m",
            SymsDTO(sym = "raw", jni_method = "m", jni_class = "C").displayName
        )
        assertEquals("raw", SymsDTO(sym = "raw").displayName)
    }

    @Test
    fun `displayName of a registration row has no class prefix`() {
        assertEquals(
            "probe",
            SymsDTO(sym = "probe [Dynamic JNI]", jni_method = "probe").displayName
        )
    }

    @Test
    fun `register natives parse with name signature and address`() {
        val json = """{"data":[{"name":"probe","signature":"()V","address":4112}]}"""
        val rows = gson.fromJson(json, RegisterNativeList::class.java).data
        assertEquals(1, rows.size)
        assertEquals("probe()V", rows[0].label)
        assertEquals(4112L, rows[0].address)
    }

    @Test
    fun `isJni recognises jni methods and java entry points`() {
        assertTrue(SymsDTO(sym = "x", jni_method = "m").isJni)
        assertTrue(SymsDTO(sym = "Java_io_elftrace_app_MainActivity_nativeInit").isJni)
        assertTrue(SymsDTO(sym = "JNI_OnLoad").isJni)
        assertFalse(SymsDTO(sym = "pthread_create").isJni)
    }

    // ElfInfo.isExecutable

    @Test
    fun `isExecutable admits code sections and rejects data sections`() {
        val info = ElfInfo(
            sections = listOf(
                ElfSectionDTO(name = ".text", flags = "AX", vaddr = 0x1000, size = 0x200),
                ElfSectionDTO(name = ".rodata", flags = "A-", vaddr = 0x2000, size = 0x100)
            )
        )
        assertTrue(info.isExecutable(0x1000))
        assertTrue(info.isExecutable(0x11ff))
        assertFalse(info.isExecutable(0x1200))
        assertFalse(info.isExecutable(0x2000))
    }

    @Test
    fun `isExecutable keeps every candidate when no section flags are known`() {
        assertTrue(ElfInfo().isExecutable(0x1234))
    }

    // ElfInfo.constructorFor

    @Test
    fun `constructorFor finds the same-class constructor of a method`() {
        val info = ElfInfo(
            syms = listOf(
                SymsDTO(sym = "_ZN8EmuThing5valueEv", value = 0x1000),
                SymsDTO(sym = "_ZN8EmuThingC2Ev", value = 0x1100),
                SymsDTO(sym = "_ZN8EmuThingC1Ev", value = 0x1200)
            )
        )
        assertEquals("_ZN8EmuThingC1Ev", info.constructorFor(0x1000)?.sym)
    }

    @Test
    fun `constructorFor ignores a class prefix that runs on into the name`() {
        val info = ElfInfo(
            syms = listOf(
                SymsDTO(sym = "_ZN8EmuThingX5valueEv", value = 0x1000),
                SymsDTO(sym = "_ZN8EmuThingC1Ev", value = 0x1100)
            )
        )
        assertNull(info.constructorFor(0x1000))
    }

    @Test
    fun `constructorFor falls back to the base-object constructor`() {
        val info = ElfInfo(
            syms = listOf(
                SymsDTO(sym = "_ZN8EmuThing5valueEv", value = 0x1000),
                SymsDTO(sym = "_ZN8EmuThingC2Ev", value = 0x1100)
            )
        )
        assertEquals("_ZN8EmuThingC2Ev", info.constructorFor(0x1000)?.sym)
    }

    @Test
    fun `constructorFor ignores names that are not C++ methods`() {
        val info = ElfInfo(
            syms = listOf(
                SymsDTO(sym = "emu_value", value = 0x1000),
                SymsDTO(sym = "_ZN8EmuThingC1Ev", value = 0x1100)
            )
        )
        assertNull(info.constructorFor(0x1000))
    }

    @Test
    fun `constructorFor accepts a Thumb symbol only on ARM32`() {
        val syms = listOf(
            SymsDTO(sym = "_ZN8EmuThing5valueEv", value = 0x1001),
            SymsDTO(sym = "_ZN8EmuThingC1Ev", value = 0x1201)
        )
        val arm32 = ElfInfo(e_machine = 40, syms = syms)
        assertEquals("_ZN8EmuThingC1Ev", arm32.constructorFor(0x1000)?.sym)
        assertEquals(0x1200L, arm32.constructorFor(0x1000)?.value)
        assertNull(ElfInfo(e_machine = 183, syms = syms).constructorFor(0x1000))
    }

    // Instruction.bytesHex

    @Test
    fun `bytesHex masks signed bytes to two uppercase hex digits`() {
        val ins = Instruction(bytes = listOf(0x0f, 0xff, -1, 0x00))
        assertEquals("0F FF FF 00", ins.bytesHex)
    }

    @Test
    fun `bytesHex of empty list is empty`() {
        assertEquals("", Instruction().bytesHex)
    }

    // Gson wire contract
    // These guard the JSON field names the Rust side emits: a rename here
    // silently blanks a screen without any other test failing.

    @Test
    fun `security finding keeps snake_case wire keys`() {
        val json = """
            {"category":"protector","name":"Legu","address":4096,"offset":16,
             "matched_value":"libshell","severity":"HIGH","description":"packed"}
        """.trimIndent()
        val f = gson.fromJson(json, SecurityFinding::class.java)
        assertEquals("protector", f.category)
        assertEquals(4096L, f.address)
        assertEquals("libshell", f.matched_value)
        assertEquals("HIGH", f.severity)
    }

    @Test
    fun `string xref keeps short wire keys`() {
        val x = gson.fromJson("""{"str":8192,"code":12288}""", StringXref::class.java)
        assertEquals(8192L, x.strAddr)
        assertEquals(12288L, x.codeAddr)
    }

    @Test
    fun `discovery result maps scanned_bytes and string_refs`() {
        val json = """{"added":3,"known":1,"scanned_bytes":65536,"truncated":true,
                       "string_refs":[{"str":1,"code":2}]}"""
        val r = gson.fromJson(json, DiscoveryResult::class.java)
        assertEquals(3, r.added)
        assertEquals(65536L, r.scannedBytes)
        assertTrue(r.truncated)
        assertEquals(1, r.stringRefs.size)
        assertEquals(2L, r.stringRefs[0].codeAddr)
    }

    @Test
    fun `plugin manifest maps case_sensitive and default_enabled`() {
        val json = """
            {"id":"p","name":"P","rules":[{"name":"r","type":"symbol","pattern":"x",
             "case_sensitive":true,"match_mode":"exact"}],
             "default_enabled":false}
        """.trimIndent()
        val m = gson.fromJson(json, PluginManifest::class.java)
        assertFalse(m.defaultEnabled)
        assertTrue(m.rules[0].caseSensitive)
        assertEquals("exact", m.rules[0].matchMode)
        assertNull(m.script)
    }

    @Test
    fun `plugin report keeps nested finding names`() {
        val json = """
            {"plugin_id":"p","plugin_name":"P","total_findings":1,"truncated":false,
             "findings":[{"rule_name":"r","rule_type":"string","address":16,
             "severity":"INFO","symbol_name":"sym"}]}
        """.trimIndent()
        val rep = gson.fromJson(json, PluginReport::class.java)
        assertEquals("p", rep.plugin_id)
        assertEquals(1, rep.total_findings)
        assertEquals("r", rep.findings[0].rule_name)
        assertEquals("sym", rep.findings[0].symbol_name)
    }
}

/** The dialog's activity panel reads the engine's status JSON. */
class McpActivityTest {
    @Test
    fun parsesRunningCallsAndOpenFiles() {
        val json = """{"activity":{"open_files":[{"busy_seconds":3,"busy_with":"decompile",
            "kind":"elf","path":"/storage/emulated/0/ELFTrace/libfoo.so"}],
            "running":[{"done":41,"id":"7","seconds":4,"tool":"hbc_string_xrefs","total":100},
            {"done":0,"id":"8","seconds":12,"tool":"decompile","total":0,"queue_position":0},
            {"done":0,"id":"9","seconds":3,"tool":"decompile","total":0,"queue_position":2}]},
            "auth":true,"running":true,"url":"http://127.0.0.1:8765/mcp"}"""
        val activity = McpActivity.fromStatus(json)
        assertEquals(3, activity.running.size)
        assertEquals("hbc_string_xrefs · 4s · 41%", activity.running[0].label())
        assertEquals("decompile · 12s", activity.running[1].label())
        assertEquals("decompile · 3s · 2 ahead", activity.running[2].label())
        assertEquals("libfoo.so", activity.open_files[0].name)
        assertEquals("decompile", activity.open_files[0].busy_with)
    }

    @Test
    fun anOffOrBrokenStatusIsEmpty() {
        assertTrue(McpActivity.fromStatus("""{"running":false}""").running.isEmpty())
        assertTrue(McpActivity.fromStatus("not json").open_files.isEmpty())
    }
}

/** The address handed to clients must be the Wi-Fi one, never a carrier address. */
class McpServerAddressTest {
    @Test
    fun wifiIsPreferredAndCellularIsNeverOffered() {
        assertEquals(0, interfaceRank("wlan0"))
        assertEquals(1, interfaceRank("rndis0"))
        assertTrue(interfaceRank("wlan0") < interfaceRank("p2p0"))
        assertTrue(isCellularInterface("rmnet_data0"))
        assertTrue(isCellularInterface("ccmni1"))
        assertFalse(isCellularInterface("wlan1"))
    }

    @Test
    fun homeFolderExpandsTildeAfterTrimming() {
        assertEquals("/storage/emulated/0/ELF", McpServer.normalizeHomeFolder(" ~/ELF/ "))
        assertEquals("/storage/emulated/0", McpServer.normalizeHomeFolder("~ "))
        assertEquals("/sdcard/x", McpServer.normalizeHomeFolder("/sdcard/x/"))
    }
}

/**
 * Turning the server off has to move the dialog's switch. It used to keep the
 * value it was opened with, so after the service and its notification were
 * already gone it still said "Server running".
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w390dp-h844dp-xhdpi")
class McpServerDialogSwitchTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun `stopping the server flips the dialog to off`() {
        compose.setContent {
            ELFTraceTheme { McpServerDialog(onDismiss = {}) }
        }
        // Let the opening sync publish the (absent) native listener first.
        compose.waitForIdle()

        McpServer.publishRunning(true)
        compose.waitForIdle()
        compose.onNodeWithText("Server running").assertIsDisplayed()

        McpServer.publishRunning(false)
        compose.waitForIdle()
        compose.onNodeWithText("Server off").assertIsDisplayed()
    }
}

/** The JNI block both bridges emit must parse into the panel's model. */
class EmuJniDispatchTest {
    @Test
    fun `a jni block parses with served calls and a refusal`() {
        val json = """
            {
              "function": 407152,
              "returned": false,
              "stop_reason": "jni_unsupported",
              "jni": {
                "table": "vm",
                "live_vm": false,
                "served": [
                  {"name": "GetEnv (0x00010002)", "calls": 1},
                  {"name": "GetEnv (0x00010004)", "calls": 1}
                ],
                "refused": "FindClass (slot 6)"
              }
            }
        """.trimIndent()
        val rep = Gson().fromJson(json, EmulationReport::class.java)
        val jni = rep.jni!!
        assertEquals("vm", jni.table)
        assertFalse(jni.live_vm)
        assertEquals(2, jni.served.size)
        assertEquals(1L, jni.served[0].calls)
        assertEquals("FindClass (slot 6)", jni.refused)
    }

    @Test
    fun `a report without a jni block leaves it null`() {
        val rep = Gson().fromJson("""{"function": 16, "returned": true}""", EmulationReport::class.java)
        assertNull(rep.jni)
    }
}

/** Emulation labels must follow the image's instruction set, not assume arm64. */
class EmuArchTest {
    @Test
    fun `e_machine maps to the instruction set`() {
        assertEquals(EmuArch.AARCH64, EmuArch.of(183))
        assertEquals(EmuArch.ARM32, EmuArch.of(40))
        assertEquals(EmuArch.X86_64, EmuArch.of(62))
        assertEquals(EmuArch.I386, EmuArch.of(3))
        assertEquals(EmuArch.UNKNOWN, EmuArch.of(243))
    }

    @Test
    fun `return register and argument hint match the abi`() {
        assertEquals("x0", EmuArch.AARCH64.returnRegister)
        assertEquals("r0", EmuArch.ARM32.returnRegister)
        assertEquals("rax", EmuArch.X86_64.returnRegister)
        assertEquals("eax", EmuArch.I386.returnRegister)
        assertEquals(4, EmuArch.ARM32.maxArgs)
        assertTrue(EmuArch.ARM32.argumentHint.contains("r0..r3"))
        assertTrue(EmuArch.X86_64.argumentHint.contains("rdi"))
    }

    @Test
    fun `elf info exposes its instruction set`() {
        assertEquals(EmuArch.ARM32, ElfInfo(e_machine = 40).emuArch)
        assertEquals(EmuArch.X86_64, ElfInfo(e_machine = 62).emuArch)
    }

    @Test
    fun `trace starts from a register the abi has`() {
        assertEquals("x0", EmuArch.of(183).traceRegister)
        assertEquals("r0", EmuArch.of(40).traceRegister)
        assertEquals("rdi", EmuArch.of(62).traceRegister)
        assertEquals("eax", EmuArch.of(3).traceRegister)
        // No image yet: AArch64's x0, which the empty dialog tolerates.
        assertEquals("x0", EmuArch.UNKNOWN.traceRegister)
    }
}
