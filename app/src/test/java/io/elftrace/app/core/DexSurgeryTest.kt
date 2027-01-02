package io.elftrace.app.core

import com.v7878.dex.DexConstants
import com.v7878.dex.DexIO
import com.v7878.dex.DexVersion
import com.v7878.dex.Opcode
import com.v7878.dex.ReadOptions
import com.v7878.dex.WriteOptions
import com.v7878.dex.immutable.ClassDef
import com.v7878.dex.immutable.Dex
import com.v7878.dex.immutable.MethodDef
import com.v7878.dex.immutable.TypeId
import com.v7878.dex.immutable.bytecode.Instruction
import com.v7878.dex.immutable.bytecode.InstructionN1c
import com.v7878.dex.immutable.bytecode.InstructionN1i
import com.v7878.dex.immutable.bytecode.InstructionNv5c
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DexSurgeryTest {
    private fun fixture(): ByteArray =
        File("../elftrace-core/tests/fixtures/dexpatch/gate.dex").readBytes()

    private fun read(bytes: ByteArray, api: Int = 34): List<ClassDef> {
        val ro = ReadOptions.defaultOptions()
            .withTargetApi(api)
            .withTargetForArt(true)
            .withOdexInstructions(true)
        return DexIO.readCache(ro, bytes, 0, 0, 0).classes
    }

    private fun method(classes: List<ClassDef>, name: String): MethodDef =
        classes.first { it.type.name == "Gate" }.methods.first { it.name == name }

    private fun offsets(m: MethodDef): List<Pair<Int, Instruction>> {
        var at = 0
        return m.implementation.instructions.map { insn ->
            val pair = at to insn
            at += insn.unitCount
            pair
        }
    }

    private fun compiled(bytes: ByteArray): ByteArray = bytes

    @Test
    fun rewrite_round_trip_preserves_the_dex() {
        val original = fixture()
        val out = DexSurgery.rewrite(original)
        val before = read(original)
        val after = read(out)
        assertEquals(before.map { it.type.name }.sorted(), after.map { it.type.name }.sorted())
        assertEquals(
            before.sumOf { it.methods.size() },
            after.sumOf { it.methods.size() }
        )
        val beforeSmali = before.first().methods.map { com.v7878.dex.smali.SmaliIO.printMethod(it) }
        val afterSmali = after.first().methods.map { com.v7878.dex.smali.SmaliIO.printMethod(it) }
        assertEquals(
            beforeSmali.map { it.lines().filter { l -> l.contains("const") || l.contains("return") || l.contains("invoke") || l.contains("if-") } },
            afterSmali.map { it.lines().filter { l -> l.contains("const") || l.contains("return") || l.contains("invoke") || l.contains("if-") } }
        )
    }

    @Test
    fun constant_widens_to_const_and_adds_a_new_string() {
        val image = fixture()
        val limit = method(read(image), "limit")
        val at = offsets(limit).first { it.second.opcode == Opcode.CONST_16 }.first
        val edit = """[{"kind":"constant","class":"Gate","method":"limit","signature":"()I","at":$at,"value":"305419896"}]"""
        val parts = DexSurgery.apply(image, edit)
        assertEquals(1, parts.size)
        val out = parts[0]
        val changed = method(read(out), "limit")
        val insn = offsets(changed).first { it.first == at }.second
        assertEquals(Opcode.CONST, insn.opcode)

        val host = method(read(image), "host")
        val stringAt = offsets(host).first { it.second is InstructionN1c }.first
        val longText = "new string not in the original table " + "x".repeat(120)
        val parts2 = DexSurgery.apply(image, """[{"kind":"constant","class":"Gate","method":"host","signature":"()Ljava/lang/String;","at":$stringAt,"value":"$longText"}]""")
        val host2 = method(read(parts2[0]), "host")
        val ins = offsets(host2).first { it.second is InstructionN1c }.second as InstructionN1c
        assertEquals(Opcode.CONST_STRING, ins.opcode)
        assertEquals(longText, ins.reference1)
        val strings = DexIO.readCache(
            ReadOptions.defaultOptions().withTargetApi(34).withTargetForArt(true).withOdexInstructions(true),
            parts2[0], 0, 0, 0
        ).strings
        assertTrue(strings.contains(longText))
    }

    @Test
    fun branch_flip_changes_the_condition() {
        val image = fixture()
        val mode = method(read(image), "mode")
        val at = offsets(mode).first { it.second.opcode.name.startsWith("IF_") }.first
        val out = DexSurgery.apply(image, """[{"kind":"branch","class":"Gate","method":"mode","signature":"(I)Ljava/lang/String;","at":$at}]""")[0]
        val insn = offsets(method(read(out), "mode")).first { it.first == at }.second
        assertTrue(insn.opcode.name, insn.opcode.name == "IF_GT" || insn.opcode.name == "IF_LT" || insn.opcode.name == "IF_LE")
        assertTrue(insn.opcode.name == "IF_GT")
    }

    @Test
    fun return_constant_handles_strings_and_numbers() {
        val image = fixture()
        val edits = """[
            {"kind":"return","class":"Gate","method":"limit","signature":"()I","value":"42"},
            {"kind":"return","class":"Gate","method":"host","signature":"()Ljava/lang/String;","value":"hello"},
            {"kind":"return","class":"Gate","method":"since","signature":"()J","value":"1700000000000"},
            {"kind":"return","class":"Gate","method":"licensed","signature":"(I)Z","value":"true"}
        ]"""
        val out = DexSurgery.apply(image, edits)[0]
        val classes = read(out)
        assertTrue(offsets(method(classes, "host")).any { it.second is InstructionN1c && (it.second as InstructionN1c).reference1 == "hello" })
        assertTrue(offsets(method(classes, "limit")).any { it.second.opcode == Opcode.RETURN })
        assertTrue(offsets(method(classes, "licensed")).any { it.second.opcode == Opcode.RETURN })
        assertTrue(offsets(method(classes, "since")).any { it.second.opcode == Opcode.RETURN_WIDE })
    }

    @Test
    fun body_replacement_and_added_members_and_call_insertion() {
        val image = fixture()
        val body = ".registers 1\nconst/16 v0, 0x2a\nreturn v0"
        val addMethod = """.method public static hook()V
            .registers 0
            return-void
        .end method
        """.trimIndent()
        val addField = ".field public static final TAG:I = 0x7"
        val addClass = """.class public Lp/Extra;
            .super Ljava/lang/Object;
            .method public static id()I
                .registers 1
                const/4 v0, 0x5
                return v0
            .end method
        """.trimIndent()
        val edits = """[
            {"kind":"body","class":"Gate","method":"limit","signature":"()I","smali":${com.google.gson.Gson().toJson(body)}},
            {"kind":"add_method","class":"Gate","smali":${com.google.gson.Gson().toJson(addMethod)}},
            {"kind":"add_field","class":"Gate","smali":${com.google.gson.Gson().toJson(addField)}},
            {"kind":"add_class","smali":${com.google.gson.Gson().toJson(addClass)}},
            {"kind":"call","class":"Gate","method":"limit","signature":"()I","position":"start","target":"LGate;->hook()V"},
            {"kind":"call","class":"Gate","method":"mode","signature":"(I)Ljava/lang/String;","position":"returns","target":"LGate;->hook()V"}
        ]"""
        val out = DexSurgery.apply(image, edits)[0]
        val classes = read(out)
        val gate = classes.first { it.type.name == "Gate" }
        assertTrue(gate.methods.any { it.name == "hook" && it.proto.descriptor == "()V" })
        assertTrue(gate.fields.any { it.name == "TAG" })
        val extra = classes.firstOrNull { it.type.name == "p.Extra" }
        assertNotNull(extra)
        val limitIns = offsets(method(classes, "limit")).map { it.second }
        assertEquals(Opcode.INVOKE_STATIC, limitIns.first().opcode)
        val calls = offsets(method(classes, "mode")).map { it.second }.filterIsInstance<InstructionNv5c>()
            .filter { it.opcode == Opcode.INVOKE_STATIC }
        assertEquals(2, calls.size)
    }

    @Test
    fun adding_classes_splits_when_the_method_table_is_full() {
        val big = TypeId.of("Lp/Big;")
        val methods = ArrayList<MethodDef>()
        for (i in 0 until 65500) {
            methods += MethodDef.of(
                "m$i", TypeId.V, emptyList(),
                DexConstants.ACC_PUBLIC or DexConstants.ACC_ABSTRACT,
                0, null, emptyList()
            )
        }
        val cls = ClassDef.of(
            big, DexConstants.ACC_PUBLIC or DexConstants.ACC_ABSTRACT, TypeId.OBJECT,
            emptyList(), null, emptyList(), methods, emptyList()
        )
        val opts = WriteOptions.defaultOptions()
            .withDexVersion(DexVersion.DEX037)
            .withTargetApi(24)
            .withTargetForArt(true)
        val base = DexIO.write(opts, Dex.raw(listOf(cls)))
        val sb = StringBuilder(".class public interface Lp/Extra;\n.super Ljava/lang/Object;\n")
        for (i in 0 until 100) sb.append(".method public abstract x$i()V\n.end method\n")
        val smali = sb.toString()
        val gson = com.google.gson.Gson()
        val edit = """[{"kind":"add_class","smali":${gson.toJson(smali)}}]"""
        val parts = DexSurgery.apply(base, edit)
        assertEquals(2, parts.size)
        val count = parts.sumOf { part -> read(part).sumOf { it.methods.size() } }
        assertEquals(65600, count)
    }

    @Test
    fun return_keeps_the_parameter_registers() {
        val image = fixture()
        val many = """.method public static many(IIIIII)Ljava/lang/String;
            .registers 7
            const/4 v0, 0x0
            return-object v0
        .end method
        """.trimIndent()
        val gson = com.google.gson.Gson()
        val added = DexSurgery.apply(image, """[{"kind":"add_method","class":"Gate","smali":${gson.toJson(many)}}]""")[0]
        val out = DexSurgery.apply(added, """[{"kind":"return","class":"Gate","method":"many","signature":"(IIIIII)Ljava/lang/String;","value":"null"}]""")[0]
        val method = read(out).first { it.type.name == "Gate" }.methods.first {
            it.name == "many" && it.proto.descriptor == "(IIIIII)Ljava/lang/String;"
        }
        assertEquals(7, method.implementation.registerCount)
        assertTrue(offsets(method).any { it.second is InstructionN1i && it.second.opcode == Opcode.CONST_4 })
    }

    @Test
    fun preview_and_smali_show_the_changes() {
        val image = fixture()
        val limit = method(read(image), "limit")
        val at = offsets(limit).first { it.second.opcode == Opcode.CONST_16 }.first
        val preview = DexSurgery.preview(image, """{"kind":"constant","class":"Gate","method":"limit","signature":"()I","at":$at,"value":"42"}""")
        assertTrue(preview.contains("0000"))
        val smali = DexSurgery.methodSmali(image, "Gate", "limit", "()I")
        assertTrue(smali.contains("const/16"))
    }
}
