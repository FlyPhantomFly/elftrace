package io.elftrace.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DexNamesTest {
    @Test
    fun descriptorsReadLikeSource() {
        assertEquals("com.example.Foo\$Bar", DexNames.className("Lcom/example/Foo\$Bar;"))
        assertEquals("Foo\$Bar", DexNames.simpleName("Lcom/example/Foo\$Bar;"))
        assertEquals("com.example", DexNames.packageName("Lcom/example/Foo;"))
        assertEquals("", DexNames.packageName("La;"))
        assertEquals("String[][]", DexNames.type("[[Ljava/lang/String;"))
        assertEquals("(int, String, byte[]): void", DexNames.signature("(ILjava/lang/String;[B)V"))
        assertEquals("(): Object[]", DexNames.signature("()[Ljava/lang/Object;"))
    }

    @Test
    fun aDamagedSignatureIsShownAsItIs() {
        for (bad in listOf("", "(", "(Ljava/lang/String", "(Lx)V", "([)V", "<bad index>")) {
            assertEquals(bad, DexNames.signature(bad))
        }
    }

    private fun target(mnemonic: String, operands: String) = DexTarget.of(mnemonic, operands)

    @Test
    fun instructionsNameWhatTheyReferTo() {
        val (registers, call) = target(
            "invoke-static", "{v0, p1}, La/B;->go(I[Ljava/lang/String;)V"
        )!!
        assertEquals("{v0, p1}", registers)
        assertEquals(DexTarget(DexTarget.Kind.Method, "La/B;->go(I[Ljava/lang/String;)V"), call)
        assertEquals("go" to "(I[Ljava/lang/String;)V", call.method)
        assertEquals("La/B;", call.classDescriptor)
        assertEquals("B.go(int, String[]): void", call.label)

        val field = target("iget-object", "v0, p0, La/B;->name:Ljava/lang/String;")!!.second
        assertEquals("B.name: String", field.label)
        assertNull(field.method)

        val array = target("new-array", "v1, v0, [La/B;")!!
        assertEquals("v1, v0", array.first)
        assertEquals("La/B;", array.second.classDescriptor)
        assertNull(target("new-array", "v1, v0, [I")!!.second.classDescriptor)

        // The call-site signature after a polymorphic call is not part of it.
        val polymorphic = target(
            "invoke-polymorphic",
            "{v0, v1}, Lx/H;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (I)V"
        )!!.second
        assertEquals("Lx/H;->invoke([Ljava/lang/Object;)Ljava/lang/Object;", polymorphic.text)
        assertNull(target("add-int/lit8", "v0, v0, 1"))
        assertNull(target("invoke-custom", "{v0}, call_site@3"))
        assertNull(target("instance-of", ""))
    }

    @Test
    fun aStringConstantIsReadBackExactly() {
        val shown = """v0, "say \"hi\", C:\\dir\n\u{7}\'\u{1f600}""""
        assertEquals(
            "say \"hi\", C:\\dir\n\u0007'\uD83D\uDE00",
            target("const-string", shown)!!.second.text
        )
        assertEquals("", target("const-string/jumbo", "v0, \"\"")!!.second.text)
        // Broken escapes stay visible instead of failing.
        assertEquals("\\u{zz}", target("const-string", "v0, \"\\u{zz}\"")!!.second.text)
    }
}
