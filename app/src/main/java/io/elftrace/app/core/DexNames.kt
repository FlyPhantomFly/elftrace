package io.elftrace.app.core

/**
 * DEX names in the form a reader of Java or Kotlin expects. The engine speaks
 * descriptors (`Lcom/example/Foo;`, `(I[B)V`); everything the package screen
 * shows goes through here, and everything it asks for stays a descriptor.
 */
object DexNames {
    /** `Lcom/example/Foo;` -> `com.example.Foo`; other text is returned as is. */
    fun className(descriptor: String): String =
        if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
            descriptor.substring(1, descriptor.length - 1).replace('/', '.')
        } else {
            descriptor
        }

    /** `Lcom/example/Foo$Bar;` -> `Foo$Bar`. */
    fun simpleName(descriptor: String): String = className(descriptor).substringAfterLast('.')

    /** `Lcom/example/Foo;` -> `com.example`; empty for the default package. */
    fun packageName(descriptor: String): String =
        className(descriptor).substringBeforeLast('.', "")

    /** A type as source code writes it: `[Ljava/lang/String;` -> `String[]`. */
    fun type(descriptor: String): String {
        val dimensions = descriptor.takeWhile { it == '[' }.length
        val element = when (val inner = descriptor.drop(dimensions)) {
            "V" -> "void"
            "Z" -> "boolean"
            "B" -> "byte"
            "S" -> "short"
            "C" -> "char"
            "I" -> "int"
            "J" -> "long"
            "F" -> "float"
            "D" -> "double"
            else -> simpleName(inner)
        }
        return element + "[]".repeat(dimensions)
    }

    /** `(ILjava/lang/String;)V` -> `(int, String): void`. */
    fun signature(signature: String): String {
        val close = signature.indexOf(')')
        if (!signature.startsWith("(") || close < 0) return signature
        val parameters = mutableListOf<String>()
        var at = 1
        while (at < close) {
            var end = at
            while (end < close && signature[end] == '[') end++
            end = if (end < close && signature[end] == 'L') {
                val semicolon = signature.indexOf(';', end)
                if (semicolon < 0 || semicolon > close) return signature
                semicolon + 1
            } else {
                end + 1
            }
            if (end > close) return signature
            parameters += type(signature.substring(at, end))
            at = end
        }
        return parameters.joinToString(", ", "(", ")") + ": " + type(signature.substring(close + 1))
    }
}

/** Something an instruction refers to that can be opened or searched for. */
data class DexTarget(val kind: Kind, val text: String) {
    enum class Kind(val wire: String) { Method("method"), Field("field"), Type("type"), Text("string") }

    /** The class the target is, or belongs to; null for a string or a primitive array. */
    val classDescriptor: String?
        get() = when (kind) {
            Kind.Text -> null
            else -> text.substringBefore("->").trimStart('[').takeIf { it.startsWith("L") }
        }

    /** Name and signature of a method target. */
    val method: Pair<String, String>?
        get() {
            if (kind != Kind.Method) return null
            val member = text.substringAfter("->", "")
            val open = member.indexOf('(')
            return if (open <= 0) null else member.substring(0, open) to member.substring(open)
        }

    /** One readable line: `Foo.bar(int): void`, `Foo.count: int`, `Foo`. */
    val label: String
        get() {
            val owner = text.substringBefore("->")
            val member = text.substringAfter("->", "")
            return when (kind) {
                Kind.Text -> "\"$text\""
                Kind.Type -> DexNames.type(text)
                Kind.Field ->
                    "${DexNames.type(owner)}.${member.substringBefore(':')}: " +
                        DexNames.type(member.substringAfter(':', ""))
                Kind.Method -> method?.let { (name, signature) ->
                    "${DexNames.type(owner)}.$name${DexNames.signature(signature)}"
                } ?: text
            }
        }

    companion object {
        private val MEMBER = Regex("""\S+->\S+""")

        /**
         * What one disassembled instruction refers to, with the registers that
         * precede it. Null when it refers to nothing, such as an addition.
         */
        fun of(mnemonic: String, operands: String): Pair<String, DexTarget>? {
            val kind = when {
                mnemonic.startsWith("const-string") -> Kind.Text
                mnemonic == "invoke-custom" || mnemonic.startsWith("invoke-custom/") -> return null
                mnemonic.startsWith("invoke-") -> Kind.Method
                FIELD.containsMatchIn(mnemonic) -> Kind.Field
                TYPES.any { mnemonic.startsWith(it) } -> Kind.Type
                else -> return null
            }
            val start = when (kind) {
                Kind.Text -> operands.indexOf('"')
                Kind.Type -> operands.lastIndexOf(", ") + 2
                else -> MEMBER.find(operands)?.range?.first ?: -1
            }
            if (start <= 1) return null
            val raw = operands.substring(start)
            val text = when (kind) {
                Kind.Text -> unquote(raw)
                Kind.Type -> raw
                // invoke-polymorphic has a call-site signature after the member.
                else -> MEMBER.find(raw)?.value?.removeSuffix(",") ?: return null
            }
            return operands.substring(0, start).trimEnd(' ', ',') to DexTarget(kind, text)
        }

        private val FIELD = Regex("^[is](get|put)")
        private val TYPES = listOf(
            "new-instance", "check-cast", "instance-of", "const-class", "new-array", "filled-new-array"
        )

        /** Undoes the escaping the engine prints a string constant with. */
        internal fun unquote(quoted: String): String {
            val text = quoted.removeSurrounding("\"")
            if ('\\' !in text) return text
            val out = StringBuilder(text.length)
            var at = 0
            while (at < text.length) {
                val c = text[at++]
                if (c != '\\' || at >= text.length) {
                    out.append(c)
                    continue
                }
                when (val escaped = text[at++]) {
                    'n' -> out.append('\n')
                    'r' -> out.append('\r')
                    't' -> out.append('\t')
                    '0' -> out.append('\u0000')
                    'u' -> {
                        val close = text.indexOf('}', at)
                        val code = text.substring(at, if (close < 0) at else close)
                            .removePrefix("{").toIntOrNull(16)
                        if (code != null && Character.isValidCodePoint(code)) {
                            out.appendCodePoint(code)
                            at = close + 1
                        } else {
                            out.append("\\u")
                        }
                    }
                    else -> out.append(escaped)
                }
            }
            return out.toString()
        }
    }
}
