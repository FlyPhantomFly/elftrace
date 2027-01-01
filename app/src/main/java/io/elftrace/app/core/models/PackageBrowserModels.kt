package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/** One earlier or current certificate of a rotated signing key. */
data class LineageSigner(
    val sha256: String = "",
    val capabilities: List<String> = emptyList()
)

/** What the engine found out about a package's signature. */
data class PackageSigning(
    val schemes: List<String> = emptyList(),
    @SerializedName("signer_sha256") val signerSha256: String? = null,
    val lineage: List<LineageSigner> = emptyList(),
    val verified: Boolean = false,
    val verdict: String = "",
    @SerializedName("verification_error") val verificationError: String? = null,
    val error: String? = null
)

/** A product recognized by the name of a file it ships. */
data class PackageFingerprint(
    val name: String = "",
    val kind: String = "",
    val evidence: String = ""
)

data class PackageDex(
    val name: String = "",
    val size: Long = 0,
    val version: String? = null,
    val classes: Long = 0,
    val methods: Long = 0,
    val strings: Long = 0,
    @SerializedName("checksum_ok") val checksumOk: Boolean = true,
    @SerializedName("signature_ok") val signatureOk: Boolean = true
)

data class PackageLibrary(
    val name: String = "",
    val abi: String = "",
    val size: Long = 0,
    /** The APK on disk that holds it; filled in by [mergePackageSummaries]. */
    @Transient val apkPath: String = ""
)

data class PackageManifest(
    val label: String? = null,
    val launcher: String? = null,
    val surface: List<String> = emptyList()
)

/** What `apkInfo0` returns for one APK or split bundle. */
data class PackageSummary(
    val path: String = "",
    @SerializedName("package") val packageName: String? = null,
    @SerializedName("version_name") val versionName: String? = null,
    @SerializedName("version_code") val versionCode: Long? = null,
    @SerializedName("min_sdk") val minSdk: Long? = null,
    @SerializedName("target_sdk") val targetSdk: Long? = null,
    @SerializedName("hermes_files") val hermesFiles: List<String> = emptyList(),
    val dex: List<PackageDex> = emptyList(),
    val libraries: List<PackageLibrary> = emptyList(),
    val signing: PackageSigning = PackageSigning(),
    val fingerprints: List<PackageFingerprint> = emptyList(),
    val splits: List<String> = emptyList(),
    val anomalies: List<String> = emptyList(),
    val manifest: PackageManifest? = null,
    @SerializedName("manifest_error") val manifestError: String? = null,
    val error: String? = null,
    /** [hermesFiles] with the APK that holds each; from [mergePackageSummaries]. */
    @Transient val bundles: List<PackageLibrary> = emptyList()
)

/**
 * One view of an app whose splits are separate files, as an installed app has
 * them: the base (the first path) answers for the identity and the signer, and
 * the rest add their code, libraries and problems under their own file name. A
 * split that is unsigned, or signed by someone else, spoils the verdict,
 * exactly as the engine judges a split bundle. It stays `unsupported` while
 * nothing is wrong except signatures the engine cannot check.
 */
fun mergePackageSummaries(parts: List<PackageSummary>): PackageSummary {
    val base = parts.first()
    val named = parts.map { part ->
        val file = part.path.substringAfterLast('/')
        part to { text: String -> if (parts.size == 1) text else "$file: $text" }
    }
    val problem = named.firstNotNullOfOrNull { (part, prefix) ->
        when {
            !part.signing.verified ->
                prefix(part.signing.verificationError ?: part.signing.error ?: part.signing.verdict)
            part.signing.signerSha256 != base.signing.signerSha256 ->
                prefix("signed with a different certificate than the base")
            else -> null
        }
    }
    val signing = if (parts.size == 1 || problem == null) {
        base.signing
    } else {
        base.signing.copy(
            verified = false,
            verdict = when {
                parts.all {
                    (it.signing.verified || it.signing.verdict == "unsupported") &&
                        it.signing.signerSha256 == base.signing.signerSha256
                } -> "unsupported"
                base.signing.verified || base.signing.verdict == "unsupported" -> "unverified"
                else -> base.signing.verdict
            },
            verificationError = problem,
            lineage = emptyList()
        )
    }
    return base.copy(
        signing = signing,
        dex = named.flatMap { (part, _) ->
            val file = part.path.substringAfterLast('/')
            part.dex.map { if (parts.size == 1) it else it.copy(name = "$file!/${it.name}") }
        },
        libraries = parts.flatMap { part -> part.libraries.map { it.copy(apkPath = part.path) } }
            .sortedWith(compareBy({ it.abi }, { it.name })),
        bundles = parts.flatMap { part ->
            part.hermesFiles.map { PackageLibrary(name = it, apkPath = part.path) }
        },
        fingerprints = parts.flatMap { it.fingerprints }.distinctBy { it.name to it.kind },
        splits = if (parts.size == 1) base.splits else parts.map { it.path.substringAfterLast('/') },
        anomalies = named.flatMap { (part, prefix) -> part.anomalies.map(prefix) }
    )
}

/** A class as `class_defs` declares it; the member lists come with one class. */
data class DexClass(
    val dex: String = "",
    @SerializedName("class") val descriptor: String = "",
    val access: String = "",
    val superclass: String? = null,
    val interfaces: List<String> = emptyList(),
    @SerializedName("source_file") val sourceFile: String? = null,
    val fields: Int = 0,
    val methods: Int = 0,
    @SerializedName("field_list") val fieldList: List<DexField> = emptyList(),
    @SerializedName("method_list") val methodList: List<DexMethod> = emptyList()
)

data class DexField(
    val name: String = "",
    val type: String = "",
    val access: String = ""
)

data class DexMethod(
    val name: String = "",
    val signature: String = "",
    val access: String = "",
    @SerializedName("code_bytes") val codeBytes: Long = 0
) {
    val isNative: Boolean get() = access.split(' ').contains("native")
}

data class DexInstruction(
    val offset: Int = 0,
    val mnemonic: String = "",
    val operands: String = ""
)

/** One page of a method's bytecode. */
data class DexCode(
    @SerializedName("class") val descriptor: String = "",
    val name: String = "",
    val signature: String = "",
    val access: String = "",
    val dex: String = "",
    val registers: Int = 0,
    val total: Int = 0,
    val truncated: Boolean = false,
    val instructions: List<DexInstruction> = emptyList(),
    val handlers: List<String> = emptyList(),
    val error: String? = null
)

data class DexString(
    val dex: String = "",
    val index: Int = 0,
    val value: String = ""
)

/** One instruction that uses the searched string, method, field or type. */
data class DexReference(
    val dex: String = "",
    @SerializedName("class") val descriptor: String = "",
    val method: String = "",
    val signature: String = "",
    val offset: Int = 0,
    val mnemonic: String = "",
    val target: String = ""
)

/**
 * One change to a method's bytecode, in the engine's words: [kind] is
 * `return` ([value]), `constant` ([at] and [value]) or `branch` ([at]).
 */
data class DexEdit(
    val dex: String,
    @SerializedName("class") val descriptor: String,
    val method: String,
    val signature: String,
    val kind: String,
    val at: Int? = null,
    val value: String? = null,
    val smali: String? = null,
    val position: String? = null,
    val target: String? = null
) {
    /** What it does, for a list. */
    val label: String
        get() = when (kind) {
            "return" -> if (value.isNullOrEmpty()) "Return at once" else "Return $value"
            "constant" -> "%04x: load $value".format(at ?: 0)
            "branch" -> "%04x: opposite condition".format(at ?: 0)
            "body" -> "Replace the body"
            "call" -> "Call ${target.orEmpty()} at ${position.orEmpty()}"
            "add_method" -> "Add a method"
            "add_field" -> "Add a field"
            "add_class" -> "Add a class"
            else -> kind
        }

    /** The method (or class) it changes, for a list. */
    val where: String
        get() {
            val owner = descriptor.removePrefix("L").removeSuffix(";").replace('/', '.')
            return if (method.isEmpty()) owner.ifEmpty { dex } else "$owner.$method"
        }
}

/** What a [DexEdit] replaces and with what, as `offset  instruction` lines. */
data class DexEditPreview(
    val dex: String = "",
    val offset: Int = 0,
    val before: List<String> = emptyList(),
    val after: List<String> = emptyList()
)
