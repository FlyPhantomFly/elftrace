package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/**
 * Switches on a package's manifest before Rebuild App.
 * `null` means Keep (leave as declared); `true`/`false` set the switch's value.
 * For [exported], `true` exports every component and `false` unexports every
 * component. Kept only until another package is opened or the sheet closes.
 */
data class ManifestEdits(
    @SerializedName("debuggable") val debuggable: Boolean? = null,
    @SerializedName("cleartext") val cleartext: Boolean? = null,
    @SerializedName("exported") val exported: Boolean? = null,
    @SerializedName("trust_user_certs") val trustUserCerts: Boolean? = null
) {
    val isEmpty: Boolean
        get() = debuggable == null && cleartext == null && exported == null && trustUserCerts == null

    val setCount: Int
        get() = listOfNotNull(debuggable, cleartext, exported, trustUserCerts).size
}

/** What a [ManifestEdits] changes, computed by the engine before anything is written. */
data class ManifestDiff(
    @SerializedName("lines") val lines: List<String> = emptyList(),
    @SerializedName("notes") val notes: List<String> = emptyList()
)
