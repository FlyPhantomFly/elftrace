package io.elftrace.app.core

import android.content.Context
import java.io.File

/**
 * Hands the native engine the directories only the app can name: the Ghidra
 * processor specs (shipped as assets, unpacked once), a scratch dir for the
 * image the decompiler loads, the bundled plugin manifests and the bundled
 * signature libraries.
 *
 * Both the activity and the MCP service call [ensureInstalled]. In 2.0.0 only
 * MainActivity did, so a server started by the service in a process where the
 * activity never ran decompiled with the in-house fallback instead of Ghidra,
 * and `list_plugins` / `run_plugin <id>` found no plugins directory at all.
 */
object NativeBackend {
    @Volatile private var installed = false

    /**
     * Unpacks what is missing and registers the directories. Cheap after the
     * first call in a process; safe to call from any thread.
     */
    @Synchronized
    fun ensureInstalled(context: Context) {
        if (installed) return
        val app = context.applicationContext
        val specDir = unpack(app, "sleigh", File(app.filesDir, "sleigh"), refresh = false)
        JNIBridge.setBackendDirs(specDir?.absolutePath, app.cacheDir.absolutePath)
        // Plugins are refreshed on every start: an app update may change a
        // built-in manifest, and a stale copy would keep the old rules.
        val pluginDir = unpack(app, "plugins", File(app.filesDir, "plugins"), refresh = true)
        JNIBridge.setPluginsDir(pluginDir?.absolutePath)
        // Signature libraries for identify_functions (libc++ and friends from
        // several NDK releases); refreshed for the same reason as plugins.
        val signatureDir =
            unpack(app, "signatures", File(app.filesDir, "signatures"), refresh = true)
        JNIBridge.setSignaturesDir(signatureDir?.absolutePath)
        installed = true
    }

    /**
     * Copies every file of the asset folder [asset] into [target]. Returns the
     * folder when it holds the complete set, `null` otherwise: the decompiler
     * throws while opening an architecture from a partial spec set.
     */
    private fun unpack(context: Context, asset: String, target: File, refresh: Boolean): File? {
        val names = runCatching { context.assets.list(asset)?.toList() ?: emptyList() }
            .getOrDefault(emptyList())
        if (names.isEmpty()) return null
        if (refresh || !names.all { File(target, it).isFile }) {
            runCatching {
                target.mkdirs()
                names.forEach { name ->
                    val out = File(target, name)
                    val tmp = File(target, "$name.tmp")
                    context.assets.open("$asset/$name").use { input ->
                        tmp.outputStream().use { output -> input.copyTo(output) }
                    }
                    // Rename so a reader never sees a half-written file.
                    if (!tmp.renameTo(out)) tmp.delete()
                }
            }
        }
        return target.takeIf { names.all { File(target, it).isFile } }
    }
}
