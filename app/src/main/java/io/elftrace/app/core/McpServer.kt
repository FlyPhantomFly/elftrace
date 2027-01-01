package io.elftrace.app.core

import android.Manifest
import android.content.Context
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.annotation.VisibleForTesting
import androidx.core.content.edit
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Settings and helpers for the in-app MCP server.
 *
 * The token is generated once and kept in SharedPreferences, long, random and
 * stable across app restarts. It is required by default, on loopback too: any
 * app on the phone can connect there, and would otherwise read and write the
 * home folder without holding a storage permission. Other devices are let in
 * by a switch of their own, which needs the token.
 */
object McpServer {
    const val DEFAULT_PORT = 8765

    /** Lowest port the user may pick: privileged ports need root. */
    const val MIN_PORT = 1024
    const val MAX_PORT = 65535

    /** Where the AI reads and writes until the user picks another folder. */
    const val DEFAULT_HOME_FOLDER = "/storage/emulated/0/ELFTrace"

    private const val PREFS = "mcp_server"
    private const val KEY_TOKEN = "token"
    private const val KEY_PORT = "port"
    private const val KEY_TOKEN_REQUIRED = "token_required"
    private const val KEY_LAN = "lan"
    private const val KEY_HOME_FOLDER = "home_folder"
    private const val KEY_READ_ONLY = "read_only"

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // The dialog and the service both ask: one caller at a time, so two cannot
    // each make a first token and keep a different one.
    @Synchronized
    fun token(context: Context): String {
        val p = prefs(context)
        readToken(p)?.let { return it }
        val token = newToken()
        writeToken(p, token)
        return token
    }

    @Synchronized
    fun regenerateToken(context: Context): String {
        val token = newToken()
        writeToken(prefs(context), token)
        return token
    }

    private fun newToken(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    // The token is stored AES-GCM encrypted with an Android Keystore key, so a
    // copy of the settings file does not give it away. Root on the phone can
    // still use the key as the app. A token stored in the clear by an earlier
    // version is encrypted on first read; if the Keystore fails, the token is
    // kept in the clear so the server still has one.
    private const val KEY_TOKEN_IV = "token_iv"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "elftrace_mcp_token"

    /** The key the token is encrypted with. A JVM test has no Android Keystore. */
    @VisibleForTesting
    internal var tokenKey: () -> SecretKey = ::keystoreKey

    private fun keystoreKey(): SecretKey {
        val keystore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keystore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let {
            return it.secretKey
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    private fun readToken(p: SharedPreferences): String? {
        val stored = p.getString(KEY_TOKEN, null)?.takeIf { it.isNotEmpty() } ?: return null
        val iv = p.getString(KEY_TOKEN_IV, null)
        if (iv == null) {
            writeToken(p, stored)
            return stored
        }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                tokenKey(),
                GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP))
            )
            String(cipher.doFinal(Base64.decode(stored, Base64.NO_WRAP)), Charsets.UTF_8)
                .takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun writeToken(p: SharedPreferences, token: String) {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, tokenKey())
            val encrypted = cipher.doFinal(token.toByteArray(Charsets.UTF_8))
            p.edit {
                putString(KEY_TOKEN, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                putString(KEY_TOKEN_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            }
        } catch (_: Exception) {
            p.edit { putString(KEY_TOKEN, token).remove(KEY_TOKEN_IV) }
        }
    }

    fun port(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getInt(KEY_PORT, DEFAULT_PORT)

    /** False only when the user turned the barrier off in the dialog's settings. */
    fun tokenRequired(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_TOKEN_REQUIRED, true)

    fun setTokenRequired(context: Context, required: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putBoolean(KEY_TOKEN_REQUIRED, required) }
    }

    fun setLanEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putBoolean(KEY_LAN, enabled) }
    }

    /** API level used for the runtime-permission checks; tests can change it. */
    @VisibleForTesting
    internal var apiLevel: () -> Int = { Build.VERSION.SDK_INT }

    /** API 37 and newer gate connections from other devices behind a grant. */
    fun localNetworkPermissionRequired(sdk: Int): Boolean = sdk >= 37

    fun needsLocalNetworkPermission(): Boolean = localNetworkPermissionRequired(apiLevel())

    fun hasLocalNetworkPermission(context: Context): Boolean =
        !needsLocalNetworkPermission() ||
            context.checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") ==
            PackageManager.PERMISSION_GRANTED

    /** True when the server only allows read/analysis tools and refuses writes. */
    fun readOnly(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_READ_ONLY, false)

    fun setReadOnly(context: Context, readOnly: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putBoolean(KEY_READ_ONLY, readOnly) }
        runCatching { JNIBridge.setMcpReadOnly(readOnly) }
    }

    fun setPort(context: Context, port: Int) {
        require(isValidPort(port)) { "port must be $MIN_PORT..$MAX_PORT" }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putInt(KEY_PORT, port) }
    }

    fun isValidPort(port: Int): Boolean = port in MIN_PORT..MAX_PORT

    /**
     * The folder the AI may read and write. Everything outside it is denied by
     * the engine, so this is the one place the user has to grant.
     */
    fun homeFolder(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_HOME_FOLDER, null)
            ?.let(::normalizeHomeFolder)
            ?.takeIf { it.isNotEmpty() }
            ?: DEFAULT_HOME_FOLDER

    fun setHomeFolder(context: Context, folder: String) {
        val path = normalizeHomeFolder(folder)
        require(isValidHomeFolder(path)) { "home folder must be an absolute path without '..'" }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putString(KEY_HOME_FOLDER, path) }
    }

    /** `~` is the phone's shared storage root; trailing slashes are dropped. */
    fun normalizeHomeFolder(folder: String): String {
        // Trim first: " ~/x" (a pasted value) used to skip the `~` expansion.
        val trimmed = folder.trim()
        val expanded = when {
            trimmed == "~" -> "/storage/emulated/0"
            trimmed.startsWith("~/") -> "/storage/emulated/0/" + trimmed.substring(2)
            else -> trimmed
        }
        return expanded.trimEnd('/')
    }

    fun isValidHomeFolder(folder: String): Boolean =
        folder.startsWith("/") &&
            folder.length > 1 &&
            !folder.split('/').contains("..")

    /**
     * Android 11+ gates shared storage behind the all-files grant, which has no
     * runtime dialog: the settings row opens the system screen for it.
     */
    fun hasAllFilesAccess(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Robolectric's Environment stub throws here instead of answering,
            // and a dialog must never crash over a permission probe.
            runCatching { Environment.isExternalStorageManager() }.getOrDefault(false)
        } else {
            context.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }

    /** The token to hand the native server: empty means "no auth". */
    fun activeToken(context: Context): String =
        if (tokenRequired(context)) token(context) else ""

    /**
     * Where the listener binds: loopback (clients on this phone, or a computer
     * through `adb forward`) until the user lets other devices in.
     */
    fun bindHost(context: Context): String =
        if (lanEnabled(context)) "0.0.0.0" else "127.0.0.1"

    /**
     * Whether other devices can reach the server with the current settings.
     * Never without the token: anyone on the same Wi-Fi could then read and
     * write the home folder. Up to 3.4.0 turning the token on also opened the
     * LAN, so whoever did that keeps it.
     */
    fun lanEnabled(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return tokenRequired(context) &&
            prefs.getBoolean(KEY_LAN, prefs.contains(KEY_TOKEN_REQUIRED)) &&
            hasLocalNetworkPermission(context)
    }

    /**
     * Wi-Fi and USB tethering first: those are the interfaces another device can
     * actually reach. Mobile data is skipped outright, because carrier-grade NAT
     * hands out 10.x addresses that look site-local but route nowhere else.
     */
    fun lanAddress(): String? = try {
        NetworkInterface.getNetworkInterfaces()
            .asSequence()
            .filter { it.isUp && !it.isLoopback }
            .filterNot { isCellularInterface(it.name) }
            .sortedBy { interfaceRank(it.name) }
            .flatMap { it.inetAddresses.asSequence() }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { it.isSiteLocalAddress }
            ?.hostAddress
    } catch (_: Exception) {
        null
    }

    /** URL for an MCP client running on this same phone. */
    fun localUrl(context: Context, port: Int = port(context)): String = "http://127.0.0.1:$port/mcp"

    /**
     * The address to give a client: the LAN address when the server accepts the
     * LAN, the loopback address otherwise. The explicit parameters let the
     * settings panel preview the URL being edited before it is saved.
     */
    fun clientUrl(
        context: Context,
        port: Int = port(context),
        requireToken: Boolean = tokenRequired(context),
        allowLan: Boolean = lanEnabled(context)
    ): String {
        if (!(requireToken && allowLan)) return localUrl(context, port)
        val host = lanAddress() ?: "127.0.0.1"
        return "http://$host:$port/mcp"
    }

    /**
     * Ready-to-paste JSON for clients that take a whole MCP server block
     * (Cursor, Cline, Gemini CLI, Cherry Studio, VS Code Copilot and others).
     * A non-empty [token] adds the Authorization header.
     */
    fun clientConfigJson(url: String, token: String?): String {
        val auth = token?.trim()?.takeIf { it.isNotEmpty() }
        return buildString {
            appendLine("{")
            appendLine("  \"mcpServers\": {")
            appendLine("    \"elftrace\": {")
            appendLine("      \"type\": \"http\",")
            if (auth == null) {
                appendLine("      \"url\": \"${jsonEscape(url)}\"")
            } else {
                appendLine("      \"url\": \"${jsonEscape(url)}\",")
                appendLine("      \"headers\": {")
                appendLine("        \"Authorization\": \"Bearer ${jsonEscape(auth)}\"")
                appendLine("      }")
            }
            appendLine("    }")
            appendLine("  }")
            append("}")
        }
    }

    /**
     * The same server block for clients that read a URL-only form (`"url"` plus
     * an optional `"headers"` map), kept separate so a client that rejects
     * unknown keys can be given the minimal shape.
     */
    fun clientUrlConfigJson(url: String, token: String?): String {
        val auth = token?.trim()?.takeIf { it.isNotEmpty() }
        val headers = if (auth == null) {
            ""
        } else {
            ",\n      \"headers\": {\n        \"Authorization\": \"Bearer ${jsonEscape(auth)}\"\n      }"
        }
        return "{\n  \"url\": \"${jsonEscape(url)}\"$headers\n}"
    }

    /** Running calls and open sessions of the in-app server (empty when off). */
    fun activity(): io.elftrace.app.core.models.McpActivity = try {
        io.elftrace.app.core.models.McpActivity.fromStatus(JNIBridge.mcpStatus())
    } catch (_: Throwable) {
        io.elftrace.app.core.models.McpActivity()
    }

    /** Whether the native server is running in this process. */
    fun isRunning(): Boolean = try {
        JNIBridge.mcpStatus().contains("\"running\":true")
    } catch (_: Throwable) {
        false
    }

    /**
     * The listener state as a flow, so every open switch follows the service
     * instead of polling. The service publishes on start and when it is
     * destroyed; its stop call publishes before the teardown runs, because a
     * switch that waits for `onDestroy` can stay on a server already gone.
     */
    private val _runningState = MutableStateFlow(false)
    val runningState: StateFlow<Boolean> = _runningState.asStateFlow()

    /** Publishes [running] to every collector of [runningState]. */
    internal fun publishRunning(running: Boolean) {
        _runningState.value = running
    }

    /** Why the last start failed, or null after a successful start. */
    @Volatile
    var lastStartError: String? = null
        private set

    internal fun publishStartError(error: String?) {
        lastStartError = error
    }

    /** Reads the native listener and publishes what it reports. */
    fun syncRunning(): Boolean {
        val up = isRunning()
        _runningState.value = up
        return up
    }
}

/** Lower is better: a Wi-Fi or tethering address is one another device can reach. */
internal fun interfaceRank(name: String): Int = when {
    name.startsWith("wlan") || name.startsWith("swlan") || name.startsWith("ap") -> 0
    name.startsWith("eth") || name.startsWith("rndis") || name.startsWith("usb") -> 1
    else -> 2
}

/**
 * Mobile-data interfaces are excluded rather than ranked: their carrier-grade
 * NAT addresses are site-local but only exist inside the carrier's network.
 */
internal fun isCellularInterface(name: String): Boolean =
    listOf("rmnet", "rev_rmnet", "ccmni", "pdp", "clat", "dummy", "v4-rmnet")
        .any { name.startsWith(it) }

/** Escapes the characters that may appear in a URL or token inside JSON. */
internal fun jsonEscape(value: String): String = buildString {
    for (ch in value) {
        when (ch) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (ch < ' ') append("\\u%04x".format(ch.code)) else append(ch)
        }
    }
}
