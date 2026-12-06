// SPDX-License-Identifier: GPL-3.0-or-later
package io.github.sylirre.adwarden.vpn

import android.content.Context
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Manages the embedded Zen MITM proxy binary (`libcombus_zen.so` in nativeLibraryDir).
 * Runs as a child process inheriting Combus's UID (which bypasses the VPN tunnel),
 * providing HTTP/2 + Brotli/Gzip + URL-path blocking + Cosmetic/:has() + Scriptlets.
 */
@Singleton
class ZenProxyManager @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    @Volatile private var process: Process? = null
    @Volatile var activePort: Int = 0
        private set

    val isRunning: Boolean
        get() = process?.let { runCatching { it.isAlive }.getOrDefault(false) } == true && activePort > 0

    private fun binaryFile(): File = File(context.applicationInfo.nativeLibraryDir, "libcombus_zen.so")

    fun isAvailable(): Boolean = binaryFile().let { it.exists() && it.canExecute() }

    /**
     * Starts (or zero-downtime restarts) the Zen proxy on 127.0.0.1:<ephemeral-port>.
     * Returns the listening port (> 0) on success, or 0 if unavailable / failed.
     */
    suspend fun start(
        caCertFile: File,
        caKeyFile: File,
        enabledListFiles: List<File>,
        customRules: List<String>,
        dnsServer: String = "1.1.1.1:53",
    ): Int = withContext(Dispatchers.IO) {
        val bin = binaryFile()
        if (!bin.exists()) {
            Log.w(TAG, "Zen binary not found at ${bin.absolutePath}")
            return@withContext 0
        }
        if (!caCertFile.exists() || !caKeyFile.exists()) {
            Log.w(TAG, "Zen CA files missing")
            return@withContext 0
        }

        val manifestFile = File(context.filesDir, "zen_filters.list")
        manifestFile.writeText(enabledListFiles.joinToString("\n") { it.absolutePath })

        val customFile = File(context.filesDir, "zen_custom_rules.txt")
        customFile.writeText(customRules.joinToString("\n"))

        val cacheDir = File(context.cacheDir, "zen-cache").apply { mkdirs() }
        val homeDir = File(context.filesDir, "zen-home").apply { mkdirs() }

        val cmd = listOf(
            bin.absolutePath,
            "--port", "0",
            "--ca-cert", caCertFile.absolutePath,
            "--ca-key", caKeyFile.absolutePath,
            "--filters-list", manifestFile.absolutePath,
            "--custom-rules", customFile.absolutePath,
            "--cache-dir", cacheDir.absolutePath,
            "--dns", dnsServer,
            "--mem-limit-mb", "96",
        )

        val readyLatch = CountDownLatch(1)
        var readyPort = 0

        val pb = ProcessBuilder(cmd).redirectErrorStream(true)
        pb.environment().apply {
            put("HOME", homeDir.absolutePath)
            put("XDG_CONFIG_HOME", homeDir.absolutePath)
            put("XDG_CACHE_HOME", cacheDir.absolutePath)
            put("TMPDIR", cacheDir.absolutePath)
            put("SSL_CERT_DIR", "/system/etc/security/cacerts")
        }

        val proc = try {
            pb.start()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Zen proxy", e)
            return@withContext 0
        }

        Thread({
            runCatching {
                BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                    var line = reader.readLine()
                    while (line != null) {
                        if (line.contains("COMBUS_ZEN_READY")) {
                            val p = line.substringAfter("port=", "").substringBefore(' ').toIntOrNull()
                            if (p != null && p > 0) {
                                readyPort = p
                                readyLatch.countDown()
                            }
                        }
                        if (!line.contains("error finding request process")) {
                            Log.i(TAG, "Zen: $line")
                        }
                        line = reader.readLine()
                    }
                }
            }
            readyLatch.countDown()
        }, "combus-zen-log").apply {
            isDaemon = true
            start()
        }

        val ok = readyLatch.await(60, TimeUnit.SECONDS) && readyPort > 0 && proc.isAlive
        if (ok) {
            val oldProc = swapProcess(proc, readyPort)
            killQuietly(oldProc)
            Log.i(TAG, "Zen MITM engine ready on 127.0.0.1:$readyPort")
            readyPort
        } else {
            Log.e(TAG, "Zen MITM engine failed to become ready within 60s")
            killQuietly(proc)
            0
        }
    }

    @Synchronized
    private fun swapProcess(newProc: Process, newPort: Int): Process? {
        val old = process
        process = newProc
        activePort = newPort
        return old
    }

    @Synchronized
    fun stop() {
        activePort = 0
        val p = process
        process = null
        killQuietly(p)
    }

    private fun killQuietly(p: Process?) {
        if (p == null) return
        runCatching { p.destroy() }
        runCatching {
            if (!p.waitFor(1, TimeUnit.SECONDS)) {
                p.destroyForcibly()
            }
        }
    }

    companion object {
        private const val TAG = "Combus"
    }
}
