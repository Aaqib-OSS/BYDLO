package org.bydlo.preview

import android.app.NativeActivity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.system.Os
import java.io.InputStream
import java.util.concurrent.ConcurrentLinkedQueue

class MainActivity : NativeActivity() {
    // Results of document requests, read by Rust through takeTransfer (bydlo-platform,
    // android/documents.rs). First byte: 1 opened (file follows), 2 saved, 3 save failed,
    // 4 read failed, 5 cancelled.
    private val results = ConcurrentLinkedQueue<ByteArray>()
    @Volatile private var saving: ByteArray? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // NativeActivity loads Slint through JNI in super.onCreate.
        Os.setenv("BYDLO_SAFE_DEV", "1", true)
        Os.setenv("BYDLO_MOCK", "1", true)
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) received(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        received(intent)
    }

    // Called from Rust through JNI (bydlo-platform, android/jni_keystore.rs).
    @Suppress("unused")
    fun wrapVaultKey(key: ByteArray): ByteArray = VaultKeystore.wrap(key)

    @Suppress("unused")
    fun unwrapVaultKey(wrapped: ByteArray): ByteArray = VaultKeystore.unwrap(wrapped)

    @Suppress("unused")
    fun openTransfer(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray {
        val pick = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
        runOnUiThread { start(pick, OPEN) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun saveTransfer(file: ByteArray): ByteArray {
        // Rust clears its array after the call; keep a copy until the user picks a place.
        saving = file.copyOf()
        val create = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(MIME)
            .putExtra(Intent.EXTRA_TITLE, TransferProvider.NAME)
        runOnUiThread { start(create, SAVE) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun shareTransfer(file: ByteArray): ByteArray {
        TransferProvider.write(this, file)
        val send = Intent(Intent.ACTION_SEND)
            .setType(MIME)
            .putExtra(Intent.EXTRA_STREAM, TransferProvider.URI)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        runOnUiThread { startActivity(Intent.createChooser(send, null)) }
        return ByteArray(0)
    }

    @Suppress("unused")
    fun takeTransfer(@Suppress("UNUSED_PARAMETER") input: ByteArray): ByteArray =
        results.poll() ?: ByteArray(0)

    private fun start(intent: Intent, request: Int) {
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, request)
        } catch (e: android.content.ActivityNotFoundException) {
            if (request == SAVE) saving = null
            results.add(byteArrayOf(if (request == SAVE) 3 else 4))
        }
    }

    @Deprecated("NativeActivity has no Activity Result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        when (requestCode) {
            OPEN -> if (resultCode == RESULT_OK && uri != null) read(uri) else results.add(byteArrayOf(5))
            SAVE -> {
                val file = saving
                saving = null
                if (resultCode != RESULT_OK || uri == null || file == null) {
                    results.add(byteArrayOf(5))
                    return
                }
                Thread {
                    val ok = try {
                        contentResolver.openOutputStream(uri, "wt")?.use { it.write(file) } != null
                    } catch (e: Exception) {
                        false
                    }
                    results.add(byteArrayOf(if (ok) 2 else 3))
                }.start()
            }
        }
    }

    // A .bydlo file opened or shared with BYDLO from another app.
    private fun received(intent: Intent?) {
        val uri: Uri? = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            else -> null
        }
        if (uri != null) read(uri)
    }

    private fun read(uri: Uri) {
        Thread {
            val bytes = try {
                contentResolver.openInputStream(uri)?.use { bounded(it) }
            } catch (e: Exception) {
                null
            }
            results.add(if (bytes == null) byteArrayOf(4) else byteArrayOf(1) + bytes)
        }.start()
    }

    // At most LIMIT + 1 bytes: Rust rejects anything longer than LIMIT as too large.
    private fun bounded(input: InputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() <= LIMIT) {
            val n = input.read(buffer, 0, minOf(buffer.size, LIMIT + 1 - out.size()))
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private companion object {
        const val OPEN = 1
        const val SAVE = 2
        const val MIME = "application/octet-stream"
        // IMPORT_BYTES in bydlo-core.
        const val LIMIT = 8 * 1024 * 1024
    }
}
