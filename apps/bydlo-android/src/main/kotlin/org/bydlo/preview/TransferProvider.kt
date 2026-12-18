package org.bydlo.preview

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

/**
 * Serves the one `.bydlo` file being shared, read-only, to the app the user picks in the share
 * sheet (ADR-0014). The file is already encrypted with the user's password; it lives in the
 * cache directory and the next share replaces it. Not exported: access is granted per Intent.
 */
class TransferProvider : ContentProvider() {
    companion object {
        const val NAME = "profiles.bydlo"
        private const val AUTHORITY = "org.bydlo.preview.transfer"
        val URI: Uri = Uri.parse("content://$AUTHORITY/$NAME")

        private fun file(context: Context) = File(File(context.cacheDir, "transfer"), NAME)

        fun write(context: Context, bytes: ByteArray) {
            val target = file(context)
            target.parentFile?.mkdirs()
            val temporary = File(target.parentFile, "$NAME.tmp")
            temporary.writeBytes(bytes)
            if (!temporary.renameTo(target)) {
                temporary.delete()
                throw FileNotFoundException(NAME)
            }
        }
    }

    override fun onCreate(): Boolean = true

    private fun shared(uri: Uri): File {
        val context = context ?: throw FileNotFoundException(NAME)
        if (uri != URI) throw FileNotFoundException(NAME)
        return file(context)
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw SecurityException("read-only")
        return ParcelFileDescriptor.open(shared(uri), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun getType(uri: Uri): String = "application/octet-stream"

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val file = shared(uri)
        val columns = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return MatrixCursor(columns, 1).apply { addRow(arrayOf<Any>(NAME, file.length())) }
    }

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int =
        throw UnsupportedOperationException()
    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = throw UnsupportedOperationException()
}
