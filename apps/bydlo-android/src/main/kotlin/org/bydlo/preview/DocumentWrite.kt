package org.bydlo.preview

import java.io.InputStream
import java.io.OutputStream

// ACTION_CREATE_DOCUMENT grants one URI, not a parent for a temporary sibling.
// Refuse to truncate an existing document, including a provider's unexpected reuse.
internal fun writeNewDocument(
    file: ByteArray,
    read: () -> InputStream?,
    write: () -> OutputStream?,
): Boolean = try {
    val empty = read()?.use { it.read() == -1 } == true
    empty && write()?.use { it.write(file) } != null
} catch (e: Exception) {
    false
}
