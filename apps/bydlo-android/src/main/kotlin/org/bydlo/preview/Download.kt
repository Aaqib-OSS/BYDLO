package org.bydlo.preview

import java.io.InputStream
import java.net.SocketTimeoutException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

// A blocked DNS lookup or read may ignore interruption. Bound both caller time and live workers.
private val slots = java.util.concurrent.Semaphore(4)

internal fun timedDownload(
    now: () -> Long = System::nanoTime,
    download: (() -> Unit) -> ByteArray,
): ByteArray {
    val start = now()
    val budget = TimeUnit.SECONDS.toNanos(60)
    fun remaining(): Long {
        val left = budget - (now() - start)
        if (left <= 0) throw SocketTimeoutException()
        return left
    }
    if (!slots.tryAcquire()) throw SocketTimeoutException()
    val task = FutureTask<ByteArray> { download { remaining() } }
    Thread({
        try { task.run() } finally { slots.release() }
    }, "BYDLO HTTPS").apply { isDaemon = true }.start()
    try {
        val response = task.get(remaining(), TimeUnit.NANOSECONDS)
        remaining()
        return response
    } catch (_: TimeoutException) {
        throw SocketTimeoutException()
    } finally {
        task.cancel(true)
    }
}

// At most limit + 1 bytes: Rust rejects anything longer than the limit as too large.
internal fun bounded(input: InputStream, limit: Int, checkTime: () -> Unit = {}): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(64 * 1024)
    while (out.size() <= limit) {
        val n = input.read(buffer, 0, minOf(buffer.size, limit + 1 - out.size()))
        checkTime()
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}
