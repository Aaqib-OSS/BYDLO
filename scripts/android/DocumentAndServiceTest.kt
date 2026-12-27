package org.bydlo.preview

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream

fun main() {
    for (managed in listOf(false, true)) {
        for (phase in listOf(0, 1, 2, 1, 0)) {
            val tile = TileStatus(phase or (if (managed) 4 else 0))
            check(tile.active == (phase == 2))
            check(tile.connecting == (phase == 1))
            check(tile.managed == managed)
        }
    }
    // Always-on waits in Kotlin while the native engine is already stopped.
    check(TileStatus(6).active)
    check(TileStatus(4, waitingForRetry = true).connecting)
    check(!TileStatus(0, waitingForRetry = true).connecting)
    check(!TileStatus(6, waitingForRetry = true).connecting)
    val elapsed = java.util.concurrent.atomic.AtomicLong()
    val drip = object : java.io.InputStream() {
        override fun read(): Int = error("bulk only")
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            elapsed.addAndGet(21_000_000_000L)
            b[off] = 1
            return 1
        }
    }
    val failure = runCatching {
        timedDownload(elapsed::get) { check -> bounded(drip, 100, check) }
    }.exceptionOrNull()
    check(failure?.cause is java.net.SocketTimeoutException || failure is java.net.SocketTimeoutException)
    check(elapsed.get() == 63_000_000_000L)
    check(runCatching {
        timedDownload(elapsed::get) {
            elapsed.addAndGet(61_000_000_000L)
            byteArrayOf(1)
        }
    }.exceptionOrNull() is java.net.SocketTimeoutException)

    // Connection probes now have their own eight-second deadline in Rust.
    check(timedDownload(elapsed::get) {
        elapsed.addAndGet(9_000_000_000L)
        byteArrayOf(1)
    }.size == 1)

    val original = byteArrayOf(1, 2)
    val file = byteArrayOf(3, 4)
    check(!writeNewDocument(file, { original.inputStream() }, { error("would overwrite") }))
    val partial = object : OutputStream() {
        var count = 0
        override fun write(b: Int) {
            if (count == 1) throw IOException("full")
            count++
        }
    }
    check(!writeNewDocument(file, { byteArrayOf().inputStream() }, { partial }))
    check(partial.count == 1)
    val output = ByteArrayOutputStream()
    check(writeNewDocument(file, { byteArrayOf().inputStream() }, { output }))
    check(output.toByteArray().contentEquals(file))

    for (restartFirst in listOf(true, false)) {
        val stops = mutableListOf<Int>()
        val workers = ProxyWorkers { stops.add(it) }
        workers.start(1)
        workers.requestStop(2)
        val completion = { workers.finished() }
        if (restartFirst) workers.start(3)
        completion()
        if (!restartFirst) workers.start(3)
        check(workers.running && 3 !in stops)
        workers.finished()
        check(stops == if (restartFirst) listOf(3) else listOf(2, 3))
        workers.requestStop(4)
        check(stops.last() == 4)
    }
}
