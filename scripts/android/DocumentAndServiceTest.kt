package org.bydlo.preview

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream

fun main() {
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
