package org.bydlo.preview

// Every method runs on the main looper, including worker completions.
internal class ProxyWorkers(private val stop: (Int) -> Unit) {
    private var count = 0
    private var latest = 0
    val running get() = count > 0

    fun start(id: Int) {
        latest = id
        count++
    }

    fun requestStop(id: Int) {
        latest = id
        if (!running) stop(id)
    }

    fun finished() {
        count--
        if (!running) stop(latest)
    }
}
