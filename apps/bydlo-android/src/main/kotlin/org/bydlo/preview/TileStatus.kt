package org.bydlo.preview

/** Keep the service owner independent of the displayed session phase. */
internal class TileStatus(bits: Int, waitingForRetry: Boolean = false) {
    val phase = bits and 3
    val managed = (bits and 4) != 0
    val active = phase == 2
    val connecting = phase == 1 || (managed && waitingForRetry && phase == 0)
}
