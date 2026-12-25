package org.valgorithms.rigmesh.network

/**
 * Length-prefixed binary packet framing for L3 IP packets carried over a MuxStream
 * or native TUN device: `[uint16 BE length || raw IP packet]`.
 * Wire-compatible with PHP `Valgorithms\Rigmesh\Network\Vpn\VpnPacketCodec`.
 */
object VpnPacketCodec {
    const val MIN_MTU: Int = 576
    const val DEFAULT_MTU: Int = 1_420
    const val MAX_MTU: Int = 9_000
    const val HEADER_BYTES: Int = 2

    fun assertValidMtu(mtu: Int) {
        require(mtu in MIN_MTU..MAX_MTU) { "VPN MTU must be between $MIN_MTU and $MAX_MTU." }
    }

    fun encode(rawIpPacket: ByteArray, maxMtu: Int = MAX_MTU): ByteArray {
        assertValidMtu(maxMtu)
        require(rawIpPacket.isNotEmpty() && rawIpPacket.size <= maxMtu) {
            "VPN IP packet length (${rawIpPacket.size}) must be between 1 and $maxMtu bytes."
        }
        val out = ByteArray(HEADER_BYTES + rawIpPacket.size)
        out[0] = ((rawIpPacket.size ushr 8) and 0xFF).toByte()
        out[1] = (rawIpPacket.size and 0xFF).toByte()
        System.arraycopy(rawIpPacket, 0, out, HEADER_BYTES, rawIpPacket.size)
        return out
    }

    /**
     * Extract all complete length-prefixed IP packets from [buffer], returning `(packets, remainingBytes)`.
     */
    fun drain(buffer: ByteArray, maxMtu: Int = MAX_MTU): Pair<List<ByteArray>, ByteArray> {
        assertValidMtu(maxMtu)
        val packets = mutableListOf<ByteArray>()
        var offset = 0

        while (buffer.size - offset >= HEADER_BYTES) {
            val len = ((buffer[offset].toInt() and 0xFF) shl 8) or
                (buffer[offset + 1].toInt() and 0xFF)
            if (len < 1 || len > maxMtu) {
                throw IllegalArgumentException("Invalid VPN packet length ($len); max MTU is $maxMtu.")
            }
            val frameSize = HEADER_BYTES + len
            if (buffer.size - offset < frameSize) {
                break
            }
            packets.add(buffer.copyOfRange(offset + HEADER_BYTES, offset + frameSize))
            offset += frameSize
        }

        val remaining = if (offset < buffer.size) {
            buffer.copyOfRange(offset, buffer.size)
        } else {
            ByteArray(0)
        }
        return packets to remaining
    }
}
