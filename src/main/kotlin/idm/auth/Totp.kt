package idm.auth

import java.security.MessageDigest
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The six-digit codes of authenticator apps (RFC 6238 with SHA-1 and 30 seconds, which every app supports). */
object Totp {
    const val STEP_SECONDS = 30L
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun step(at: Instant = Instant.now()): Long = at.epochSecond / STEP_SECONDS

    fun code(secret: ByteArray, step: Long): String {
        val mac = Mac.getInstance("HmacSHA1").run {
            init(SecretKeySpec(secret, "HmacSHA1"))
            doFinal(ByteArray(8) { (step shr (56 - 8 * it)).toByte() })
        }
        val offset = mac.last().toInt() and 15
        val number = (0..3).fold(0) { sum, i -> (sum shl 8) or (mac[offset + i].toInt() and 255) } and Int.MAX_VALUE
        return (number % 1_000_000).toString().padStart(6, '0')
    }

    /** The time step the code belongs to, or null. Allows clocks to differ by 30 seconds. */
    fun match(secret: ByteArray, code: String, now: Long = step()): Long? =
        (now - 1..now + 1).firstOrNull { MessageDigest.isEqual(code(secret, it).toByteArray(), code.toByteArray()) }

    /** Base32 without padding, the way authenticator apps expect keys. */
    fun base32(bytes: ByteArray): String =
        bytes.joinToString("") { (it.toInt() and 255).toString(2).padStart(8, '0') }.chunked(5)
            .joinToString("") { ALPHABET[it.padEnd(5, '0').toInt(2)].toString() }
}
