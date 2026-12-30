package idm.common

import idm.IdmProperties
import org.springframework.stereotype.Component
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Encrypts secrets that the server must be able to read again. The key never enters the database. */
@Component
class SecretBox(properties: IdmProperties) {
    private val key = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(properties.secretKey.toByteArray(), "HmacSHA256"))
        SecretKeySpec(doFinal("idm secrets v1".toByteArray()), "AES")
    }

    /** [context] says what the secret belongs to. It must be the same when opening, so secrets cannot be swapped. */
    fun seal(secret: ByteArray, context: String): String {
        val iv = ByteArray(12).also(random::nextBytes)
        return "v1:" + Base64.getEncoder().encodeToString(iv + cipher(Cipher.ENCRYPT_MODE, iv, context).doFinal(secret))
    }

    fun open(sealed: String, context: String): ByteArray {
        val bytes = Base64.getDecoder().decode(sealed.removePrefix("v1:"))
        try {
            return cipher(Cipher.DECRYPT_MODE, bytes.copyOf(12), context).doFinal(bytes, 12, bytes.size - 12)
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("A secret in the database cannot be read. Did IDM_SECRET_KEY change?", e)
        }
    }

    private fun cipher(mode: Int, iv: ByteArray, context: String) = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(mode, key, GCMParameterSpec(128, iv))
        updateAAD(context.toByteArray())
    }

    private companion object {
        val random = SecureRandom()
    }
}
