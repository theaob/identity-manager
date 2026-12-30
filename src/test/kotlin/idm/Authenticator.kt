package idm

import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** A device with one passkey. The settings let tests play a device or a website that breaks the rules. */
class Authenticator(var origin: String = "https://id.example.test", var serverName: String = "id.example.test", var verifiesPerson: Boolean = true) {
    private val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val id = ByteArray(32).also(SecureRandom()::nextBytes)
    private var userHandle: String? = null
    var count = 0

    fun register(options: JsonNode): Map<String, Any> {
        userHandle = options.at("/user/id").asString()
        val point = (keys.public as ECPublicKey).w
        val publicKey = hex("a5010203262001215820") + coordinate(point.affineX) + hex("225820") + coordinate(point.affineY)
        val data = authenticatorData(0x40) + ByteArray(16) + byteArrayOf(0, 32) + id + publicKey
        // CBOR for {"fmt": "none", "attStmt": {}, "authData": data}
        val attestation = hex("a363666d74646e6f6e656761747453746d74a0686175746844617461") + byteArrayOf(0x58, data.size.toByte()) + data
        return credential(
            mapOf("clientDataJSON" to encode(clientData("webauthn.create", options)), "attestationObject" to encode(attestation), "transports" to listOf("internal")),
        )
    }

    fun signIn(options: JsonNode): Map<String, Any> {
        count++
        val data = authenticatorData(0)
        val client = clientData("webauthn.get", options)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(data + sha256(client))
            sign()
        }
        return credential(
            mapOf("clientDataJSON" to encode(client), "authenticatorData" to encode(data), "signature" to encode(signature), "userHandle" to userHandle!!),
        )
    }

    private fun credential(response: Map<String, Any>) = mapOf(
        "id" to encode(id), "rawId" to encode(id), "type" to "public-key", "response" to response, "clientExtensionResults" to emptyMap<String, Any>(),
    )

    private fun authenticatorData(flags: Int): ByteArray =
        sha256(serverName.toByteArray()) + (flags or 1 or (if (verifiesPerson) 4 else 0)).toByte() + ByteBuffer.allocate(4).putInt(count).array()

    private fun clientData(type: String, options: JsonNode) =
        JsonMapper().writeValueAsBytes(mapOf("type" to type, "challenge" to options.at("/challenge").asString(), "origin" to origin, "crossOrigin" to false))

    private fun coordinate(number: java.math.BigInteger) = number.toByteArray().let { if (it.size > 32) it.takeLast(32).toByteArray() else ByteArray(32 - it.size) + it }
    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun encode(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun hex(text: String) = java.util.HexFormat.of().parseHex(text)
}
