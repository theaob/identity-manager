package idm.auth

import com.webauthn4j.WebAuthnManager
import com.webauthn4j.converter.AttestedCredentialDataConverter
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.credential.CredentialRecordImpl
import com.webauthn4j.data.AuthenticationParameters
import com.webauthn4j.data.PublicKeyCredentialParameters
import com.webauthn4j.data.PublicKeyCredentialType
import com.webauthn4j.data.RegistrationParameters
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier
import com.webauthn4j.data.client.Origin
import com.webauthn4j.data.client.challenge.DefaultChallenge
import com.webauthn4j.server.ServerProperty
import idm.IdmProperties
import idm.audit.Audit
import idm.common.ApiException
import idm.common.Conflict
import idm.common.ErrorBody
import idm.common.Invalid
import idm.common.NotFound
import idm.directory.Account
import idm.directory.AccountStatus
import idm.directory.UserStore
import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import tools.jackson.databind.JsonNode
import java.net.URI
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

/**
 * Passkeys (WebAuthn). The device checks the person with a fingerprint, face or PIN before it answers,
 * so a passkey counts as both factors and works without a password.
 */
@Service
class Passkeys(
    private val db: JdbcClient,
    private val users: UserStore,
    private val factors: SecondFactors,
    private val audit: Audit,
    properties: IdmProperties,
) {
    private val log = LoggerFactory.getLogger(javaClass)
    private val converter = ObjectConverter()
    private val credentials = AttestedCredentialDataConverter(converter)
    private val webAuthn = WebAuthnManager.createNonStrictWebAuthnManager(converter)
    private val origin = properties.origin

    // Passkeys belong to this name. If it changes, people have to add new ones.
    private val serverName = URI(origin).host

    /** Browsers only offer passkeys over HTTPS or on localhost, and never for a bare IP address. */
    val available = serverName == "localhost" ||
        (origin.startsWith("https://") && !serverName.startsWith("[") && !serverName.matches(Regex("[0-9.]+")))

    fun creationOptions(account: Account, request: HttpServletRequest): Map<String, Any> = mapOf(
        "challenge" to newChallenge(request, toAdd(account)),
        "rp" to mapOf("id" to serverName, "name" to "Identity Manager"),
        "user" to mapOf("id" to encode(userHandle(account.id)), "name" to account.username, "displayName" to account.displayName),
        "pubKeyCredParams" to ALGORITHMS.map { mapOf("type" to "public-key", "alg" to it.value) },
        "excludeCredentials" to db.sql("select credential_id from passkeys where user_id = :id").param("id", account.id)
            .query(ByteArray::class.java).list().map { mapOf("type" to "public-key", "id" to encode(it!!)) },
        "authenticatorSelection" to mapOf("residentKey" to "required", "requireResidentKey" to true, "userVerification" to "required"),
        "attestation" to "none",
        "timeout" to CHALLENGE_SECONDS * 1000,
    )

    /** The same for everyone, because the person has not said who they are yet. */
    fun requestOptions(request: HttpServletRequest): Map<String, Any> = mapOf(
        "challenge" to newChallenge(request, TO_SIGN_IN),
        "rpId" to serverName,
        "userVerification" to "required",
        "timeout" to CHALLENGE_SECONDS * 1000,
    )

    @Transactional
    fun add(actor: Actor, body: NewPasskeyRequest, request: HttpServletRequest): Changed {
        val account = users.lockOwn(actor)
        return store(account, body, request).also { audit.record(actor, "user.passkey_added", account.auditTarget(), mapOf("passkey" to body.name.trim())) }
    }

    /** Call this inside a transaction, with the account locked. Returns recovery codes with the first second factor. */
    fun store(account: Account, body: NewPasskeyRequest, request: HttpServletRequest): Changed {
        val name = body.name.trim()
        if (name.isEmpty() || name.length > 100) throw Invalid(mapOf("name" to "Enter a name of up to 100 characters."))
        val server = server(request, toAdd(account))
        val data = verified {
            webAuthn.verifyRegistrationResponseJSON(
                body.credential.toString(),
                RegistrationParameters(server, ALGORITHMS.map { PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, it) }, true),
            )
        } ?: throw Conflict("passkey_failed", "The passkey could not be added. Try again.")
        val device = data.attestationObject!!.authenticatorData
        val credential = device.attestedCredentialData!!
        // A passkey that is known already runs into the unique index.
        db.sql(
            """
            insert into passkeys (id, user_id, credential_id, credential, sign_count, backup_eligible, backed_up, name)
            values (:id, :userId, :credentialId, :credential, :count, :eligible, :backedUp, :name)
            """,
        ).param("id", UUID.randomUUID()).param("userId", account.id).param("credentialId", credential.credentialId)
            .param("credential", credentials.convert(credential)).param("count", device.signCount)
            .param("eligible", device.isFlagBE).param("backedUp", device.isFlagBS).param("name", name).update()
        return factors.added(account)
    }

    @Transactional
    fun remove(actor: Actor, id: UUID): Changed {
        val account = users.lockOwn(actor)
        val name = db.sql("delete from passkeys where id = :id and user_id = :userId returning name")
            .param("id", id).param("userId", account.id).query(String::class.java).optional().orElseThrow { NotFound("The passkey") }
        audit.record(actor, "user.passkey_removed", account.auditTarget(), mapOf("passkey" to name))
        return factors.removed(account)
    }

    /** Finds out who the passkey belongs to and checks its signature. */
    @Transactional
    fun signIn(credential: JsonNode, request: HttpServletRequest): Account {
        val answer = verified { webAuthn.parseAuthenticationResponseJSON(credential.toString()) } ?: throw refused()
        val server = server(request, TO_SIGN_IN)
        val stored = db.sql("select * from passkeys where credential_id = :id for update").param("id", answer.credentialId)
            .query { rs, _ ->
                rs.getObject("user_id", UUID::class.java) to CredentialRecordImpl(
                    null, true, rs.getBoolean("backup_eligible"), rs.getBoolean("backed_up"), rs.getLong("sign_count"),
                    credentials.convert(rs.getBytes("credential")), null, null, null, null,
                )
            }.optional().orElse(null) ?: throw refused()
        val (userId, record) = stored
        val account = users.find(userId)?.takeIf { it.status == AccountStatus.ACTIVE } ?: throw refused()
        val ownerMatches = answer.userHandle?.contentEquals(userHandle(userId)) ?: true
        val device = verified { webAuthn.verify(answer, AuthenticationParameters(server, record, null, true)) }
            ?.takeIf { ownerMatches }?.authenticatorData ?: throw refused()
        db.sql("update passkeys set sign_count = :count, backed_up = :backedUp, last_used_at = now() where credential_id = :id")
            .param("count", device.signCount).param("backedUp", device.isFlagBS).param("id", answer.credentialId).update()
        return account
    }

    private fun <T> verified(check: () -> T): T? = try {
        check()
    } catch (e: RuntimeException) {
        // The library reports broken rules, and answers it cannot read, with many kinds of exceptions.
        // Their messages repeat what the browser sent, so they stay out of the log.
        null.also { log.warn("A passkey was refused: {}", e.javaClass.simpleName) }
    }

    private fun refused() = ApiException(
        HttpStatus.UNAUTHORIZED,
        ErrorBody("passkey_refused", "This passkey does not work here. Sign in another way."),
    )

    /** [purpose] keeps an answer to one question from being used for another, such as adding a passkey without a recent proof. */
    private fun newChallenge(request: HttpServletRequest, purpose: String): String {
        if (!available) throw Conflict("passkeys_off", "Passkeys need HTTPS and a server name.")
        val isNew = request.getSession(false) == null
        val session = request.getSession(true)
        if (isNew) session.maxInactiveInterval = CHALLENGE_SECONDS
        val challenge = encode(ByteArray(32).also(random::nextBytes))
        session.setAttribute(CHALLENGE, challenge)
        session.setAttribute(CHALLENGE_PURPOSE, purpose)
        session.setAttribute(CHALLENGE_AT, System.currentTimeMillis())
        return challenge
    }

    /** Each challenge is good for one answer. */
    private fun server(request: HttpServletRequest, purpose: String): ServerProperty {
        val session = request.getSession(false)
        val challenge = session?.getAttribute(CHALLENGE) as? String
        val at = session?.getAttribute(CHALLENGE_AT) as? Long ?: 0
        session?.removeAttribute(CHALLENGE)
        val fits = session?.getAttribute(CHALLENGE_PURPOSE) == purpose
        if (challenge == null || !fits || System.currentTimeMillis() - at > CHALLENGE_SECONDS * 1000L) throw Conflict("start_again", "This took too long. Start again.")
        return ServerProperty.builder().origin(Origin(origin)).rpId(serverName).challenge(DefaultChallenge(Base64.getUrlDecoder().decode(challenge))).build()
    }

    private fun toAdd(account: Account) = "add ${account.id}"

    /** Devices keep this next to the passkey. It says nothing about the person. */
    private fun userHandle(id: UUID): ByteArray =
        ByteBuffer.allocate(16).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()

    private fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private companion object {
        val random = SecureRandom()
        val ALGORITHMS = listOf(COSEAlgorithmIdentifier.ES256, COSEAlgorithmIdentifier.EdDSA, COSEAlgorithmIdentifier.RS256)
        const val CHALLENGE = "passkeyChallenge"
        const val CHALLENGE_PURPOSE = "passkeyChallengePurpose"
        const val TO_SIGN_IN = "sign in"
        const val CHALLENGE_AT = "passkeyChallengeAt"
        const val CHALLENGE_SECONDS = 300
    }
}
