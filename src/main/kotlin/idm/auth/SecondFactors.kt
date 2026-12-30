package idm.auth

import idm.audit.Audit
import idm.common.Conflict
import idm.common.Invalid
import idm.common.NotFound
import idm.common.SecretBox
import idm.directory.Account
import idm.directory.UserStore
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import tools.jackson.databind.JsonNode
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.OffsetDateTime
import java.util.HexFormat
import java.util.UUID

data class PasskeyView(val id: UUID, val name: String, val createdAt: Instant, val lastUsedAt: Instant?)
data class SecurityView(val hasPassword: Boolean, val appAddedAt: Instant?, val passkeys: List<PasskeyView>, val recoveryCodesLeft: Int)

/** The key for the authenticator app. The web interface also shows [uri] as a QR code. */
data class AppSetup(val key: String, val uri: String)
data class CodeRequest(val code: String)
data class NewPasskeyRequest(val name: String, val credential: JsonNode)

/** [recoveryCodes] are only set for the first second factor, and are never shown again. */
data class FactorAdded(val session: SessionView, val recoveryCodes: List<String>?)

/** The [account] as it is after a change. Its session has to be renewed with exactly this version. */
data class Changed(val account: Account, val recoveryCodes: List<String>? = null)

/**
 * Authenticator apps and recovery codes, and the rules that also hold for passkeys.
 * Every change ends the other sessions of the account, so a session never outlives the factors it was made with.
 */
@Service
class SecondFactors(
    private val db: JdbcClient,
    private val users: UserStore,
    private val box: SecretBox,
    private val throttle: SignInThrottle,
    private val audit: Audit,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun view(userId: UUID): SecurityView = SecurityView(
        hasPassword = users.find(userId)!!.passwordHash != null,
        appAddedAt = db.sql("select created_at from authenticator_apps where user_id = :id").param("id", userId)
            .query(OffsetDateTime::class.java).optional().orElse(null)?.toInstant(),
        passkeys = db.sql("select id, name, created_at, last_used_at from passkeys where user_id = :id order by created_at").param("id", userId)
            .query { rs, _ ->
                PasskeyView(
                    rs.getObject("id", UUID::class.java), rs.getString("name"),
                    rs.getObject("created_at", OffsetDateTime::class.java).toInstant(),
                    rs.getObject("last_used_at", OffsetDateTime::class.java)?.toInstant(),
                )
            }.list(),
        recoveryCodesLeft = db.sql("select count(*) from recovery_codes where user_id = :id").param("id", userId).query(Int::class.java).single(),
    )

    /** Returns the setup for the app, and the encrypted key to keep until the first code proves that the app has it. */
    fun startApp(actor: Actor): Pair<AppSetup, String> {
        val secret = ByteArray(20).also(random::nextBytes)
        val key = Totp.base32(secret)
        val label = "Identity%20Manager:" + URLEncoder.encode(actor.username, Charsets.UTF_8).replace("+", "%20")
        return AppSetup(key, "otpauth://totp/$label?secret=$key&issuer=Identity%20Manager") to box.seal(secret, context(actor.id))
    }

    @Transactional
    fun addApp(actor: Actor, sealed: String, code: String): Changed {
        val account = users.lockOwn(actor)
        val step = Totp.match(box.open(sealed, context(actor.id)), code.filterNot(Char::isWhitespace))
            ?: throw Invalid(mapOf("code" to "This code is not right. Enter the newest one, and check that the clock of your phone is correct."))
        db.sql(
            """
            insert into authenticator_apps (user_id, secret, last_step) values (:id, :secret, :step)
            on conflict (user_id) do update set secret = :secret, last_step = :step, created_at = now()
            """,
        ).param("id", account.id).param("secret", sealed).param("step", step).update()
        audit.record(actor, "user.app_added", account.auditTarget())
        return added(account)
    }

    @Transactional
    fun removeApp(actor: Actor): Changed {
        val account = users.lockOwn(actor)
        if (db.sql("delete from authenticator_apps where user_id = :id").param("id", account.id).update() == 0) throw NotFound("The authenticator app")
        audit.record(actor, "user.app_removed", account.auditTarget())
        return removed(account)
    }

    /** Call this after adding a factor to a locked account. Returns recovery codes with the first one. */
    fun added(account: Account): Changed {
        endSessions(account.id)
        return Changed(users.find(account.id)!!, if (account.hasSecondFactor) null else newCodes(account.id))
    }

    /** Call this after removing a factor from a locked account. It undoes the removal if the account still needs the factor. */
    fun removed(before: Account): Changed {
        val account = users.find(before.id)!!
        if (!account.canSignIn) throw Conflict("password_needed", "Choose a password first. Otherwise you cannot sign in again.")
        if (account.mustAddSecondFactor) throw Conflict("second_factor_needed", "Administrators need a second factor. Add another one first.")
        if (!account.hasSecondFactor) db.sql("delete from recovery_codes where user_id = :id").param("id", account.id).update()
        endSessions(account.id)
        return Changed(users.find(account.id)!!)
    }

    /** For someone who lost everything they had. */
    fun removeAll(userId: UUID) {
        listOf("authenticator_apps", "passkeys", "recovery_codes").forEach {
            db.sql("delete from $it where user_id = :id").param("id", userId).update()
        }
        endSessions(userId)
    }

    @Transactional
    fun replaceCodes(actor: Actor): Changed {
        val account = users.lockOwn(actor)
        if (!account.hasSecondFactor) throw Conflict("no_second_factor", "Add a second factor first.")
        audit.record(actor, "user.recovery_codes_replaced", account.auditTarget())
        // Whoever used an old code must not stay signed in.
        endSessions(account.id)
        return Changed(users.find(account.id)!!, newCodes(account.id))
    }

    /** Checks a code from the app, or a recovery code, which is then used up. Returns the way of signing in, or null. */
    fun checkCode(account: Account, typed: String, ip: String): String? {
        throttle.begin(account.id.toString(), ip, "code")?.let { wait -> throw SignIn.tooManyAttempts(wait.toSeconds()) }
        val code = typed.lowercase().filter(Char::isLetterOrDigit)
        val method = if (code.length == 6) "app".takeIf { useAppCode(account.id, code) } else "recovery_code".takeIf { useRecoveryCode(account.id, code) }
        if (method != null) throttle.succeeded(account.id.toString(), ip, "code")
        return method
    }

    private fun useAppCode(userId: UUID, code: String): Boolean {
        val sealed = db.sql("select secret from authenticator_apps where user_id = :id").param("id", userId).query(String::class.java).optional().orElse(null) ?: return false
        val secret = try {
            box.open(sealed, context(userId))
        } catch (e: IllegalStateException) {
            log.error("The key of an authenticator app cannot be used", e)
            throw Conflict("app_key_lost", "The server cannot check codes from your app any more. Use a recovery code, or ask an administrator to remove your second factor.")
        }
        val step = Totp.match(secret, code) ?: return false
        return db.sql("update authenticator_apps set last_step = :step where user_id = :id and last_step < :step")
            .param("step", step).param("id", userId).update() == 1
    }

    private fun useRecoveryCode(userId: UUID, code: String): Boolean =
        db.sql("delete from recovery_codes where user_id = :id and code_hash = :hash").param("id", userId).param("hash", hash(code)).update() == 1

    private fun newCodes(userId: UUID): List<String> {
        db.sql("delete from recovery_codes where user_id = :id").param("id", userId).update()
        return List(10) { randomCode(3) }.onEach {
            db.sql("insert into recovery_codes (user_id, code_hash) values (:id, :hash)").param("id", userId).param("hash", hash(it.replace("-", ""))).update()
        }
    }

    private fun endSessions(userId: UUID) {
        db.sql("update users set auth_version = auth_version + 1, updated_at = now() where id = :id").param("id", userId).update()
    }

    // Recovery codes are random and long, so a plain hash is enough.
    private fun hash(code: String): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.toByteArray()))

    private fun context(userId: UUID) = "authenticator app $userId"

    private companion object {
        val random = SecureRandom()
    }
}

/** What people manage themselves on the My account page. */
@RestController
@RequestMapping("/api/me")
class SecurityController(
    private val factors: SecondFactors,
    private val passkeys: Passkeys,
    private val sessions: BrowserSessions,
    private val users: UserStore,
) {
    @GetMapping("/security")
    fun view() = factors.view(Actor.current().id)

    @PostMapping("/app/start")
    fun startApp(request: HttpServletRequest): AppSetup {
        sessions.requireRecentProof(request)
        val (setup, sealed) = factors.startApp(Actor.current())
        request.session.setAttribute(NEW_APP, sealed)
        request.session.setAttribute(NEW_APP_AT, System.currentTimeMillis())
        return setup
    }

    @PostMapping("/app")
    fun addApp(@RequestBody body: CodeRequest, request: HttpServletRequest, response: HttpServletResponse): FactorAdded {
        // The proof was checked when the setup began, so the setup must not stay open for long.
        val at = request.session.getAttribute(NEW_APP_AT) as? Long ?: 0
        val sealed = (request.session.getAttribute(NEW_APP) as? String)?.takeIf { System.currentTimeMillis() - at < NEW_APP_SECONDS * 1000L }
            ?: throw Conflict("start_again", "This took too long. Start again.")
        return factors.addApp(Actor.current(), sealed, body.code).renewed(request, response)
    }

    @DeleteMapping("/app")
    fun removeApp(request: HttpServletRequest, response: HttpServletResponse): SessionView {
        sessions.requireRecentProof(request)
        return factors.removeApp(Actor.current()).renewed(request, response).session
    }

    @PostMapping("/recovery-codes")
    fun replaceCodes(request: HttpServletRequest, response: HttpServletResponse): FactorAdded {
        sessions.requireRecentProof(request)
        return factors.replaceCodes(Actor.current()).renewed(request, response)
    }

    @PostMapping("/passkeys/options")
    fun passkeyOptions(request: HttpServletRequest): Map<String, Any> {
        sessions.requireRecentProof(request)
        return passkeys.creationOptions(users.find(Actor.current().id)!!, request)
    }

    @PostMapping("/passkeys")
    fun addPasskey(@RequestBody body: NewPasskeyRequest, request: HttpServletRequest, response: HttpServletResponse): FactorAdded {
        return passkeys.add(Actor.current(), body, request).renewed(request, response)
    }

    @DeleteMapping("/passkeys/{id}")
    fun removePasskey(@PathVariable id: UUID, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        sessions.requireRecentProof(request)
        return passkeys.remove(Actor.current(), id).renewed(request, response).session
    }

    /** The change ended every session, including this one, so start a new one here. */
    private fun Changed.renewed(request: HttpServletRequest, response: HttpServletResponse) =
        FactorAdded(sessions.renew(account, request, response), recoveryCodes)

    private companion object {
        const val NEW_APP = "newApp"
        const val NEW_APP_AT = "newAppAt"
        const val NEW_APP_SECONDS = 600
    }
}
