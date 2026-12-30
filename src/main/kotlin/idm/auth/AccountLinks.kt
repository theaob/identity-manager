package idm.auth

import idm.IdmProperties
import idm.audit.Audit
import idm.common.ApiException
import idm.common.Checks
import idm.common.Conflict
import idm.common.ErrorBody
import idm.common.Mail
import idm.directory.Account
import idm.directory.AccountStatus
import idm.directory.UserStore
import jakarta.annotation.PreDestroy
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Repository
import org.springframework.stereotype.Service
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import tools.jackson.databind.JsonNode
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Base64
import java.util.HexFormat
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** RECOVERY comes from the command on the server and also removes the second factor. */
enum class LinkPurpose { INVITATION, RESET, RECOVERY }

/** The only time the token is known. The database keeps just its hash. */
data class IssuedLink(val token: String, val purpose: LinkPurpose, val expiresAt: Instant)

@Repository
class LinkStore(private val db: JdbcClient) {

    fun issue(userId: UUID, purpose: LinkPurpose, lifetime: Duration): IssuedLink {
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
        val expiresAt = db.sql(
            """
            insert into account_links (token_hash, user_id, purpose, expires_at)
            values (:hash, :userId, :purpose, now() + make_interval(secs => :seconds)) returning expires_at
            """,
        ).param("hash", hash(token)).param("userId", userId).param("purpose", purpose.name).param("seconds", lifetime.toSeconds().toDouble())
            .query(OffsetDateTime::class.java).single().toInstant()
        return IssuedLink(token, purpose, expiresAt)
    }

    /** Finds a link that still works. */
    fun find(token: String): Pair<UUID, LinkPurpose>? =
        db.sql("select user_id, purpose from account_links where token_hash = :hash and expires_at > now()")
            .param("hash", hash(token))
            .query { rs, _ -> rs.getObject("user_id", UUID::class.java) to LinkPurpose.valueOf(rs.getString("purpose")) }
            .optional().orElse(null)

    fun countRecent(userId: UUID, purpose: LinkPurpose): Int =
        db.sql("select count(*) from account_links where user_id = :userId and purpose = :purpose and created_at > now() - interval '1 hour'")
            .param("userId", userId).param("purpose", purpose.name).query(Int::class.java).single()

    fun deleteAll(userId: UUID) {
        db.sql("delete from account_links where user_id = :userId").param("userId", userId).update()
    }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 90_000)
    fun removeExpired() {
        db.sql("delete from account_links where expires_at < now() - interval '1 day'").update()
    }

    // The token is random and long, so a plain hash is enough.
    private fun hash(token: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.toByteArray()))

    private companion object {
        val random = SecureRandom()
    }
}

/**
 * How a link reaches the person. [token] is only set when the administrator has to pass it on.
 * The web interface turns it into an address.
 */
data class LinkDelivery(val purpose: LinkPurpose, val expiresAt: Instant, val token: String?, val emailedTo: String?, val mailFailed: Boolean)

data class LinkRequest(val token: String)
data class LinkInfo(val purpose: LinkPurpose, val username: String, val displayName: String, val canUsePasskey: Boolean)
data class LinkPasskeyRequest(val token: String, val name: String, val credential: JsonNode)
data class ChoosePasswordRequest(val token: String, val password: String)
data class ForgotPasswordRequest(val login: String)

/** Lets people choose a password with a one-time link, so that nobody else ever knows it. */
@Service
class AccountLinks(
    private val links: LinkStore,
    private val users: UserStore,
    private val passwords: Passwords,
    private val factors: SecondFactors,
    private val passkeys: Passkeys,
    private val throttle: SignInThrottle,
    private val audit: Audit,
    private val mail: Mail,
    private val properties: IdmProperties,
    private val transaction: TransactionTemplate,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    // Few threads and a short queue, so that a flood of requests cannot use up memory.
    private val background = ThreadPoolExecutor(2, 2, 0, TimeUnit.SECONDS, ArrayBlockingQueue(200))

    /** Call this inside the transaction that changes the account, and [deliver] after it. */
    fun issue(account: Account): IssuedLink =
        if (account.lastSignInAt == null) links.issue(account.id, LinkPurpose.INVITATION, INVITATION_LIFETIME)
        else links.issue(account.id, LinkPurpose.RESET, RESET_LIFETIME)

    fun deliver(account: Account, link: IssuedLink, byEmail: Boolean): LinkDelivery {
        val sent = byEmail && mail.enabled && send(account, link)
        return LinkDelivery(
            link.purpose, link.expiresAt, link.token.takeUnless { sent },
            emailedTo = account.email.takeIf { sent }, mailFailed = byEmail && mail.enabled && !sent,
        )
    }

    /**
     * Mails a link if there is an account. The answer is the same either way, and the work happens later,
     * so neither the reply nor the time it takes tells a stranger who has an account.
     */
    fun forgot(login: String, ip: String) {
        val checks = Checks()
        checks.that(login.isNotBlank() && login.length <= 254, "login", "Enter your username or email address.")
        checks.done()
        if (!mail.enabled) throw Conflict("mail_off", "This installation cannot send email. Ask an administrator for a link.")
        throttle.begin(login, ip, "reset")?.let { wait -> throw SignIn.tooManyAttempts(wait.toSeconds()) }
        try {
            background.execute { sendReset(login.trim(), ip) }
        } catch (_: RejectedExecutionException) {
            log.warn("Too many password reset requests are waiting, so one was dropped")
        }
    }

    private fun sendReset(login: String, ip: String) {
        try {
            val (account, link) = transaction.execute {
                // Read under the lock, so that the link never goes to an address that was just replaced.
                val account = users.findByLogin(login)?.let { users.findForUpdate(it.id) }?.takeIf { it.status == AccountStatus.ACTIVE }
                // Nobody should be able to fill someone else's mailbox.
                val tooMany = account != null && links.countRecent(account.id, LinkPurpose.RESET) >= RESETS_PER_HOUR
                account to if (account == null || tooMany) null else links.issue(account.id, LinkPurpose.RESET, EMAILED_RESET_LIFETIME)
            }!!
            val problem = when {
                account == null -> "no_active_account"
                link == null -> "too_many_requests"
                !send(account, link) -> "mail_failed"
                else -> null
            }
            audit.recordAnonymous("user.reset_requested", problem == null, ip, account?.auditTarget(), problem?.let { mapOf("reason" to it) } ?: emptyMap())
        } catch (e: Exception) {
            log.error("A password reset request failed", e)
        }
    }

    private fun send(account: Account, link: IssuedLink): Boolean {
        val address = address(properties.origin, link.token)
        val (subject, intro) = when (link.purpose) {
            LinkPurpose.INVITATION -> "Your new account" to "An account has been created for you. Your username is ${account.username}.\n\nOpen this link to choose your password:"
            else -> "Choose a new password" to "Open this link to choose a new password for ${account.username}:"
        }
        val lifetime = when {
            link.purpose == LinkPurpose.INVITATION -> "7 days"
            Duration.between(Instant.now(), link.expiresAt) > EMAILED_RESET_LIFETIME -> "24 hours"
            else -> "an hour"
        }
        val outro = "The link works once, within $lifetime. If you did not expect this email, you can ignore it."
        return mail.send(account.email, subject, "Hello ${account.displayName},\n\n$intro\n\n$address\n\n$outro\n")
    }

    fun check(token: String): LinkInfo = transaction.execute {
        val (account, purpose) = find(token)
        LinkInfo(purpose, account.username, account.displayName, passkeys.available && canUsePasskey(account, purpose))
    }!!

    /** Otherwise someone who can read a person's mail could get around their second factor. */
    private fun canUsePasskey(account: Account, purpose: LinkPurpose) = purpose == LinkPurpose.RECOVERY || !account.hasSecondFactor

    /** Stores the chosen password. This uses up every link the account has and ends its sessions. */
    fun choosePassword(request: ChoosePasswordRequest, ip: String): Account = transaction.execute {
        val (account, purpose) = find(request.token)
        val checks = Checks()
        passwords.check(checks, "password", request.password, account.username, account.email)
        checks.done()
        if (purpose == LinkPurpose.RECOVERY) factors.removeAll(account.id)
        passwords.set(account, request.password, temporary = false)
        audit.recordAnonymous("user.password_chosen", true, ip, account.auditTarget(), mapOf("purpose" to purpose.name))
        users.find(account.id)!!
    }!!

    fun passkeyOptions(token: String, request: HttpServletRequest): Map<String, Any> =
        passkeys.creationOptions(transaction.execute { findForPasskey(token).first }!!, request)

    /** Lets the person use a passkey instead of a password. Returns recovery codes with it. */
    fun choosePasskey(body: LinkPasskeyRequest, request: HttpServletRequest): Pair<Account, List<String>?> = transaction.execute {
        val (found, purpose) = findForPasskey(body.token)
        if (purpose == LinkPurpose.RECOVERY) factors.removeAll(found.id)
        val codes = passkeys.store(users.find(found.id)!!, NewPasskeyRequest(body.name, body.credential), request).recoveryCodes
        // An old or temporary password must not keep working next to the passkey.
        passwords.clear(found)
        audit.recordAnonymous("user.passkey_chosen", true, request.remoteAddr, found.auditTarget(), mapOf("purpose" to purpose.name))
        users.find(found.id)!! to codes
    }!!

    private fun findForPasskey(token: String) = find(token).also { (account, purpose) ->
        if (!canUsePasskey(account, purpose)) throw Conflict("second_factor_kept", "Choose a password instead. Your second factor stays the same.")
    }

    private fun find(token: String): Pair<Account, LinkPurpose> {
        val (userId, _) = links.find(token) ?: throw unusable()
        // Everything that uses up links locks the account first. The link may be gone once this lock is free.
        val account = users.findForUpdate(userId)?.takeIf { it.status == AccountStatus.ACTIVE } ?: throw unusable()
        val (_, purpose) = links.find(token) ?: throw unusable()
        return account to purpose
    }

    private fun unusable() = ApiException(
        HttpStatus.GONE,
        ErrorBody("link_unusable", "This link has expired or was already used. Ask for a new one."),
    )

    @PreDestroy
    fun stop() {
        background.shutdown()
        background.awaitTermination(10, TimeUnit.SECONDS)
    }

    companion object {
        val INVITATION_LIFETIME: Duration = Duration.ofDays(7)
        val RESET_LIFETIME: Duration = Duration.ofHours(24)
        val EMAILED_RESET_LIFETIME: Duration = Duration.ofHours(1)
        val RECOVERY_LIFETIME: Duration = Duration.ofHours(1)
        const val RESETS_PER_HOUR = 3

        /** Browsers do not send the part after #, so the token stays out of server and proxy logs. */
        fun address(origin: String, token: String) = "$origin/link#$token"
    }
}

@RestController
@RequestMapping("/api/links")
class LinkController(private val links: AccountLinks, private val sessions: SessionController) {

    @PostMapping("/forgot")
    @ResponseStatus(HttpStatus.ACCEPTED)
    fun forgot(@RequestBody body: ForgotPasswordRequest, request: HttpServletRequest): Map<String, Boolean> {
        links.forgot(body.login, request.remoteAddr)
        return mapOf("accepted" to true)
    }

    @PostMapping("/check")
    fun check(@RequestBody body: LinkRequest) = links.check(body.token)

    @PostMapping("/password")
    fun choosePassword(@RequestBody body: ChoosePasswordRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        // A link replaces the password, not the second factor.
        return sessions.proceed(links.choosePassword(body, request.remoteAddr), "link", request, response)
    }

    @PostMapping("/passkey/options")
    fun passkeyOptions(@RequestBody body: LinkRequest, request: HttpServletRequest) = links.passkeyOptions(body.token, request)

    @PostMapping("/passkey")
    fun choosePasskey(@RequestBody body: LinkPasskeyRequest, request: HttpServletRequest, response: HttpServletResponse): FactorAdded {
        val (account, codes) = links.choosePasskey(body, request)
        return FactorAdded(sessions.finish(account, "link", request, response), codes)
    }
}
