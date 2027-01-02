package idm.auth

import idm.IdmProperties
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.common.ApiException
import idm.common.Checks
import idm.common.Conflict
import idm.common.ErrorBody
import idm.common.Invalid
import idm.common.randomToken
import idm.directory.Account
import idm.directory.AccountStatus
import idm.directory.UserStore
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.context.ApplicationEventPublisher
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.context.HttpSessionSecurityContextRepository
import org.springframework.stereotype.Component
import org.springframework.stereotype.Service
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.filter.OncePerRequestFilter
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import java.util.UUID

data class CurrentUser(
    val id: UUID,
    val username: String,
    val email: String,
    val displayName: String,
    val roles: Set<Role>,
    val permissions: Set<Permission>,
    val mustChangePassword: Boolean,
    val mustAddSecondFactor: Boolean,
)

/** After the right password, [secondFactor] says what else the person can use to finish signing in. */
data class SessionView(val user: CurrentUser?, val secondFactor: SecondFactorChoice? = null)
data class SecondFactorChoice(val app: Boolean, val passkey: Boolean)
data class SignInRequest(val username: String, val password: String)
data class PasswordRequest(val password: String)
data class PasskeyRequest(val credential: JsonNode)

/** [currentPassword] stays empty for someone who only has passkeys. */
data class ChangePasswordRequest(val currentPassword: String = "", val newPassword: String)

fun Account.toCurrentUser() = CurrentUser(
    id, username, email, displayName, roles,
    Permission.entries.filter { p -> roles.any { it in p.roles } }.toSet(),
    mustChangePassword, mustAddSecondFactor,
)

/** People signed out in these browsers. See [BrowserSessions.browser]. */
data class SignedOut(val browsers: List<String>)

/** Starts and ends browser sessions. */
@Component
class BrowserSessions(private val events: ApplicationEventPublisher) {
    private val contexts = HttpSessionSecurityContextRepository()

    fun start(account: Account, request: HttpServletRequest, response: HttpServletResponse) {
        val before = request.getSession(false)?.getAttribute(BROWSER)
        val browser = browser(account, request) ?: randomToken()
        // A brand-new session, so an ID planted before sign-in is worthless afterwards.
        request.getSession(false)?.invalidate()
        // Somebody else was signed in here until now, and could not end what they opened any more.
        browserIn(before)?.takeIf { it != browser }?.let { signedOut(listOf(it)) }
        val session = request.getSession(true)
        // So that people recognise their sessions. See MySessions.
        session.setAttribute(BROWSER, "${account.id} $browser")
        session.setAttribute(IP, request.remoteAddr)
        session.setAttribute(USER_AGENT, request.getHeader("User-Agent")?.take(500))
        confirm(request)
        val context = SecurityContextHolder.createEmptyContext()
        context.authentication = UsernamePasswordAuthenticationToken.authenticated(
            SessionPrincipal(account.id, account.authVersion), null, emptyList(),
        )
        SecurityContextHolder.setContext(context)
        contexts.saveContext(context, request, response)
    }

    /** Replaces the current session after a change that ended all of them. It does not count as a new proof. */
    fun renew(account: Account, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val provedAt = request.session.getAttribute(PROVED_AT)
        start(account, request, response)
        request.session.setAttribute(PROVED_AT, provedAt)
        return SessionView(account.toCurrentUser())
    }

    /** Remembers that the password was right, until the second factor follows. This is not a signed-in session. */
    fun hold(account: Account, request: HttpServletRequest) {
        val browser = request.getSession(false)?.getAttribute(BROWSER)
        end(request)
        val session = request.getSession(true)
        session.setAttribute(BROWSER, browser)
        session.maxInactiveInterval = HOLD_SECONDS
        session.setAttribute(HELD, SessionPrincipal(account.id, account.authVersion))
        session.setAttribute(HELD_AT, System.currentTimeMillis())
    }

    fun held(request: HttpServletRequest): SessionPrincipal? {
        val session = request.getSession(false) ?: return null
        val at = session.getAttribute(HELD_AT) as? Long ?: return null
        return (session.getAttribute(HELD) as? SessionPrincipal)?.takeIf { System.currentTimeMillis() - at < HOLD_SECONDS * 1000L }
    }

    /** Remembers that the person has just proved who they are. */
    fun confirm(request: HttpServletRequest) = request.session.setAttribute(PROVED_AT, System.currentTimeMillis())

    /** Guards changes to passwords and second factors, so that nobody can make them on a computer left unlocked. */
    fun requireRecentProof(request: HttpServletRequest) {
        val at = request.session.getAttribute(PROVED_AT) as? Long ?: 0
        if (System.currentTimeMillis() - at > PROOF_SECONDS * 1000L) {
            throw ApiException(HttpStatus.FORBIDDEN, ErrorBody("confirm_required", "Confirm that it is you first."))
        }
    }

    /** When the person last typed their password or used their passkey. */
    fun provedAt(request: HttpServletRequest): Instant =
        Instant.ofEpochMilli(request.session.getAttribute(PROVED_AT) as? Long ?: request.session.creationTime)

    /**
     * Names the person's sign-in in this browser, for the applications opened from it. It stays the same when they
     * sign in again on top, so that signing out later ends all of them.
     */
    fun browser(account: Account, request: HttpServletRequest): String? =
        (request.getSession(false)?.getAttribute(BROWSER) as? String)?.let(::split)?.takeIf { (owner, _) -> owner == account.id.toString() }?.second

    /** Ends the session because the person wants it. Applications opened from it then end theirs. */
    fun signOut(request: HttpServletRequest) {
        val browser = browserIn(request.getSession(false)?.getAttribute(BROWSER))
        end(request)
        signedOut(listOfNotNull(browser))
    }

    fun signedOut(browsers: List<String>) = events.publishEvent(SignedOut(browsers))

    /** Only ends the session here, such as when it is too old. */
    fun end(request: HttpServletRequest) {
        request.getSession(false)?.invalidate()
        SecurityContextHolder.clearContext()
    }

    companion object {
        const val BROWSER = "browser"
        fun browserIn(attribute: Any?): String? = (attribute as? String)?.let(::split)?.second
        private fun split(attribute: String) = attribute.substringBefore(' ') to attribute.substringAfter(' ')

        const val IP = "ip"
        const val USER_AGENT = "userAgent"
        const val PROVED_AT = "provedAt"
        private const val HELD = "held"
        private const val HELD_AT = "heldAt"
        private const val HOLD_SECONDS = 300
        private const val PROOF_SECONDS = 600
    }
}

/** Finds out who a session belongs to, using the account as it is now. */
@Component
class SignedIn(private val users: UserStore, private val sessions: BrowserSessions, private val properties: IdmProperties) {
    /** Ends the session and returns null if it is too old, or if the account was disabled or reset since. */
    fun account(request: HttpServletRequest): Account? {
        val principal = SecurityContextHolder.getContext().authentication?.principal as? SessionPrincipal ?: return null
        val account = users.find(principal.userId)
        val started = request.getSession(false)?.creationTime ?: 0
        val expired = Instant.ofEpochMilli(started).plus(properties.sessionMaxAge) < Instant.now()
        if (account == null || expired || account.status != AccountStatus.ACTIVE || account.authVersion != principal.authVersion) {
            sessions.end(request)
            return null
        }
        return account
    }
}

/**
 * Turns the session into an [Actor] on every API request, using the account as it is now.
 * Disabling someone, changing their roles or resetting their password therefore works at once.
 */
class ActorFilter(private val signedIn: SignedIn, private val json: JsonMapper) : OncePerRequestFilter() {

    override fun shouldNotFilter(request: HttpServletRequest) = !request.servletPath.startsWith("/api/")

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val account = signedIn.account(request)
        if (account != null) {
            val context = SecurityContextHolder.createEmptyContext()
            context.authentication = UsernamePasswordAuthenticationToken.authenticated(account.asActor(request.remoteAddr), null, emptyList())
            SecurityContextHolder.setContext(context)
            val problem = when {
                account.mustChangePassword && request.servletPath !in ALLOWED_WITH_TEMPORARY_PASSWORD ->
                    ErrorBody("password_change_required", "Choose a new password first.")
                account.mustAddSecondFactor && ALLOWED_WITHOUT_SECOND_FACTOR.none { request.servletPath == it || request.servletPath.startsWith("$it/") } ->
                    ErrorBody("second_factor_required", "Add a second factor first.")
                else -> null
            }
            if (problem != null) {
                response.status = HttpStatus.FORBIDDEN.value()
                response.contentType = MediaType.APPLICATION_JSON_VALUE
                json.writeValue(response.outputStream, problem)
                return
            }
        }
        chain.doFilter(request, response)
    }

    private companion object {
        val ALLOWED_WITH_TEMPORARY_PASSWORD = setOf("/api/session", "/api/me/password", "/api/setup", "/api/settings")
        val ALLOWED_WITHOUT_SECOND_FACTOR = setOf("/api/session", "/api/me", "/api/setup", "/api/settings", "/api/links")
    }
}

@Service
class SignIn(
    private val users: UserStore,
    private val passwords: Passwords,
    private val factors: SecondFactors,
    private val throttle: SignInThrottle,
    private val audit: Audit,
    private val transaction: TransactionTemplate,
) {
    /** Checks the password. An account with a second factor is not signed in yet after this. */
    fun checkPassword(login: String, password: String, ip: String): Account {
        val checks = Checks()
        checks.that(login.isNotBlank() && login.length <= 254, "username", "Enter your username or email address.")
        checks.that(password.isNotEmpty() && password.length <= Passwords.MAX_LENGTH, "password", "Enter your password.")
        checks.done()

        throttle.begin(login, ip)?.let { wait -> throw tooManyAttempts(wait.toSeconds()) }

        val account = users.findByLogin(login.trim())
        val correct = passwords.verify(account, password)
        if (account == null || !correct || account.status != AccountStatus.ACTIVE) {
            val reason = when {
                account == null -> "unknown_account"
                !correct -> "wrong_password"
                else -> "account_disabled"
            }
            // The typed name is not logged for unknown accounts: people sometimes type their password there.
            audit.recordAnonymous("session.sign_in", false, ip, account?.auditTarget(), mapOf("reason" to reason))
            throw ApiException(HttpStatus.UNAUTHORIZED, ErrorBody("wrong_credentials", "The username or password is wrong."))
        }
        throttle.succeeded(login, ip)
        return account
    }

    /** The second step. [held] is the account whose password was right a moment ago. */
    fun checkCode(held: SessionPrincipal?, code: String, ip: String): Pair<Account, String> {
        val account = held?.let { users.find(it.userId) }?.takeIf { it.status == AccountStatus.ACTIVE && it.authVersion == held.authVersion }
            ?: throw Conflict("start_again", "This took too long. Sign in again.")
        val method = factors.checkCode(account, code, ip)
        if (method == null) {
            audit.recordAnonymous("session.sign_in", false, ip, account.auditTarget(), mapOf("reason" to "wrong_code"))
            throw Invalid(mapOf("code" to "This code is wrong or was already used."))
        }
        return account to method
    }

    fun completed(account: Account, ip: String, method: String) {
        users.recordSignIn(account.id)
        audit.record(account.asActor(ip), "session.sign_in", account.auditTarget(), mapOf("method" to method))
    }

    /** Has someone who is already signed in type their password again. */
    fun confirmPassword(actor: Actor, password: String, ip: String) {
        val account = users.find(actor.id)!!
        throttle.begin(account.username, ip)?.let { wait -> throw tooManyAttempts(wait.toSeconds()) }
        if (password.length > Passwords.MAX_LENGTH || !passwords.verify(account, password)) throw Invalid(mapOf("password" to "This is not your password."))
        throttle.succeeded(account.username, ip)
    }

    fun changePassword(actor: Actor, request: ChangePasswordRequest, ip: String): Account {
        val account = users.find(actor.id) ?: error("Signed-in account is gone")
        val checks = Checks()
        passwords.check(checks, "newPassword", request.newPassword, account.username, account.email)
        checks.that(request.currentPassword != request.newPassword, "newPassword", "Choose a password you are not using now.")
        checks.that(request.currentPassword.length <= Passwords.MAX_LENGTH, "currentPassword", "This is not your current password.")
        checks.done()

        if (account.passwordHash != null) {
            // The same limits as sign-in, so a session left open cannot be used to guess the password.
            throttle.begin(account.username, ip)?.let { wait -> throw tooManyAttempts(wait.toSeconds()) }
            if (!passwords.verify(account, request.currentPassword)) {
                throw Invalid(mapOf("currentPassword" to "This is not your current password."))
            }
            throttle.succeeded(account.username, ip)
        }
        return transaction.execute {
            passwords.set(users.lockOwn(actor), request.newPassword, temporary = false)
            audit.record(actor, "user.password_changed", account.auditTarget())
            users.find(account.id)!!
        }
    }

    companion object {
        fun tooManyAttempts(seconds: Long) = ApiException(
            HttpStatus.TOO_MANY_REQUESTS,
            ErrorBody("too_many_attempts", "Too many attempts. Try again in ${waitText(seconds)}."),
            retryAfterSeconds = seconds,
        )

        private fun waitText(seconds: Long) =
            if (seconds <= 90) "$seconds seconds" else "${(seconds + 59) / 60} minutes"
    }
}

fun Account.asActor(ip: String?) = Actor(id, username, roles, mustChangePassword, ip, authVersion)

fun Account.auditTarget() = AuditTarget("user", id, username)

@RestController
@RequestMapping("/api")
class SessionController(
    private val signIn: SignIn,
    private val passkeys: Passkeys,
    private val sessions: BrowserSessions,
    private val users: UserStore,
    private val audit: Audit,
) {
    /** Also hands the browser its CSRF cookie, so the web interface calls this first. */
    @GetMapping("/session")
    fun current(request: HttpServletRequest): SessionView {
        val actor = SecurityContextHolder.getContext().authentication?.principal as? Actor
        if (actor != null) return SessionView(users.find(actor.id)?.toCurrentUser())
        val held = sessions.held(request)?.let { h -> users.find(h.userId)?.takeIf { it.authVersion == h.authVersion } }
        return SessionView(null, held?.choice())
    }

    @PostMapping("/session")
    fun signIn(@RequestBody body: SignInRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val account = signIn.checkPassword(body.username, body.password, request.remoteAddr)
        return proceed(account, "password", request, response)
    }

    /** Finishes signing in, or asks for the second factor first. */
    fun proceed(account: Account, method: String, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        if (!account.hasSecondFactor) return finish(account, method, request, response)
        sessions.hold(account, request)
        return SessionView(null, account.choice())
    }

    fun finish(account: Account, method: String, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        signIn.completed(account, request.remoteAddr, method)
        sessions.start(account, request, response)
        return SessionView(account.toCurrentUser())
    }

    @PostMapping("/session/code")
    fun signInWithCode(@RequestBody body: CodeRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val (account, method) = signIn.checkCode(sessions.held(request), body.code, request.remoteAddr)
        return finish(account, method, request, response)
    }

    @PostMapping("/session/passkey/options")
    fun passkeyOptions(request: HttpServletRequest) = passkeys.requestOptions(request)

    @PostMapping("/session/passkey")
    fun signInWithPasskey(@RequestBody body: PasskeyRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView =
        finish(passkeys.signIn(body.credential, request), "passkey", request, response)

    /** Proves again who is there, before a change to passwords or second factors. */
    @PostMapping("/me/confirm/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun confirmPassword(@RequestBody body: PasswordRequest, request: HttpServletRequest) {
        signIn.confirmPassword(Actor.current(), body.password, request.remoteAddr)
        sessions.confirm(request)
    }

    @PostMapping("/me/confirm/passkey")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun confirmPasskey(@RequestBody body: PasskeyRequest, request: HttpServletRequest) {
        if (passkeys.signIn(body.credential, request).id != Actor.current().id) throw Conflict("other_account", "This passkey belongs to another account.")
        sessions.confirm(request)
    }

    private fun Account.choice() = SecondFactorChoice(hasApp, hasPasskey)

    @DeleteMapping("/session")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun signOut(request: HttpServletRequest) {
        val actor = SecurityContextHolder.getContext().authentication?.principal as? Actor
        if (actor != null) audit.record(actor, "session.sign_out", AuditTarget("user", actor.id, actor.username))
        sessions.signOut(request)
    }

    @PostMapping("/me/password")
    fun changePassword(@RequestBody body: ChangePasswordRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        if (users.find(Actor.current().id)!!.passwordHash == null) sessions.requireRecentProof(request)
        val account = signIn.changePassword(Actor.current(), body, request.remoteAddr)
        return sessions.renew(account, request, response)
    }
}
