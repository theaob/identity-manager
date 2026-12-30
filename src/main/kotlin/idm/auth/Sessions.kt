package idm.auth

import idm.IdmProperties
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.common.ApiException
import idm.common.Checks
import idm.common.ErrorBody
import idm.common.Invalid
import idm.directory.Account
import idm.directory.AccountStatus
import idm.directory.UserStore
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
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
)

data class SessionView(val user: CurrentUser?)
data class SignInRequest(val username: String, val password: String)
data class ChangePasswordRequest(val currentPassword: String, val newPassword: String)

fun Account.toCurrentUser() = CurrentUser(
    id, username, email, displayName, roles,
    Permission.entries.filter { p -> roles.any { it in p.roles } }.toSet(),
    mustChangePassword,
)

/** Starts and ends browser sessions. */
@Component
class BrowserSessions {
    private val contexts = HttpSessionSecurityContextRepository()

    fun start(account: Account, request: HttpServletRequest, response: HttpServletResponse) {
        // A brand-new session, so an ID planted before sign-in is worthless afterwards.
        request.getSession(false)?.invalidate()
        val session = request.getSession(true)
        // So that people recognise their sessions. See MySessions.
        session.setAttribute(IP, request.remoteAddr)
        session.setAttribute(USER_AGENT, request.getHeader("User-Agent")?.take(500))
        val context = SecurityContextHolder.createEmptyContext()
        context.authentication = UsernamePasswordAuthenticationToken.authenticated(
            SessionPrincipal(account.id, account.authVersion), null, emptyList(),
        )
        SecurityContextHolder.setContext(context)
        contexts.saveContext(context, request, response)
    }

    fun end(request: HttpServletRequest) {
        request.getSession(false)?.invalidate()
        SecurityContextHolder.clearContext()
    }

    companion object {
        const val IP = "ip"
        const val USER_AGENT = "userAgent"
    }
}

/**
 * Turns the session into an [Actor] on every API request, using the account as it is now.
 * Disabling someone, changing their roles or resetting their password therefore works at once.
 */
class ActorFilter(
    private val users: UserStore,
    private val sessions: BrowserSessions,
    private val properties: IdmProperties,
    private val json: JsonMapper,
) : OncePerRequestFilter() {

    override fun shouldNotFilter(request: HttpServletRequest) = !request.requestURI.startsWith("/api/")

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val principal = SecurityContextHolder.getContext().authentication?.principal as? SessionPrincipal
        if (principal != null) {
            val account = users.find(principal.userId)
            val started = request.getSession(false)?.creationTime ?: 0
            val expired = Instant.ofEpochMilli(started).plus(properties.sessionMaxAge) < Instant.now()
            if (account == null || expired || account.status != AccountStatus.ACTIVE || account.authVersion != principal.authVersion) {
                sessions.end(request)
            } else {
                val actor = Actor(account.id, account.username, account.roles, account.mustChangePassword, request.remoteAddr)
                val context = SecurityContextHolder.createEmptyContext()
                context.authentication = UsernamePasswordAuthenticationToken.authenticated(actor, null, emptyList())
                SecurityContextHolder.setContext(context)
                if (actor.mustChangePassword && request.requestURI !in ALLOWED_WITH_TEMPORARY_PASSWORD) {
                    response.status = HttpStatus.FORBIDDEN.value()
                    response.contentType = MediaType.APPLICATION_JSON_VALUE
                    json.writeValue(response.outputStream, ErrorBody("password_change_required", "Choose a new password first."))
                    return
                }
            }
        }
        chain.doFilter(request, response)
    }

    private companion object {
        val ALLOWED_WITH_TEMPORARY_PASSWORD = setOf("/api/session", "/api/me/password", "/api/setup")
    }
}

@Service
class SignIn(
    private val users: UserStore,
    private val passwords: Passwords,
    private val throttle: SignInThrottle,
    private val audit: Audit,
    private val transaction: TransactionTemplate,
) {
    fun signIn(login: String, password: String, ip: String): Account {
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
        completed(account, ip)
        return account
    }

    fun completed(account: Account, ip: String) {
        users.recordSignIn(account.id)
        audit.record(Actor(account.id, account.username, account.roles, account.mustChangePassword, ip), "session.sign_in", account.auditTarget())
    }

    fun changePassword(actor: Actor, request: ChangePasswordRequest, ip: String): Account {
        val account = users.find(actor.id) ?: error("Signed-in account is gone")
        val checks = Checks()
        passwords.check(checks, "newPassword", request.newPassword, account.username, account.email)
        checks.that(request.currentPassword != request.newPassword, "newPassword", "Choose a password you are not using now.")
        checks.that(request.currentPassword.length <= Passwords.MAX_LENGTH, "currentPassword", "This is not your current password.")
        checks.done()

        // The same limits as sign-in, so a session left open cannot be used to guess the password.
        throttle.begin(account.username, ip)?.let { wait -> throw tooManyAttempts(wait.toSeconds()) }
        if (!passwords.verify(account, request.currentPassword)) {
            throw Invalid(mapOf("currentPassword" to "This is not your current password."))
        }
        throttle.succeeded(account.username, ip)
        transaction.executeWithoutResult {
            passwords.set(account, request.newPassword, temporary = false)
            audit.record(actor, "user.password_changed", account.auditTarget())
        }
        return users.find(account.id)!!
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

fun Account.auditTarget() = AuditTarget("user", id, username)

@RestController
@RequestMapping("/api")
class SessionController(
    private val signIn: SignIn,
    private val sessions: BrowserSessions,
    private val users: UserStore,
    private val audit: Audit,
) {
    /** Also hands the browser its CSRF cookie, so the web interface calls this first. */
    @GetMapping("/session")
    fun current(): SessionView {
        val actor = SecurityContextHolder.getContext().authentication?.principal as? Actor
        return SessionView(actor?.let { users.find(it.id)?.toCurrentUser() })
    }

    @PostMapping("/session")
    fun signIn(@RequestBody body: SignInRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val account = signIn.signIn(body.username, body.password, request.remoteAddr)
        sessions.start(account, request, response)
        return SessionView(account.toCurrentUser())
    }

    @DeleteMapping("/session")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun signOut(request: HttpServletRequest) {
        val actor = SecurityContextHolder.getContext().authentication?.principal as? Actor
        if (actor != null) audit.record(actor, "session.sign_out", AuditTarget("user", actor.id, actor.username))
        sessions.end(request)
    }

    @PostMapping("/me/password")
    fun changePassword(@RequestBody body: ChangePasswordRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val account = signIn.changePassword(Actor.current(), body, request.remoteAddr)
        // The change ended every session, including this one, so start a new one here.
        sessions.start(account, request, response)
        return SessionView(account.toCurrentUser())
    }
}
