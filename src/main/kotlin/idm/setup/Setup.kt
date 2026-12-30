package idm.setup

import idm.audit.Audit
import idm.auth.BrowserSessions
import idm.auth.Passwords
import idm.auth.Role
import idm.auth.SessionView
import idm.auth.SignIn
import idm.auth.SignInThrottle
import idm.auth.auditTarget
import idm.auth.randomCode
import idm.auth.toCurrentUser
import idm.common.Checks
import idm.common.Conflict
import idm.common.Invalid
import idm.directory.Account
import idm.directory.UserInput
import idm.directory.UserStore
import idm.directory.clean
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.boot.context.event.ApplicationReadyEvent
import org.springframework.context.event.EventListener
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Service
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.security.MessageDigest
import java.util.HexFormat

data class SetupStatus(val required: Boolean)
data class SetupRequest(
    val code: String,
    val username: String,
    val email: String,
    val displayName: String,
    val password: String,
)

/**
 * Creates the first owner account. A code printed in the server log proves that the person
 * runs the server, so nobody else on the network can claim a new installation first.
 */
@Service
class Setup(
    private val db: JdbcClient,
    private val users: UserStore,
    private val passwords: Passwords,
    private val throttle: SignInThrottle,
    private val audit: Audit,
    private val transaction: TransactionTemplate,
) {
    private val log = LoggerFactory.getLogger(javaClass)

    fun required(): Boolean =
        db.sql("select completed_at is null from setup_state").query(Boolean::class.java).single()

    @EventListener(ApplicationReadyEvent::class)
    fun announceCode() {
        if (!required()) return
        val code = randomCode(4)
        val stored = db.sql("update setup_state set code_hash = :hash where completed_at is null").param("hash", hash(code)).update()
        if (stored > 0) log.warn("\n\n    Setup is not finished. Open the web interface and enter this setup code:\n\n        {}\n", code)
    }

    fun complete(request: SetupRequest, ip: String): Account {
        if (!required()) throw alreadyDone()
        val checks = Checks()
        val input = clean(UserInput(request.username, request.email, request.displayName), checks, finish = false)
        passwords.check(checks, "password", request.password, input.username, input.email)
        checks.done()

        throttle.begin("setup code", ip)?.let { wait -> throw SignIn.tooManyAttempts(wait.toSeconds()) }
        return transaction.execute {
            val (codeHash, done) = db.sql("select code_hash, completed_at is not null as done from setup_state for update")
                .query { rs, _ -> rs.getString("code_hash") to rs.getBoolean("done") }.single()
            if (done) throw alreadyDone()
            val typed = hash(request.code.trim().lowercase())
            if (codeHash == null || !MessageDigest.isEqual(typed.toByteArray(), codeHash.toByteArray())) {
                throw Invalid(mapOf("code" to "This is not the setup code from the latest server start."))
            }
            val id = users.insert(input)
            passwords.set(users.find(id)!!, request.password, temporary = false)
            users.setRoles(id, setOf(Role.OWNER))
            db.sql("update setup_state set completed_at = now(), code_hash = null").update()
            users.recordSignIn(id) // The setup page signs the new owner in.
            val owner = users.find(id)!!
            audit.recordAnonymous("setup.completed", true, ip, owner.auditTarget())
            owner
        }!!
    }

    private fun alreadyDone() = Conflict("setup_done", "Setup is already finished.")

    // The code is random and long, so a plain hash is enough.
    private fun hash(code: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.toByteArray()))
}

@RestController
@RequestMapping("/api/setup")
class SetupController(private val setup: Setup, private val sessions: BrowserSessions) {
    @GetMapping
    fun status() = SetupStatus(setup.required())

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    fun complete(@RequestBody body: SetupRequest, request: HttpServletRequest, response: HttpServletResponse): SessionView {
        val owner = setup.complete(body, request.remoteAddr)
        sessions.start(owner, request, response)
        return SessionView(owner.toCurrentUser())
    }
}
