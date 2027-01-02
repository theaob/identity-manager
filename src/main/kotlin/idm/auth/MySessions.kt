package idm.auth

import idm.IdmProperties
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.common.NotFound
import idm.common.sha256
import idm.directory.UserStore
import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import org.springframework.security.core.context.SecurityContext
import org.springframework.security.web.context.HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY
import org.springframework.session.FindByIndexNameSessionRepository
import org.springframework.session.Session
import org.springframework.stereotype.Service
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.time.Instant

data class MySession(
    /** A hash, because the real session ID would let someone take the session over. */
    val id: String,
    val current: Boolean,
    val signedInAt: Instant,
    val lastUsedAt: Instant,
    val ip: String?,
    val userAgent: String?,
)

/** Lets people see where they are signed in, and end sessions they do not recognise. */
@Service
class MySessions(
    private val repository: FindByIndexNameSessionRepository<out Session>,
    private val users: UserStore,
    private val audit: Audit,
    private val properties: IdmProperties,
    private val browsers: BrowserSessions,
) {
    fun list(actor: Actor, currentId: String): List<MySession> = active(actor).map {
        MySession(
            publicId(it.id), it.id == currentId, it.creationTime, it.lastAccessedTime,
            it.getAttribute(BrowserSessions.IP), it.getAttribute(BrowserSessions.USER_AGENT),
        )
    }.sortedWith(compareByDescending<MySession> { it.current }.thenByDescending { it.lastUsedAt })

    fun end(actor: Actor, id: String) {
        val session = active(actor).firstOrNull { publicId(it.id) == id } ?: throw NotFound("The session")
        end(actor, listOf(session))
    }

    fun endOthers(actor: Actor, currentId: String) = end(actor, active(actor).filter { it.id != currentId })

    /** Signs a person out in one browser, which may not be the one that the request came from. See [BrowserSessions.browser]. */
    fun endBrowser(userId: String, browser: String) {
        sessionsOf(userId).filter { BrowserSessions.browserIn(it.getAttribute(BrowserSessions.BROWSER)) == browser }
            .forEach { repository.deleteById(it.id) }
        browsers.signedOut(listOf(browser))
    }

    private fun end(actor: Actor, sessions: List<Session>) {
        if (sessions.isEmpty()) return
        sessions.forEach { repository.deleteById(it.id) }
        browsers.signedOut(sessions.mapNotNull { BrowserSessions.browserIn(it.getAttribute(BrowserSessions.BROWSER)) })
        audit.record(actor, "session.ended", AuditTarget("user", actor.id, actor.username), mapOf("count" to sessions.size))
    }

    /** Sessions that still work. Ones from before a password change stay in the database until they expire. */
    private fun active(actor: Actor): List<Session> {
        val account = users.find(actor.id) ?: return emptyList()
        val oldest = Instant.now().minus(properties.sessionMaxAge)
        return sessionsOf(actor.id.toString()).filter { session ->
            val principal = session.getAttribute<SecurityContext>(SPRING_SECURITY_CONTEXT_KEY)?.authentication?.principal as? SessionPrincipal
            principal?.authVersion == account.authVersion && !session.isExpired && session.creationTime > oldest
        }
    }

    /**
     * Loads each session by itself. The library reads all of a person's sessions in one query without an order,
     * and when the rows of two sessions mix, parts of them are missing.
     */
    private fun sessionsOf(userId: String): List<Session> = repository.findByPrincipalName(userId).keys.mapNotNull(repository::findById)

    private fun publicId(id: String) =
        sha256(id).take(32)
}

@RestController
@RequestMapping("/api/me/sessions")
class MySessionsController(private val sessions: MySessions) {
    @GetMapping
    fun list(request: HttpServletRequest) = sessions.list(Actor.current(), request.session.id)

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun end(@PathVariable id: String) = sessions.end(Actor.current(), id)

    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun endOthers(request: HttpServletRequest) = sessions.endOthers(Actor.current(), request.session.id)
}
