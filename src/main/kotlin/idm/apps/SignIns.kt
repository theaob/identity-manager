package idm.apps

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import idm.IdmProperties
import idm.auth.SignedOut
import org.slf4j.LoggerFactory
import org.springframework.context.event.EventListener
import org.springframework.http.MediaType
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Knows which sign-ins to applications still count. One ends for good when the person signs out here, or when the
 * account or its access to the application is gone. Applications that want to know are then told, which the
 * standard calls OpenID Connect Back-Channel Logout.
 */
@Component
class SignIns(private val db: JdbcClient, private val keys: SigningKeys, private val properties: IdmProperties) {
    private val log = LoggerFactory.getLogger(javaClass)

    // Some small servers do not understand the offer to switch to HTTP/2.
    private val http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build()

    private class Notice(val signInId: String, val userId: UUID, val attempt: Int, val clientId: String, val application: String, val address: String)

    fun began(id: String, applicationId: UUID, userId: UUID, authVersion: Int, browser: String?) {
        db.sql(
            """
            insert into application_sign_ins (id, application_id, user_id, auth_version, browser)
            values (:id, :applicationId, :userId, :authVersion, :browser::text) on conflict (id) do nothing
            """,
        ).param("id", id).param("applicationId", applicationId).param("userId", userId).param("authVersion", authVersion).param("browser", browser).update()
        // The person may have signed out since the request came in. Either this sees it, or the sign-out sees the new entry.
        db.sql("with ${endWhere("s.id = :id and s.browser in (select browser from signed_out_browsers)")}").param("id", id).update()
    }

    /** Checks the account and its access as they are now. */
    fun goesOn(id: String): Boolean {
        endWithoutAccess(id)
        return db.sql("select exists (select 1 from application_sign_ins where id = :id and ended_at is null)").param("id", id).query(Boolean::class.java).single()
    }

    /** The sign-in here that one to an application came from. */
    fun browserOf(id: String): String? =
        db.sql("select browser from application_sign_ins where id = :id").param("id", id).query { rs, _ -> rs.getString(1) }.list().firstOrNull()

    @EventListener
    fun signedOut(event: SignedOut) {
        if (event.browsers.isEmpty()) return
        event.browsers.forEach { db.sql("insert into signed_out_browsers (browser) values (:browser) on conflict do nothing").param("browser", it).update() }
        val told = db.sql("with ${endWhere("s.browser in (:browsers)")}").param("browsers", event.browsers).update()
        // An application may send the person straight back here, so it should know soon.
        if (told > 0) Thread.startVirtualThread(::deliver)
    }

    /** Access can end in many ways, so this looks at the result instead of waiting for each of them. */
    @Scheduled(fixedDelay = 2_000)
    fun watch() {
        endWithoutAccess(null)
        deliver()
    }

    /** Ends one sign-in if it has lost its access, or all that have. */
    private fun endWithoutAccess(id: String?) {
        db.sql(
            """
            with recursive people as (
                select u.id, u.auth_version from users u
                where u.id in (select user_id from application_sign_ins where ended_at is null and (:id::text is null or id = :id))
                  and u.status = 'ACTIVE' and not u.must_change_password
                  and (not exists (select 1 from user_roles r where r.user_id = u.id)
                       or exists (select 1 from authenticator_apps t where t.user_id = u.id) or exists (select 1 from passkeys k where k.user_id = u.id))
            ), member_of (user_id, group_id) as (
                select user_id, group_id from group_users where user_id in (select id from people)
                union
                select m.user_id, c.parent_id from group_children c join member_of m on m.group_id = c.child_id
            ), allowed as (
                select p.id as user_id, p.auth_version, a.id as application_id from people p cross join applications a where a.for_everyone
                union
                select p.id, p.auth_version, g.application_id from people p join member_of m on m.user_id = p.id join application_groups g on g.group_id = m.group_id
            ), ${endWhere(
                """
                (:id::text is null or s.id = :id)
                and (s.user_id, s.auth_version, s.application_id) not in (select user_id, auth_version, application_id from allowed)
                """,
            )}
            """,
        ).param("id", id).update()
    }

    /** Ends sign-ins and notes whom to tell, in one step. Two servers at once do not both end the same one. */
    private fun endWhere(condition: String) = """
        ended as (
            update application_sign_ins s set ended_at = now() where s.ended_at is null and $condition returning s.id, s.application_id, s.user_id
        )
        insert into sign_out_notices (sign_in_id, application_id, user_id)
        select e.id, e.application_id, e.user_id from ended e join applications a on a.id = e.application_id where a.sign_out_notice_uri <> ''
    """

    /** Takes the notices that are due. Each comes up again later, unless it arrives. */
    private fun deliver() {
        val due = db.sql(
            """
            update sign_out_notices n set attempts = n.attempts + 1, due_at = now() + interval '30 seconds' * power(4, least(n.attempts, 5))
            from applications a
            where a.id = n.application_id
              and n.sign_in_id in (select sign_in_id from sign_out_notices where due_at <= now() and attempts < $ATTEMPTS order by due_at limit 50 for update skip locked)
            returning n.sign_in_id, n.user_id, n.attempts, a.client_id, a.name, a.sign_out_notice_uri
            """,
        ).query { rs, _ ->
            Notice(
                rs.getString("sign_in_id"), rs.getObject("user_id", UUID::class.java), rs.getInt("attempts"),
                rs.getString("client_id"), rs.getString("name"), rs.getString("sign_out_notice_uri"),
            )
        }.list()
        // One that does not answer must not hold up the others.
        due.forEach { Thread.startVirtualThread { deliver(it) } }
    }

    private fun deliver(notice: Notice) {
        // An address that was taken away in the meantime means that the application no longer wants to know.
        val problem = if (notice.address.isEmpty()) null else send(notice)
        if (problem != null) {
            if (notice.attempt == 1) log.warn("{} did not take a sign-out notice at {}: {}. It gets another one soon.", notice.application, notice.address, problem)
            if (notice.attempt < ATTEMPTS) return
            log.warn("{} did not take a sign-out notice after {} attempts: {}", notice.application, ATTEMPTS, problem)
        }
        db.sql("delete from sign_out_notices where sign_in_id = :id").param("id", notice.signInId).update()
    }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 180_000)
    fun removeOld() {
        db.sql("delete from signed_out_browsers where at < now() - interval '1 day'").update()
        // Only left over if the server stopped during the last attempt.
        db.sql("delete from sign_out_notices where attempts >= $ATTEMPTS and due_at < now()").update()
    }

    /** Returns what went wrong, or null. */
    private fun send(notice: Notice): String? = try {
        val request = HttpRequest.newBuilder(URI(notice.address))
            .header("Content-Type", MediaType.APPLICATION_FORM_URLENCODED_VALUE)
            .POST(HttpRequest.BodyPublishers.ofString("logout_token=" + token(notice))).build()
        // The timeout of the request itself would not cover an answer that never ends.
        val answer = http.sendAsync(request, HttpResponse.BodyHandlers.discarding())
        try {
            val status = answer.get(10, TimeUnit.SECONDS).statusCode()
            if (status in 200..299) null else "it answered with $status"
        } finally {
            answer.cancel(true)
        }
    } catch (_: TimeoutException) {
        "it did not answer in time"
    } catch (e: Exception) {
        val cause = if (e is ExecutionException) e.cause ?: e else e
        cause.message ?: cause.javaClass.simpleName
    }

    private fun token(notice: Notice): String {
        val now = Instant.now()
        val claims = JWTClaimsSet.Builder().issuer(properties.origin).audience(notice.clientId).subject(notice.userId.toString())
            .claim(SignInStore.SIGN_IN_ID, notice.signInId).jwtID(UUID.randomUUID().toString())
            .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(120)))
            .claim("events", mapOf("http://schemas.openid.net/event/backchannel-logout" to emptyMap<String, Any>())).build()
        val key = keys.current()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).type(JOSEObjectType("logout+jwt")).build()
        return SignedJWT(header, claims).apply { sign(RSASSASigner(key)) }.serialize()
    }

    private companion object {
        /** Spread over about 40 minutes. */
        const val ATTEMPTS = 5
    }
}
