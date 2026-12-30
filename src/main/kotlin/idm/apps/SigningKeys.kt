package idm.apps

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import idm.common.SecretBox
import org.slf4j.LoggerFactory
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Optional
import java.util.concurrent.ConcurrentHashMap

/**
 * The keys that sign tokens. Applications fetch the public halves to check a token.
 *
 * A new key is published for a while before it is used, so that applications know it in time. An old one stays
 * published until every token it signed has expired, and long enough for sign-out requests that carry an old token.
 */
@Component
class SigningKeys(private val db: JdbcClient, private val box: SecretBox, private val transaction: TransactionTemplate) : JWKSource<SecurityContext> {
    private val log = LoggerFactory.getLogger(javaClass)
    private val opened = ConcurrentHashMap<String, Optional<RSAKey>>()

    private data class Stored(val key: RSAKey, val createdAt: Instant)

    /** The key that signs new tokens. */
    fun current(): RSAKey {
        val keys = load().ifEmpty { rotate() }
        val inUse = keys.firstOrNull { it.createdAt < Instant.now() - PUBLISHED_BEFORE_USE }
        return (inUse ?: keys.last()).key
    }

    override fun get(selector: JWKSelector, context: SecurityContext?): List<JWK> =
        selector.select(JWKSet(load().ifEmpty { rotate() }.map { it.key }))

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 5_000)
    fun rotateOnSchedule() {
        rotate()
    }

    /** Makes a new key when the newest is old enough, and removes keys that nothing needs any more. */
    private fun rotate(): List<Stored> = transaction.execute {
        // One server at a time, so that two of them do not both make a key.
        db.sql("select 1 from pg_advisory_xact_lock($LOCK)").query { _, _ -> 1 }.single()
        val now = Instant.now()
        val before = load()
        if (before.isEmpty() || before.first().createdAt < now - REPLACED_AFTER) {
            val key = RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).keyIDFromThumbprint(true).generate()
            db.sql("insert into signing_keys (id, key) values (:id, :key)")
                .param("id", key.keyID).param("key", box.seal(key.toJSONString().toByteArray(), context(key.keyID))).update()
            log.info("Made signing key {}", key.keyID)
        }
        val keys = load()
        // A key retires when the next one, which stands before it in the list, comes into use.
        keys.zipWithNext().filter { (next, _) -> next.createdAt < now - PUBLISHED_BEFORE_USE - KEPT_AFTER_USE }.forEach { (_, retired) ->
            db.sql("delete from signing_keys where id = :id").param("id", retired.key.keyID).update()
            log.info("Removed signing key {}", retired.key.keyID)
        }
        load()
    }!!

    /** Newest first. */
    private fun load(): List<Stored> =
        db.sql("select id, key, created_at from signing_keys order by created_at desc, id").query { rs, _ ->
            open(rs.getString("id"), rs.getString("key"))?.let { Stored(it, rs.getObject("created_at", OffsetDateTime::class.java).toInstant()) }
        }.list().filterNotNull()

    /** A key from before IDM_SECRET_KEY changed is as good as gone. People then sign in to their applications again. */
    private fun open(id: String, sealed: String): RSAKey? = opened.computeIfAbsent(id) {
        try {
            Optional.of(RSAKey.parse(String(box.open(sealed, context(id)))))
        } catch (_: IllegalStateException) {
            log.warn("Signing key {} cannot be read. Did IDM_SECRET_KEY change?", id)
            Optional.empty()
        }
    }.orElse(null)

    private fun context(id: String) = "signing key $id"

    private companion object {
        const val LOCK = 4203L
        val REPLACED_AFTER: Duration = Duration.ofDays(90)
        val PUBLISHED_BEFORE_USE: Duration = Duration.ofDays(1)
        val KEPT_AFTER_USE: Duration = Duration.ofDays(30)
    }
}
