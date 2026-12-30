package idm.auth

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import kotlin.math.min

/**
 * Slows down password guessing. Failures are counted three ways:
 *  - one account from one address, which blocks early without locking the person out elsewhere
 *  - one account from anywhere, which catches guessing spread over many addresses
 *  - one address against any account, which catches one password tried on many accounts
 */
@Service
class SignInThrottle(private val db: JdbcClient) {

    private data class Counter(val key: String, val limit: Int)

    private fun counters(login: String, ip: String, what: String): List<Counter> {
        val name = login.trim().lowercase()
        return listOf(
            Counter(hash(what, "pair", name, ip), 5),
            Counter(hash(what, "account", name), 25),
            Counter(hash(what, "address", ip), 60),
        ).sortedBy { it.key } // a fixed order, so two requests cannot deadlock
    }

    /**
     * Counts an attempt before the password is checked, so parallel guesses cannot slip past the limit.
     * Returns null when the attempt may go ahead, or how long to wait. Each [what] is counted separately.
     */
    @Transactional
    fun begin(login: String, ip: String, what: String = SIGN_IN): Duration? {
        val counters = counters(login, ip, what)
        val failures = counters.map { counter ->
            db.sql("insert into sign_in_throttle (key) values (:key) on conflict (key) do nothing")
                .param("key", counter.key).update()
            val (count, wait) = db.sql(
                """
                select case when last_attempt_at < now() - interval '$FORGET_AFTER_MINUTES minutes' then 0 else failures end as count,
                       coalesce(ceil(extract(epoch from blocked_until - now())), 0)::bigint as wait
                from sign_in_throttle where key = :key for update
                """,
            ).param("key", counter.key).query { rs, _ -> rs.getInt("count") to rs.getLong("wait") }.single()
            if (wait > 0) return Duration.ofSeconds(wait)
            count + 1
        }
        counters.zip(failures).forEach { (counter, count) ->
            db.sql(
                """
                update sign_in_throttle set failures = :count, last_attempt_at = now(),
                       blocked_until = now() + make_interval(secs => :block)
                where key = :key
                """,
            ).param("count", count).param("block", blockSeconds(count, counter.limit).toDouble()).param("key", counter.key).update()
        }
        return null
    }

    /** Takes back the attempt counted by [begin], because the password was right. */
    @Transactional
    fun succeeded(login: String, ip: String, what: String = SIGN_IN) {
        val pair = hash(what, "pair", login.trim().lowercase(), ip)
        counters(login, ip, what).forEach {
            db.sql(
                """
                update sign_in_throttle set blocked_until = null,
                       failures = case when key = :pair then 0 else greatest(failures - 1, 0) end
                where key = :key
                """,
            ).param("pair", pair).param("key", it.key).update()
        }
    }

    private fun blockSeconds(failures: Int, limit: Int): Long =
        if (failures < limit) 0 else min(30L shl min(failures - limit, 10), MAX_BLOCK_SECONDS)

    /** Hashed so that keys have a fixed size and mistyped passwords in the name field are not stored. */
    private fun hash(vararg parts: String): String =
        HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(parts.joinToString("\u0000").toByteArray()))

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 60_000)
    fun removeOldCounters() {
        db.sql("delete from sign_in_throttle where last_attempt_at < now() - interval '1 day'").update()
    }

    private companion object {
        const val SIGN_IN = "sign-in"
        const val MAX_BLOCK_SECONDS = 15 * 60L
        const val FORGET_AFTER_MINUTES = 30
    }
}
