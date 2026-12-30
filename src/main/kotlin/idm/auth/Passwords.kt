package idm.auth

import idm.common.ApiException
import idm.common.Checks
import idm.common.ErrorBody
import idm.directory.Account
import idm.directory.AccountOwner
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.stereotype.Component
import org.springframework.stereotype.Service
import java.security.SecureRandom
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/** Checks a password against the system that owns the account. The AD connector will add a second one. */
interface PasswordVerifier {
    val owner: AccountOwner
    fun verify(account: Account, password: String): Boolean
}

/** Argon2id with 19 MiB of memory and 2 passes. */
@Component
class PasswordHasher {
    private val argon2 = Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2)

    // Each hash uses 19 MiB, so a burst of sign-ins must queue rather than exhaust memory.
    private val slots = Semaphore(maxOf(4, Runtime.getRuntime().availableProcessors() * 2))

    /** Compared against when there is no account, so that takes as long as a wrong password. */
    private val decoy: String = argon2.encode("no-such-account")!!

    fun hash(password: String): String = limited { argon2.encode(password)!! }

    fun matches(password: String, hash: String?): Boolean = limited {
        argon2.matches(password, hash ?: decoy) && hash != null
    }

    private fun <T> limited(work: () -> T): T {
        if (!slots.tryAcquire(10, TimeUnit.SECONDS)) {
            throw ApiException(
                HttpStatus.SERVICE_UNAVAILABLE,
                ErrorBody("busy", "The server is busy. Try again in a moment."),
                retryAfterSeconds = 5,
            )
        }
        try {
            return work()
        } finally {
            slots.release()
        }
    }
}

@Component
class AppPasswordVerifier(private val hasher: PasswordHasher) : PasswordVerifier {
    override val owner = AccountOwner.APP
    override fun verify(account: Account, password: String) = hasher.matches(password, account.passwordHash)
}

/**
 * The only place that checks or changes passwords. The Kerberos server will hook in here,
 * because its keys can only be made while the typed password is at hand.
 */
@Service
class Passwords(
    private val db: JdbcClient,
    private val hasher: PasswordHasher,
    private val links: LinkStore,
    verifiers: List<PasswordVerifier>,
) {
    private val byOwner = verifiers.associateBy { it.owner }

    fun verify(account: Account?, password: String): Boolean {
        if (account == null) {
            hasher.matches(password, null)
            return false
        }
        return byOwner.getValue(account.owner).verify(account, password)
    }

    /** Stores a new password, ends every session of the account and cancels its open links. */
    fun set(account: Account, password: String, temporary: Boolean) {
        check(account.owner == AccountOwner.APP) { "The app only sets passwords of accounts it owns" }
        db.sql(
            """
            update users set password_hash = :hash, must_change_password = :temporary,
                             auth_version = auth_version + 1, updated_at = now()
            where id = :id
            """,
        ).param("hash", hasher.hash(password)).param("temporary", temporary).param("id", account.id).update()
        links.deleteAll(account.id)
    }

    /** Removes the password, so that nobody can sign in with it until the person has chosen a new one. */
    fun clear(account: Account) {
        check(account.owner == AccountOwner.APP) { "The app only changes passwords of accounts it owns" }
        db.sql(
            """
            update users set password_hash = null, must_change_password = false,
                             auth_version = auth_version + 1, updated_at = now()
            where id = :id
            """,
        ).param("id", account.id).update()
        links.deleteAll(account.id)
    }

    fun check(checks: Checks, field: String, password: String, username: String, email: String) {
        checks.that(password.length >= MIN_LENGTH, field, "Use at least $MIN_LENGTH characters.")
        checks.that(password.length <= MAX_LENGTH, field, "Use at most $MAX_LENGTH characters.")
        checks.that(password.toSet().size >= 5, field, "Use a wider mix of characters.")
        val personal = listOf(username, email.substringBefore('@')).filter { it.length >= 4 }
        checks.that(personal.none { password.contains(it, ignoreCase = true) }, field, "Do not include the username or email address.")
    }

    companion object {
        const val MIN_LENGTH = 12
        const val MAX_LENGTH = 128
    }
}

private const val CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
private val codeRandom = SecureRandom()

/** A code that people copy by hand, in groups of five characters, without ones that are easy to confuse. */
fun randomCode(groups: Int): String =
    (1..groups).joinToString("-") { (1..5).map { CODE_ALPHABET[codeRandom.nextInt(CODE_ALPHABET.length)] }.joinToString("") }
