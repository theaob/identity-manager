package idm.directory

import idm.auth.Actor
import idm.auth.Role
import idm.common.ApiException
import idm.common.ErrorBody
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Repository
import java.sql.ResultSet
import java.time.Instant
import java.time.OffsetDateTime
import java.util.UUID

/** The system that owns an account or group and may change it. */
enum class AccountOwner { APP }

enum class AccountStatus { ACTIVE, DISABLED }

data class Account(
    val id: UUID,
    val username: String,
    val email: String,
    val displayName: String,
    val owner: AccountOwner,
    val status: AccountStatus,
    val roles: Set<Role>,
    val passwordHash: String?,
    val mustChangePassword: Boolean,
    val authVersion: Int,
    val lastSignInAt: Instant?,
    val createdAt: Instant,
    val hasApp: Boolean,
    val hasPasskey: Boolean,
) {
    val hasSecondFactor get() = hasApp || hasPasskey
    val canSignIn get() = passwordHash != null || hasPasskey

    /** Administrators need a second factor, and can do nothing else until they have one. */
    val mustAddSecondFactor get() = roles.isNotEmpty() && !hasSecondFactor

    /** Nothing has to happen before the person can go on. */
    val isReady get() = !mustChangePassword && !mustAddSecondFactor
}

data class UserInput(val username: String, val email: String, val displayName: String)

@Repository
class UserStore(private val db: JdbcClient) {

    fun find(id: UUID): Account? =
        db.sql("$SELECT where u.id = :id").param("id", id).query(::map).optional().orElse(null)

    /** Finds an account and locks it until the transaction ends. */
    fun findForUpdate(id: UUID): Account? {
        db.sql("select 1 from users where id = :id for update").param("id", id).query { _, _ -> 1 }.optional()
        return find(id)
    }

    /**
     * Locks the actor's own account for a change they make themselves. The request is refused if the account was
     * disabled or reset since it began, because it must not undo that.
     */
    fun lockOwn(actor: Actor): Account =
        findForUpdate(actor.id)?.takeIf { it.status == AccountStatus.ACTIVE && it.authVersion == actor.authVersion }
            ?: throw ApiException(HttpStatus.UNAUTHORIZED, ErrorBody("signed_out", "Sign in to continue."))

    fun findByLogin(login: String): Account? =
        db.sql("$SELECT where lower(u.username) = lower(:login) or lower(u.email) = lower(:login)")
            .param("login", login).query(::map).optional().orElse(null)

    fun search(text: String?, status: AccountStatus?, limit: Int, offset: Int): Pair<List<Account>, Int> {
        val pattern = text?.trim()?.ifEmpty { null }?.let { "%" + it.replace(Regex("""[\\%_]"""), """\\$0""") + "%" }
        val where = """
            where (:pattern::text is null or u.username ilike :pattern or u.email ilike :pattern or u.display_name ilike :pattern)
              and (:status::text is null or u.status = :status)
        """
        val items = db.sql("$SELECT $where order by lower(u.display_name), u.id limit :limit offset :offset")
            .param("pattern", pattern).param("status", status?.name).param("limit", limit).param("offset", offset)
            .query(::map).list()
        val total = db.sql("select count(*) from users u $where")
            .param("pattern", pattern).param("status", status?.name).query(Int::class.java).single()
        return items to total
    }

    fun insert(input: UserInput): UUID {
        val id = UUID.randomUUID()
        db.sql("insert into users (id, username, email, display_name) values (:id, :username, :email, :displayName)")
            .param("id", id).param("username", input.username).param("email", input.email)
            .param("displayName", input.displayName).update()
        return id
    }

    fun update(id: UUID, input: UserInput) {
        db.sql("update users set username = :username, email = :email, display_name = :displayName, updated_at = now() where id = :id")
            .param("id", id).param("username", input.username).param("email", input.email)
            .param("displayName", input.displayName).update()
    }

    /** Also ends the account's sessions, so that they do not come back if it is enabled again. */
    fun setStatus(id: UUID, status: AccountStatus) {
        db.sql("update users set status = :status, auth_version = auth_version + 1, updated_at = now() where id = :id")
            .param("id", id).param("status", status.name).update()
    }

    fun setRoles(id: UUID, roles: Set<Role>) {
        db.sql("delete from user_roles where user_id = :id").param("id", id).update()
        roles.forEach {
            db.sql("insert into user_roles (user_id, role) values (:id, :role)").param("id", id).param("role", it.name).update()
        }
    }

    fun recordSignIn(id: UUID) {
        db.sql("update users set last_sign_in_at = now() where id = :id").param("id", id).update()
    }

    /** Owners who can sign in. Someone who has not accepted the invitation yet does not count. */
    fun activeOwners(): Set<UUID> =
        db.sql(
            """
            select r.user_id from user_roles r join users u on u.id = r.user_id
            where r.role = 'OWNER' and u.status = 'ACTIVE'
              and (u.password_hash is not null or exists(select from passkeys p where p.user_id = u.id))
            """,
        )
            .query { rs, _ -> rs.getObject("user_id", UUID::class.java) }.list().toSet()

    private fun map(rs: ResultSet, @Suppress("UNUSED_PARAMETER") row: Int) = Account(
        id = rs.getObject("id", UUID::class.java),
        username = rs.getString("username"),
        email = rs.getString("email"),
        displayName = rs.getString("display_name"),
        owner = AccountOwner.valueOf(rs.getString("owner")),
        status = AccountStatus.valueOf(rs.getString("status")),
        roles = (rs.getArray("roles").array as Array<*>).map { Role.valueOf(it as String) }.toSortedSet(),
        passwordHash = rs.getString("password_hash"),
        mustChangePassword = rs.getBoolean("must_change_password"),
        authVersion = rs.getInt("auth_version"),
        lastSignInAt = rs.getObject("last_sign_in_at", OffsetDateTime::class.java)?.toInstant(),
        createdAt = rs.getObject("created_at", OffsetDateTime::class.java).toInstant(),
        hasApp = rs.getBoolean("has_app"),
        hasPasskey = rs.getBoolean("has_passkey"),
    )

    private companion object {
        const val SELECT = """
            select u.*, array(select role from user_roles r where r.user_id = u.id) as roles,
                   exists(select from authenticator_apps a where a.user_id = u.id) as has_app,
                   exists(select from passkeys p where p.user_id = u.id) as has_passkey
            from users u
        """
    }
}
