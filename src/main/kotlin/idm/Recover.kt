package idm

import idm.audit.Audit
import idm.auth.AccountLinks
import idm.auth.LinkPurpose
import idm.auth.LinkStore
import idm.auth.auditTarget
import idm.directory.AccountStatus
import idm.directory.UserStore
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.jdbc.datasource.DriverManagerDataSource
import tools.jackson.databind.json.JsonMapper
import java.sql.SQLException

data class CommandResult(val succeeded: Boolean, val message: String)

/**
 * `recover <username>` makes a one-time link for someone nobody else can help, such as the only owner.
 * It runs next to the server and needs its database settings, so only the people who run the server can use it.
 */
fun recover(args: List<String>, env: Map<String, String>): CommandResult {
    val login = args.singleOrNull()?.trim()
    if (login.isNullOrEmpty()) return CommandResult(false, "Usage: recover <username or email address>")

    val database = DriverManagerDataSource(
        env["IDM_DB_URL"] ?: "jdbc:postgresql://localhost:5432/idm", env["IDM_DB_USER"] ?: "idm", env["IDM_DB_PASSWORD"].orEmpty(),
    )
    val db = JdbcClient.create(database)
    try {
        database.connection.close()
    } catch (e: SQLException) {
        return CommandResult(false, "The database cannot be reached with the IDM_DB_* settings: ${e.message}")
    }
    val account = UserStore(db).findByLogin(login) ?: return CommandResult(false, "There is no account called $login.")
    if (account.status != AccountStatus.ACTIVE) return CommandResult(false, "${account.username} is disabled. An administrator must enable the account first.")

    val link = LinkStore(db).issue(account.id, LinkPurpose.RECOVERY, AccountLinks.RECOVERY_LIFETIME)
    Audit(db, JsonMapper()).recordAnonymous("user.recovery_started", true, null, account.auditTarget())
    val address = originOf(env["IDM_PUBLIC_URL"]?.ifBlank { null } ?: "http://localhost:8080")
    return CommandResult(
        true,
        """

        |Open this link within an hour to choose a new password for ${account.username}:
        |
        |    ${AccountLinks.address(address, link.token)}
        |
        |It works once. Until then, nothing about the account changes.
        |
        """.trimMargin(),
    )
}
