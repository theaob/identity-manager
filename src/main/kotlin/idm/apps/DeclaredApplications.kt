package idm.apps

import idm.IdmProperties
import idm.audit.Audit
import idm.common.Invalid
import idm.common.sha256
import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.dao.DuplicateKeyException
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Component
import org.springframework.transaction.support.TransactionTemplate

/**
 * An application from the server's settings, such as `IDM_APPLICATIONS_WIKI_ID`. Both sides then know the ID and the
 * secret from the start, and nobody has to copy them.
 */
data class DeclaredApplication(
    /** An application without an ID is left out, so that a Compose file can name one that is not in use yet. */
    val id: String = "",
    val secret: String = "",
    val name: String = "",
    val kind: ApplicationKind = ApplicationKind.WEB,
    val homeAddress: String = "",
    val signInAddresses: List<String> = emptyList(),
    val signOutAddresses: List<String> = emptyList(),
    val signOutNoticeAddress: String = "",
    /** Only counts when the application is new. After that, the web interface says who may open it. */
    val everyone: Boolean? = null,
) {
    init {
        if (id.isNotBlank()) {
            require(id.length <= 100 && id.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "._-" }) { "$SETTING has the ID \"$id\". Use up to 100 letters, digits, dots, dashes and underscores" }
            if (kind == ApplicationKind.BROWSER) require(secret.isEmpty()) { "$SETTING must not have a secret for \"$id\", because one in a browser would not stay secret" }
            else require(secret.length >= 32) { "$SETTING needs a secret of at least 32 random characters for \"$id\". Make one with: openssl rand -hex 32" }
        }
    }

    companion object {
        const val SETTING = "IDM_APPLICATIONS"
    }
}

/** Creates the applications from the settings at each start, and brings them up to date. */
@Component
class DeclaredApplications(
    private val properties: IdmProperties,
    private val applications: Applications,
    private val store: ApplicationStore,
    private val db: JdbcClient,
    private val audit: Audit,
    private val transaction: TransactionTemplate,
) : ApplicationRunner {
    private val log = LoggerFactory.getLogger(javaClass)

    override fun run(args: ApplicationArguments) = properties.applications.values.forEach(::apply)

    fun apply(declared: DeclaredApplication) {
        if (declared.id.isBlank()) return
        fun refuse(why: String): Nothing = error("${DeclaredApplication.SETTING}: The application \"${declared.id}\" cannot be set up. $why")
        try {
            transaction.executeWithoutResult {
                // One server at a time, so that two of them do not both create it.
                db.sql("select 1 from pg_advisory_xact_lock($LOCK)").query { _, _ -> 1 }.single()
                val existing = store.findByClientId(declared.id)
                if (existing != null && existing.kind != declared.kind) refuse("It already exists as ${existing.kind}, and the kind cannot change.")
                // What is not in the settings stays as the web interface has it.
                val input = applications.clean(
                    declared.kind,
                    ApplicationInput(
                        declared.name, declared.homeAddress, declared.signInAddresses, declared.signOutAddresses, declared.signOutNoticeAddress,
                        existing?.forEveryone ?: (declared.everyone == true), existing?.requirePkce ?: true,
                    ),
                )
                val secretHash = declared.secret.ifEmpty { null }?.let(::sha256)
                if (existing == null) {
                    val target = store.find(store.insert(declared.kind, input, declared.id, secretHash))!!.target()
                    audit.recordAnonymous("application.created", true, null, target, BY_SETTINGS)
                    log.info("Created the application {} from the settings", input.name)
                    return@executeWithoutResult
                }
                val changes = existing.changesTo(input)
                if (changes.isNotEmpty()) {
                    store.update(existing.id, input)
                    audit.recordAnonymous("application.updated", true, null, existing.target(), changes + BY_SETTINGS)
                    log.info("Updated the application {} from the settings", input.name)
                }
                if (secretHash != null && secretHash != existing.secretHash) {
                    store.setSecret(existing.id, secretHash)
                    audit.recordAnonymous("application.secret_replaced", true, null, existing.target(), BY_SETTINGS)
                }
            }
        } catch (e: Invalid) {
            refuse(e.body.fields.entries.joinToString(" ") { (field, problem) -> "${FIELDS[field] ?: field}: $problem" })
        } catch (_: DuplicateKeyException) {
            refuse("Another application is already called \"${declared.name}\".")
        }
    }

    private companion object {
        const val LOCK = 4204L
        val BY_SETTINGS = mapOf("by" to "settings")
        val FIELDS = mapOf(
            "name" to "NAME", "homeUrl" to "HOME_ADDRESS", "redirectUris" to "SIGN_IN_ADDRESSES",
            "signOutUris" to "SIGN_OUT_ADDRESSES", "signOutNoticeUri" to "SIGN_OUT_NOTICE_ADDRESS",
        )
    }
}
