package idm.apps

import idm.IdmProperties
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.auth.Actor
import idm.auth.Permission
import idm.common.Checks
import idm.common.Conflict
import idm.common.NotFound
import idm.common.randomToken
import idm.common.sha256
import idm.directory.GroupRef
import idm.directory.MEMBER_OF
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Repository
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.util.UriComponentsBuilder
import java.net.URI
import java.sql.ResultSet
import java.text.Normalizer
import java.time.Instant
import java.time.OffsetDateTime
import java.util.UUID

/** WEB runs on a server and keeps a secret. BROWSER runs on the person's device. SERVICE signs in as itself. */
enum class ApplicationKind { WEB, BROWSER, SERVICE }

data class Application(
    val id: UUID,
    val name: String,
    val kind: ApplicationKind,
    val clientId: String,
    val secretHash: String?,
    val secretCreatedAt: Instant?,
    val homeUrl: String,
    val redirectUris: List<String>,
    val signOutUris: List<String>,
    val signOutNoticeUri: String,
    val forEveryone: Boolean,
    val requirePkce: Boolean,
    val createdAt: Instant,
) {
    fun target() = AuditTarget("application", id, name)

    /** For the audit log: the old and the new value of everything that differs. */
    fun changesTo(input: ApplicationInput): Map<String, List<String>> = buildMap {
        fun compare(field: String, before: Any, after: Any) {
            if (before != after) put(field, listOf(before.text(), after.text()))
        }
        compare("name", name, input.name)
        compare("homeUrl", homeUrl, input.homeUrl)
        compare("redirectUris", redirectUris, input.redirectUris)
        compare("signOutUris", signOutUris, input.signOutUris)
        compare("signOutNoticeUri", signOutNoticeUri, input.signOutNoticeUri)
        compare("forEveryone", forEveryone, input.forEveryone)
        compare("requirePkce", requirePkce, input.requirePkce)
    }

    private fun Any.text() = when (this) {
        is List<*> -> joinToString(" ")
        is Boolean -> if (this) "yes" else "no"
        else -> toString()
    }
}

/**
 * [forEveryone] opens the application to every account. Otherwise only its groups may open it.
 * [signOutNoticeUri] is where the application wants to hear that a sign-in has ended. See [SignIns].
 * [requirePkce] can only be switched off for WEB applications, because their secret also protects the sign-in.
 */
data class ApplicationInput(
    val name: String,
    val homeUrl: String = "",
    val redirectUris: List<String> = emptyList(),
    val signOutUris: List<String> = emptyList(),
    val signOutNoticeUri: String = "",
    val forEveryone: Boolean = false,
    val requirePkce: Boolean = true,
)

data class NewApplication(val kind: ApplicationKind, val groupIds: Set<UUID> = emptySet(), val settings: ApplicationInput)

/** [setBySettings] means that the server's settings name it, and that only they can change most of it. See [DeclaredApplications]. */
data class ApplicationView(
    val id: UUID,
    val name: String,
    val kind: ApplicationKind,
    val clientId: String,
    val secretCreatedAt: Instant?,
    val homeUrl: String,
    val redirectUris: List<String>,
    val signOutUris: List<String>,
    val signOutNoticeUri: String,
    val forEveryone: Boolean,
    val requirePkce: Boolean,
    val createdAt: Instant,
    val setBySettings: Boolean,
    val groups: List<GroupRef>,
)

/** [secret] is shown this one time. It is null for applications that have none. */
data class ApplicationWithSecret(val application: ApplicationView, val secret: String?)

data class MyApplication(val id: UUID, val name: String, val homeUrl: String)

@Repository
class ApplicationStore(private val db: JdbcClient) {
    fun list(text: String?): List<Application> {
        val pattern = text?.trim()?.ifEmpty { null }?.let { "%" + it.replace(Regex("""[\\%_]"""), """\\$0""") + "%" }
        return db.sql("select * from applications where :pattern::text is null or name ilike :pattern order by lower(name)")
            .param("pattern", pattern).query(::map).list()
    }

    fun find(id: UUID): Application? =
        db.sql("select * from applications where id = :id").param("id", id).query(::map).optional().orElse(null)

    fun findByClientId(clientId: String): Application? =
        db.sql("select * from applications where client_id = :id").param("id", clientId).query(::map).optional().orElse(null)

    fun insert(kind: ApplicationKind, input: ApplicationInput, clientId: String, secretHash: String?): UUID {
        val id = UUID.randomUUID()
        db.sql(
            """
            insert into applications (id, name, kind, client_id, secret_hash, secret_created_at)
            values (:id, :name, :kind, :clientId, :secretHash::text, case when :secretHash::text is not null then now() end)
            """,
        ).param("id", id).param("name", input.name).param("kind", kind.name).param("clientId", clientId)
            .param("secretHash", secretHash).update()
        update(id, input)
        return id
    }

    fun update(id: UUID, input: ApplicationInput) {
        db.sql(
            """
            update applications set name = :name, home_url = :homeUrl, redirect_uris = :redirectUris::text[], sign_out_uris = :signOutUris::text[],
                                    sign_out_notice_uri = :signOutNoticeUri, for_everyone = :forEveryone, require_pkce = :requirePkce, updated_at = now()
            where id = :id
            """,
        ).param("id", id).param("name", input.name).param("homeUrl", input.homeUrl)
            .param("redirectUris", input.redirectUris.toTypedArray()).param("signOutUris", input.signOutUris.toTypedArray())
            .param("signOutNoticeUri", input.signOutNoticeUri).param("forEveryone", input.forEveryone).param("requirePkce", input.requirePkce).update()
    }

    fun setSecret(id: UUID, hash: String) {
        db.sql("update applications set secret_hash = :hash, secret_created_at = now() where id = :id").param("id", id).param("hash", hash).update()
    }

    fun delete(id: UUID) {
        db.sql("delete from oauth2_authorization where registered_client_id = :id").param("id", id.toString()).update()
        db.sql("delete from applications where id = :id").param("id", id).update()
    }

    fun groups(id: UUID): List<GroupRef> =
        db.sql("select g.id, g.name from application_groups a join groups g on g.id = a.group_id where a.application_id = :id order by lower(g.name)")
            .param("id", id).query { rs, _ -> GroupRef(rs.getObject("id", UUID::class.java), rs.getString("name")) }.list()

    fun mayOpen(userId: UUID, id: UUID): Boolean =
        db.sql("$MEMBER_OF select exists ($OPEN_TO_USER and a.id = :id)").param("userId", userId).param("id", id)
            .query(Boolean::class.java).single()

    fun openTo(userId: UUID): List<Application> =
        db.sql("$MEMBER_OF $OPEN_TO_USER order by lower(a.name)").param("userId", userId).query(::map).list()

    /** Where the pages of BROWSER applications come from. */
    fun browserOrigins(): List<String> =
        db.sql("select distinct unnest(redirect_uris) from applications where kind = 'BROWSER'").query { rs, _ -> rs.getString(1) }.list()
            .filter { Applications.isWebAddress(it) }.map(::origin).distinct()

    /** As browsers write it, which is without the usual port. */
    private fun origin(address: String): String = with(URI(address.lowercase())) {
        "$scheme://$host" + if (port == -1 || port == (if (scheme == "https") 443 else 80)) "" else ":$port"
    }

    /** Which of the application's own groups the person is in. It must not learn about any others. */
    fun groupNames(userId: UUID, id: UUID): List<String> =
        db.sql(
            """
            $MEMBER_OF
            select g.name from application_groups a join groups g on g.id = a.group_id
            where a.application_id = :id and g.id in (select group_id from member_of) order by lower(g.name)
            """,
        ).param("userId", userId).param("id", id).query { rs, _ -> rs.getString(1) }.list()

    /** Returns whether anything changed. */
    fun addGroup(id: UUID, groupId: UUID): Boolean =
        db.sql("insert into application_groups (application_id, group_id) values (:id, :groupId) on conflict do nothing")
            .param("id", id).param("groupId", groupId).update() > 0

    fun removeGroup(id: UUID, groupId: UUID): Boolean =
        db.sql("delete from application_groups where application_id = :id and group_id = :groupId")
            .param("id", id).param("groupId", groupId).update() > 0

    @Suppress("UNCHECKED_CAST")
    private fun map(rs: ResultSet, @Suppress("UNUSED_PARAMETER") row: Int) = Application(
        id = rs.getObject("id", UUID::class.java),
        name = rs.getString("name"),
        kind = ApplicationKind.valueOf(rs.getString("kind")),
        clientId = rs.getString("client_id"),
        secretHash = rs.getString("secret_hash"),
        secretCreatedAt = rs.getObject("secret_created_at", OffsetDateTime::class.java)?.toInstant(),
        homeUrl = rs.getString("home_url"),
        redirectUris = (rs.getArray("redirect_uris").array as Array<String>).toList(),
        signOutUris = (rs.getArray("sign_out_uris").array as Array<String>).toList(),
        signOutNoticeUri = rs.getString("sign_out_notice_uri"),
        forEveryone = rs.getBoolean("for_everyone"),
        requirePkce = rs.getBoolean("require_pkce"),
        createdAt = rs.getObject("created_at", OffsetDateTime::class.java).toInstant(),
    )

    private companion object {
        /** Follows [MEMBER_OF]. Nobody opens a service, so it is never listed. */
        const val OPEN_TO_USER = """
            select a.* from applications a
            where a.kind <> 'SERVICE' and (a.for_everyone or exists (
                select 1 from application_groups g where g.application_id = a.id and g.group_id in (select group_id from member_of)))
        """
    }
}

@Service
class Applications(private val store: ApplicationStore, private val db: JdbcClient, private val audit: Audit, private val properties: IdmProperties) {

    fun list(actor: Actor, text: String?): List<ApplicationView> {
        actor.require(Permission.READ_DIRECTORY)
        return store.list(text).map(::view)
    }

    fun get(actor: Actor, id: UUID): ApplicationView {
        actor.require(Permission.READ_DIRECTORY)
        return view(find(id))
    }

    @Transactional
    fun create(actor: Actor, input: NewApplication): ApplicationWithSecret {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val clean = clean(input.kind, input.settings)
        val secret = if (input.kind == ApplicationKind.BROWSER) null else randomToken()
        val application = find(store.insert(input.kind, clean, newClientId(clean.name), secret?.let(::sha256)))
        audit.record(actor, "application.created", application.target())
        input.groupIds.forEach { addGroup(actor, application.id, it) }
        return ApplicationWithSecret(view(application), secret)
    }

    @Transactional
    fun update(actor: Actor, id: UUID, input: ApplicationInput): ApplicationView {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val application = find(id)
        val clean = clean(application.kind, input)
        val changes = application.changesTo(clean)
        if (changes.keys.any { it !in STILL_HERE }) onlyHere(application)
        if (changes.isNotEmpty()) {
            store.update(id, clean)
            audit.record(actor, "application.updated", application.target(), changes)
        }
        return view(find(id))
    }

    @Transactional
    fun delete(actor: Actor, id: UUID) {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val application = find(id)
        onlyHere(application)
        store.delete(id)
        audit.record(actor, "application.deleted", application.target())
    }

    /** The old secret stops working at once. */
    @Transactional
    fun replaceSecret(actor: Actor, id: UUID): ApplicationWithSecret {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val application = find(id)
        if (application.secretHash == null) throw Conflict("no_secret", "This application has no secret.")
        onlyHere(application)
        val secret = randomToken()
        store.setSecret(id, sha256(secret))
        audit.record(actor, "application.secret_replaced", application.target())
        return ApplicationWithSecret(view(find(id)), secret)
    }

    @Transactional
    fun addGroup(actor: Actor, id: UUID, groupId: UUID) {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val application = find(id)
        if (application.kind == ApplicationKind.SERVICE) throw Conflict("no_groups", "Nobody opens a service, so it has no groups.")
        val group = groupName(groupId)
        if (store.addGroup(id, groupId)) audit.record(actor, "application.group_added", application.target(), mapOf("group" to group, "groupId" to groupId))
    }

    @Transactional
    fun removeGroup(actor: Actor, id: UUID, groupId: UUID) {
        actor.require(Permission.MANAGE_APPLICATIONS)
        val application = find(id)
        val group = groupName(groupId)
        if (store.removeGroup(id, groupId)) audit.record(actor, "application.group_removed", application.target(), mapOf("group" to group, "groupId" to groupId))
    }

    fun ofActor(actor: Actor): List<MyApplication> = store.openTo(actor.id).map { MyApplication(it.id, it.name, it.homeUrl) }

    private fun find(id: UUID) = store.find(id) ?: throw NotFound("The application")

    private fun groupName(id: UUID): String =
        db.sql("select name from groups where id = :id").param("id", id).query(String::class.java).optional().orElseThrow { NotFound("The group") }

    private fun view(a: Application) = ApplicationView(
        a.id, a.name, a.kind, a.clientId, a.secretCreatedAt, a.homeUrl, a.redirectUris, a.signOutUris, a.signOutNoticeUri,
        a.forEveryone, a.requirePkce, a.createdAt, isSetBySettings(a), store.groups(a.id),
    )

    private fun isSetBySettings(application: Application) = properties.applications.values.any { it.id == application.clientId }

    /** The next start would undo the change. */
    private fun onlyHere(application: Application) {
        if (isSetBySettings(application)) throw Conflict("set_by_settings", "This comes from the settings of the server (${DeclaredApplication.SETTING}). Change it there, and start the server again.")
    }

    /** Also used for the applications in the settings. */
    fun clean(kind: ApplicationKind, input: ApplicationInput): ApplicationInput {
        val service = kind == ApplicationKind.SERVICE
        fun list(uris: List<String>) = if (service) emptyList() else uris.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        val clean = ApplicationInput(
            name = input.name.trim(),
            homeUrl = if (service) "" else input.homeUrl.trim(),
            redirectUris = list(input.redirectUris),
            signOutUris = list(input.signOutUris),
            signOutNoticeUri = if (kind == ApplicationKind.WEB) input.signOutNoticeUri.trim() else "",
            forEveryone = input.forEveryone && !service,
            requirePkce = input.requirePkce || kind != ApplicationKind.WEB,
        )
        val checks = Checks()
        checks.that(clean.name.length in 1..100 && clean.name.none { it.isISOControl() }, "name", "Enter a name of up to 100 characters.")
        checks.that(clean.homeUrl.isEmpty() || isWebAddress(clean.homeUrl), "homeUrl", "Enter a full address, such as https://wiki.example.com.")
        checks.that(clean.signOutNoticeUri.isEmpty() || isWebAddress(clean.signOutNoticeUri), "signOutNoticeUri", "Enter a full address, such as https://wiki.example.com/signed-out.")
        checks.that(service || clean.redirectUris.isNotEmpty(), "redirectUris", "Enter at least one address. The application's documentation names it.")
        for ((field, uris) in listOf("redirectUris" to clean.redirectUris, "signOutUris" to clean.signOutUris)) {
            checks.that(uris.size <= 20, field, "Use at most 20 addresses.")
            uris.firstOrNull { !(isWebAddress(it) || kind == ApplicationKind.BROWSER && isAppAddress(it)) }?.let {
                checks.that(false, field, "\"${it.take(60)}\" is not a full address. Use one such as https://wiki.example.com/callback, without * or #.")
            }
        }
        checks.done()
        return clean
    }

    /** Names the application, so that people recognise it in its settings. The random part keeps every ID different. */
    private fun newClientId(name: String): String {
        val readable = Normalizer.normalize(name, Normalizer.Form.NFD).lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').take(30).trim('-')
        return readable.ifEmpty { "app" } + "-" + sha256(randomToken()).take(8)
    }

    companion object {
        /** What the web interface decides even for applications from the settings. */
        private val STILL_HERE = setOf("forEveryone", "requirePkce")

        fun isWebAddress(text: String): Boolean {
            val uri = parse(text) ?: return false
            return uri.scheme.lowercase() in setOf("http", "https") && uri.host != null && uri.userInfo == null && uri.port <= 65535
        }

        /** Phones hand such an address to the app that claims it. The dot is what RFC 8252 asks for, and rules out "javascript:". */
        fun isAppAddress(text: String): Boolean = parse(text)?.let { '.' in it.scheme && !it.isOpaque } == true

        private fun parse(text: String): URI? =
            runCatching { URI(text) }.getOrNull()?.takeIf {
                it.scheme != null && it.rawFragment == null && text.length <= 500 && '*' !in text && text.all { c -> c.code in 33..126 } &&
                    // The answer to a sign-in is added to it this way.
                    runCatching { UriComponentsBuilder.fromUriString(text).build(true) }.isSuccess
            }
    }
}

@RestController
@RequestMapping("/api")
class ApplicationController(private val applications: Applications, private val store: ApplicationStore) {

    @GetMapping("/applications")
    fun list(@RequestParam q: String?) = applications.list(Actor.current(), q)

    @PostMapping("/applications")
    @ResponseStatus(HttpStatus.CREATED)
    fun create(@RequestBody input: NewApplication) = applications.create(Actor.current(), input)

    @GetMapping("/applications/{id}")
    fun get(@PathVariable id: UUID) = applications.get(Actor.current(), id)

    @PutMapping("/applications/{id}")
    fun update(@PathVariable id: UUID, @RequestBody input: ApplicationInput) = applications.update(Actor.current(), id, input)

    @DeleteMapping("/applications/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun delete(@PathVariable id: UUID) = applications.delete(Actor.current(), id)

    @PostMapping("/applications/{id}/secret")
    fun replaceSecret(@PathVariable id: UUID) = applications.replaceSecret(Actor.current(), id)

    @PutMapping("/applications/{id}/groups/{groupId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun addGroup(@PathVariable id: UUID, @PathVariable groupId: UUID) = applications.addGroup(Actor.current(), id, groupId)

    @DeleteMapping("/applications/{id}/groups/{groupId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun removeGroup(@PathVariable id: UUID, @PathVariable groupId: UUID) = applications.removeGroup(Actor.current(), id, groupId)

    @GetMapping("/me/applications")
    fun mine() = applications.ofActor(Actor.current())

    /** Lets the sign-in page say which application it is for. Whoever has the ID already knows the application. */
    @GetMapping("/session/application")
    fun name(@RequestParam clientId: String) = mapOf("name" to store.findByClientId(clientId)?.name)
}
