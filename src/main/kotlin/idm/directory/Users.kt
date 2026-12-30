package idm.directory

import idm.audit.Audit
import idm.auth.AccountLinks
import idm.auth.Actor
import idm.auth.LinkDelivery
import idm.auth.LinkPurpose
import idm.auth.LinkStore
import idm.auth.SecondFactors
import idm.auth.Passwords
import idm.auth.Permission
import idm.auth.Role
import idm.auth.auditTarget
import idm.common.Checks
import idm.common.Conflict
import idm.common.Forbidden
import idm.common.NotFound
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.support.TransactionTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import java.time.Instant
import java.util.UUID

data class UserView(
    val id: UUID,
    val username: String,
    val email: String,
    val displayName: String,
    val owner: AccountOwner,
    val status: AccountStatus,
    val roles: Set<Role>,
    /** The person still has to choose a password with a link, or replace a temporary one. */
    val waiting: Boolean,
    val hasSecondFactor: Boolean,
    val lastSignInAt: Instant?,
    val createdAt: Instant,
)

data class UserPage(val items: List<UserView>, val total: Int)
data class RolesInput(val roles: Set<Role>)
data class LinkOptions(val email: Boolean = true)
data class UserWithLink(val user: UserView, val link: LinkDelivery)

fun Account.toView() =
    UserView(id, username, email, displayName, owner, status, roles, !canSignIn || mustChangePassword, hasSecondFactor, lastSignInAt, createdAt)

@Service
class Users(
    private val store: UserStore,
    private val passwords: Passwords,
    private val links: AccountLinks,
    private val linkStore: LinkStore,
    private val factors: SecondFactors,
    private val audit: Audit,
    private val db: JdbcClient,
    private val transaction: TransactionTemplate,
) {
    fun search(actor: Actor, text: String?, status: AccountStatus?, limit: Int, offset: Int): UserPage {
        actor.require(Permission.READ_DIRECTORY)
        val (items, total) = store.search(text, status, limit, offset)
        return UserPage(items.map { it.toView() }, total)
    }

    fun get(actor: Actor, id: UUID): UserView {
        actor.require(Permission.READ_DIRECTORY)
        return (store.find(id) ?: throw NotFound("The user")).toView()
    }

    fun create(actor: Actor, input: UserInput): UserWithLink {
        actor.require(Permission.MANAGE_USERS)
        val clean = clean(input)
        val (account, link) = transaction.execute {
            val account = store.find(store.insert(clean))!!
            audit.record(actor, "user.created", account.auditTarget(), mapOf("email" to clean.email, "displayName" to clean.displayName))
            account to links.issue(account)
        }!!
        return UserWithLink(account.toView(), links.deliver(account, link, byEmail = true))
    }

    @Transactional
    fun update(actor: Actor, id: UUID, input: UserInput): UserView {
        val account = manageable(actor, id)
        val clean = clean(input)
        val changes = buildMap {
            if (clean.username != account.username) put("username", listOf(account.username, clean.username))
            if (clean.email != account.email) put("email", listOf(account.email, clean.email))
            if (clean.displayName != account.displayName) put("displayName", listOf(account.displayName, clean.displayName))
        }
        if (changes.isNotEmpty()) {
            store.update(id, clean)
            // Links may have gone to the old address.
            if (clean.email != account.email) linkStore.deleteAll(id)
            audit.record(actor, "user.updated", account.auditTarget(), changes)
        }
        return store.find(id)!!.toView()
    }

    @Transactional
    fun setStatus(actor: Actor, id: UUID, status: AccountStatus): UserView {
        lockOwnerChanges()
        val account = manageable(actor, id)
        if (account.status == status) return account.toView()
        if (status == AccountStatus.DISABLED) {
            if (id == actor.id) throw Conflict("own_account", "You cannot disable your own account.")
            keepOneOwner(id)
        }
        store.setStatus(id, status)
        linkStore.deleteAll(id)
        audit.record(actor, if (status == AccountStatus.ACTIVE) "user.enabled" else "user.disabled", account.auditTarget())
        return store.find(id)!!.toView()
    }

    @Transactional
    fun removeSecondFactor(actor: Actor, id: UUID): UserView {
        lockOwnerChanges()
        val account = manageable(actor, id)
        if (id == actor.id) throw Conflict("own_account", "Change your own second factor on the My account page.")
        if (!account.hasSecondFactor) throw Conflict("no_second_factor", "This person has no second factor.")
        if (account.passwordHash == null) keepOneOwner(id)
        factors.removeAll(id)
        audit.record(actor, "user.second_factor_removed", account.auditTarget())
        return store.find(id)!!.toView()
    }

    /** Takes the password away at once and makes a link to choose a new one. For a new user this is a new invitation. */
    fun resetPassword(actor: Actor, id: UUID, byEmail: Boolean): UserWithLink {
        val (account, link) = transaction.execute {
            lockOwnerChanges()
            val account = manageable(actor, id)
            if (id == actor.id) throw Conflict("own_account", "Change your own password on the My account page.")
            if (account.status != AccountStatus.ACTIVE) throw Conflict("disabled", "Enable the account first.")
            keepOneOwner(id)
            passwords.clear(account)
            val link = links.issue(account)
            audit.record(actor, if (link.purpose == LinkPurpose.INVITATION) "user.invited" else "user.password_reset", account.auditTarget())
            store.find(id)!! to link
        }!!
        return UserWithLink(account.toView(), links.deliver(account, link, byEmail))
    }

    @Transactional
    fun setRoles(actor: Actor, id: UUID, roles: Set<Role>): UserView {
        actor.require(Permission.MANAGE_ROLES)
        lockOwnerChanges()
        val account = manageable(actor, id)
        if (account.roles == roles) return account.toView()
        if (Role.OWNER in account.roles && Role.OWNER !in roles) keepOneOwner(id)
        store.setRoles(id, roles)
        // A user administrator may have made the open links. They must not lead into an administrator's account.
        if (account.roles.isEmpty()) linkStore.deleteAll(id)
        audit.record(
            actor, "user.roles_changed", account.auditTarget(),
            mapOf("roles" to listOf(account.roles.sorted().map { it.name }, roles.sorted().map { it.name })),
        )
        return store.find(id)!!.toView()
    }

    /**
     * Loads and locks an account the actor may change. Only an owner may touch accounts that hold an
     * administrator role. Otherwise a user administrator could reset an owner's password and become one.
     */
    private fun manageable(actor: Actor, id: UUID): Account {
        actor.require(Permission.MANAGE_USERS)
        val account = store.findForUpdate(id) ?: throw NotFound("The user")
        if (account.roles.isNotEmpty() && Role.OWNER !in actor.roles) {
            throw Forbidden("Only an owner can change an administrator's account.")
        }
        return account
    }

    /** Runs changes that affect owners one at a time, so two of them cannot remove the last two owners together. */
    private fun lockOwnerChanges() {
        db.sql("select 1 from pg_advisory_xact_lock($OWNER_LOCK)").query { _, _ -> 1 }.single()
    }

    private fun keepOneOwner(leaving: UUID) {
        val owners = store.activeOwners()
        if (leaving in owners && owners.size == 1) {
            throw Conflict("last_owner", "This is the last active owner. Make someone else an owner first.")
        }
    }

    private companion object {
        const val OWNER_LOCK = 4201L
    }
}

private val USERNAME = Regex("[A-Za-z0-9][A-Za-z0-9._-]{1,63}")
private val EMAIL = Regex("""[^\s@<>"]+@[^\s@<>".]+(\.[^\s@<>".]+)*""")

/** Trims and checks the fields every account has. */
fun clean(input: UserInput, checks: Checks = Checks(), finish: Boolean = true): UserInput {
    val clean = UserInput(input.username.trim(), input.email.trim(), input.displayName.trim())
    checks.that(USERNAME.matches(clean.username), "username", "Use 2 to 64 letters, digits, dots, hyphens or underscores, starting with a letter or digit.")
    checks.that(clean.email.length <= 254 && EMAIL.matches(clean.email), "email", "Enter an email address, such as name@example.com.")
    checks.that(clean.displayName.length in 1..120 && clean.displayName.none { it.isISOControl() }, "displayName", "Enter a name of up to 120 characters.")
    if (finish) checks.done()
    return clean
}

@RestController
@RequestMapping("/api/users")
class UserController(private val users: Users, private val groups: Groups) {

    @GetMapping
    fun search(
        @RequestParam q: String?,
        @RequestParam status: AccountStatus?,
        @RequestParam(defaultValue = "50") limit: Int,
        @RequestParam(defaultValue = "0") offset: Int,
    ) = users.search(Actor.current(), q, status, limit.coerceIn(1, 200), offset.coerceAtLeast(0))

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    fun create(@RequestBody input: UserInput) = users.create(Actor.current(), input)

    @GetMapping("/{id}")
    fun get(@PathVariable id: UUID) = users.get(Actor.current(), id)

    @PutMapping("/{id}")
    fun update(@PathVariable id: UUID, @RequestBody input: UserInput) = users.update(Actor.current(), id, input)

    @PostMapping("/{id}/disable")
    fun disable(@PathVariable id: UUID) = users.setStatus(Actor.current(), id, AccountStatus.DISABLED)

    @PostMapping("/{id}/enable")
    fun enable(@PathVariable id: UUID) = users.setStatus(Actor.current(), id, AccountStatus.ACTIVE)

    /** For someone who lost their phone or passkey and has no recovery code left. */
    @PostMapping("/{id}/remove-second-factor")
    fun removeSecondFactor(@PathVariable id: UUID) = users.removeSecondFactor(Actor.current(), id)

    @PostMapping("/{id}/reset-password")
    fun resetPassword(@PathVariable id: UUID, @RequestBody(required = false) options: LinkOptions?) =
        users.resetPassword(Actor.current(), id, (options ?: LinkOptions()).email)

    @PutMapping("/{id}/roles")
    fun setRoles(@PathVariable id: UUID, @RequestBody input: RolesInput) = users.setRoles(Actor.current(), id, input.roles)

    @GetMapping("/{id}/groups")
    fun groups(@PathVariable id: UUID) = groups.ofUser(Actor.current(), id)
}
