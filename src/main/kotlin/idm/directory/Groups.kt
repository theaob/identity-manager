package idm.directory

import idm.audit.Audit
import idm.audit.AuditTarget
import idm.auth.Actor
import idm.auth.Permission
import idm.auth.auditTarget
import idm.common.Checks
import idm.common.Conflict
import idm.common.NotFound
import org.springframework.http.HttpStatus
import org.springframework.jdbc.core.simple.JdbcClient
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
import java.sql.ResultSet
import java.util.UUID

data class GroupInput(val name: String, val description: String = "")

/** [parentIds] are the groups to place the new one inside. None makes it a top-level group. */
data class NewGroup(val name: String, val description: String = "", val parentIds: Set<UUID> = emptySet())

/** [userCount] counts direct members only. [parents] are the groups that this one is directly inside. */
data class GroupSummary(
    val id: UUID,
    val name: String,
    val description: String,
    val owner: AccountOwner,
    val userCount: Int,
    val childCount: Int,
    val parents: List<GroupRef>,
)

data class GroupMember(val id: UUID, val username: String, val displayName: String, val status: AccountStatus)
data class GroupRef(val id: UUID, val name: String)
data class GroupDetail(
    val group: GroupSummary,
    val users: List<GroupMember>,
    val children: List<GroupRef>,
    /** The applications that this group is assigned to. */
    val applications: List<GroupRef>,
)

/** [direct] is false when the user is only in this group through a group inside it. */
data class UserGroup(val id: UUID, val name: String, val direct: Boolean)

/** SQL that finds every group `:userId` belongs to, directly or through nested groups. */
const val MEMBER_OF = """
    with recursive member_of (group_id) as (
        select group_id from group_users where user_id = :userId
        union
        select c.parent_id from group_children c join member_of m on m.group_id = c.child_id
    )
"""

@Service
class Groups(private val db: JdbcClient, private val users: UserStore, private val audit: Audit) {

    fun list(actor: Actor, text: String?): List<GroupSummary> {
        actor.require(Permission.READ_DIRECTORY)
        val pattern = text?.trim()?.ifEmpty { null }?.let { "%" + it.replace(Regex("""[\\%_]"""), """\\$0""") + "%" }
        return db.sql("$SELECT where :pattern::text is null or g.name ilike :pattern or g.description ilike :pattern order by lower(g.name)")
            .param("pattern", pattern).query(::summary).list()
    }

    fun get(actor: Actor, id: UUID): GroupDetail {
        actor.require(Permission.READ_DIRECTORY)
        val group = find(id)
        val members = db.sql(
            """
            select u.id, u.username, u.display_name, u.status from group_users m join users u on u.id = m.user_id
            where m.group_id = :id order by lower(u.display_name), u.id
            """,
        ).param("id", id).query { rs, _ ->
            GroupMember(
                rs.getObject("id", UUID::class.java), rs.getString("username"), rs.getString("display_name"),
                AccountStatus.valueOf(rs.getString("status")),
            )
        }.list()
        val children = refs("select g.id, g.name from group_children c join groups g on g.id = c.child_id where c.parent_id = :id order by lower(g.name)", id)
        val applications = refs("select a.id, a.name from application_groups g join applications a on a.id = g.application_id where g.group_id = :id order by lower(a.name)", id)
        return GroupDetail(group, members, children, applications)
    }

    /** Every group the user belongs to, directly or through nested groups. */
    fun ofUser(actor: Actor, userId: UUID): List<UserGroup> {
        actor.require(Permission.READ_DIRECTORY)
        users.find(userId) ?: throw NotFound("The user")
        return db.sql(
            """
            $MEMBER_OF
            select g.id, g.name, exists (select 1 from group_users d where d.group_id = g.id and d.user_id = :userId) as direct
            from member_of m join groups g on g.id = m.group_id order by lower(g.name)
            """,
        ).param("userId", userId).query { rs, _ ->
            UserGroup(rs.getObject("id", UUID::class.java), rs.getString("name"), rs.getBoolean("direct"))
        }.list()
    }

    @Transactional
    fun create(actor: Actor, input: NewGroup): GroupSummary {
        actor.require(Permission.MANAGE_USERS)
        val clean = clean(GroupInput(input.name, input.description))
        val parents = input.parentIds.map(::find)
        val id = UUID.randomUUID()
        db.sql("insert into groups (id, name, description) values (:id, :name, :description)")
            .param("id", id).param("name", clean.name).param("description", clean.description).update()
        audit.record(actor, "group.created", AuditTarget("group", id, clean.name))
        // No loop check: a new group contains nothing yet.
        val group = find(id)
        parents.forEach { nest(actor, it, group) }
        return find(id)
    }

    @Transactional
    fun update(actor: Actor, id: UUID, input: GroupInput): GroupSummary {
        actor.require(Permission.MANAGE_USERS)
        val group = find(id)
        val clean = clean(input)
        val changes = buildMap {
            if (clean.name != group.name) put("name", listOf(group.name, clean.name))
            if (clean.description != group.description) put("description", listOf(group.description, clean.description))
        }
        if (changes.isNotEmpty()) {
            db.sql("update groups set name = :name, description = :description, updated_at = now() where id = :id")
                .param("id", id).param("name", clean.name).param("description", clean.description).update()
            audit.record(actor, "group.updated", group.target(), changes)
        }
        return find(id)
    }

    @Transactional
    fun delete(actor: Actor, id: UUID) {
        actor.require(Permission.MANAGE_USERS)
        val group = find(id)
        db.sql("delete from groups where id = :id").param("id", id).update()
        audit.record(actor, "group.deleted", group.target(), mapOf("userCount" to group.userCount, "childCount" to group.childCount))
    }

    @Transactional
    fun addUser(actor: Actor, id: UUID, userId: UUID) {
        actor.require(Permission.MANAGE_USERS)
        val group = find(id)
        val user = users.find(userId) ?: throw NotFound("The user")
        val added = db.sql("insert into group_users (group_id, user_id) values (:id, :userId) on conflict do nothing")
            .param("id", id).param("userId", userId).update()
        if (added > 0) audit.record(actor, "group.user_added", group.target(), mapOf("user" to user.username, "userId" to userId))
    }

    @Transactional
    fun removeUser(actor: Actor, id: UUID, userId: UUID) {
        actor.require(Permission.MANAGE_USERS)
        val group = find(id)
        val user = users.find(userId) ?: throw NotFound("The user")
        val removed = db.sql("delete from group_users where group_id = :id and user_id = :userId")
            .param("id", id).param("userId", userId).update()
        if (removed > 0) audit.record(actor, "group.user_removed", group.target(), mapOf("user" to user.username, "userId" to userId))
    }

    @Transactional
    fun addChild(actor: Actor, id: UUID, childId: UUID) {
        actor.require(Permission.MANAGE_USERS)
        // One nesting change at a time, so two of them cannot close a loop together.
        db.sql("select 1 from pg_advisory_xact_lock($NESTING_LOCK)").query { _, _ -> 1 }.single()
        val group = find(id)
        val child = find(childId)
        val loops = db.sql(
            """
            with recursive inside (id) as (
                select :childId::uuid
                union
                select c.child_id from group_children c join inside i on i.id = c.parent_id
            )
            select exists (select 1 from inside where id = :id)
            """,
        ).param("childId", childId).param("id", id).query(Boolean::class.java).single()
        if (loops) throw Conflict("group_loop", "${child.name} already contains ${group.name}, so it cannot be placed inside it.")
        nest(actor, group, child)
    }

    private fun nest(actor: Actor, parent: GroupSummary, child: GroupSummary) {
        val added = db.sql("insert into group_children (parent_id, child_id) values (:id, :childId) on conflict do nothing")
            .param("id", parent.id).param("childId", child.id).update()
        if (added > 0) audit.record(actor, "group.group_added", parent.target(), mapOf("group" to child.name, "groupId" to child.id))
    }

    @Transactional
    fun removeChild(actor: Actor, id: UUID, childId: UUID) {
        actor.require(Permission.MANAGE_USERS)
        val group = find(id)
        val child = find(childId)
        val removed = db.sql("delete from group_children where parent_id = :id and child_id = :childId")
            .param("id", id).param("childId", childId).update()
        if (removed > 0) audit.record(actor, "group.group_removed", group.target(), mapOf("group" to child.name, "groupId" to childId))
    }

    private fun clean(input: GroupInput): GroupInput {
        val clean = GroupInput(input.name.trim(), input.description.trim())
        val checks = Checks()
        checks.that(clean.name.length in 1..100 && clean.name.none { it.isISOControl() }, "name", "Enter a name of up to 100 characters.")
        checks.that(clean.description.length <= 500, "description", "Use at most 500 characters.")
        checks.done()
        return clean
    }

    private fun GroupSummary.target() = AuditTarget("group", id, name)

    private fun find(id: UUID): GroupSummary =
        db.sql("$SELECT where g.id = :id").param("id", id).query(::summary).optional().orElseThrow { NotFound("The group") }

    private fun refs(sql: String, id: UUID): List<GroupRef> =
        db.sql(sql).param("id", id).query { rs, _ -> GroupRef(rs.getObject("id", UUID::class.java), rs.getString("name")) }.list()

    private fun summary(rs: ResultSet, @Suppress("UNUSED_PARAMETER") row: Int) = GroupSummary(
        rs.getObject("id", UUID::class.java), rs.getString("name"), rs.getString("description"),
        AccountOwner.valueOf(rs.getString("owner")), rs.getInt("user_count"), rs.getInt("child_count"),
        rs.array<UUID>("parent_ids").zip(rs.array<String>("parent_names"), ::GroupRef),
    )

    @Suppress("UNCHECKED_CAST")
    private fun <T> ResultSet.array(column: String): List<T> = (getArray(column).array as Array<*>).toList() as List<T>

    private companion object {
        const val NESTING_LOCK = 4202L
        const val SELECT = """
            select g.*, (select count(*) from group_users m where m.group_id = g.id) as user_count,
                   (select count(*) from group_children c where c.parent_id = g.id) as child_count,
                   array(select p.id from group_children c join groups p on p.id = c.parent_id
                         where c.child_id = g.id order by lower(p.name)) as parent_ids,
                   array(select p.name from group_children c join groups p on p.id = c.parent_id
                         where c.child_id = g.id order by lower(p.name)) as parent_names
            from groups g"""
    }
}

@RestController
@RequestMapping("/api/groups")
class GroupController(private val groups: Groups) {

    @GetMapping
    fun list(@RequestParam q: String?) = groups.list(Actor.current(), q)

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    fun create(@RequestBody input: NewGroup) = groups.create(Actor.current(), input)

    @GetMapping("/{id}")
    fun get(@PathVariable id: UUID) = groups.get(Actor.current(), id)

    @PutMapping("/{id}")
    fun update(@PathVariable id: UUID, @RequestBody input: GroupInput) = groups.update(Actor.current(), id, input)

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun delete(@PathVariable id: UUID) = groups.delete(Actor.current(), id)

    @PutMapping("/{id}/users/{userId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun addUser(@PathVariable id: UUID, @PathVariable userId: UUID) = groups.addUser(Actor.current(), id, userId)

    @DeleteMapping("/{id}/users/{userId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun removeUser(@PathVariable id: UUID, @PathVariable userId: UUID) = groups.removeUser(Actor.current(), id, userId)

    @PutMapping("/{id}/groups/{childId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun addChild(@PathVariable id: UUID, @PathVariable childId: UUID) = groups.addChild(Actor.current(), id, childId)

    @DeleteMapping("/{id}/groups/{childId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    fun removeChild(@PathVariable id: UUID, @PathVariable childId: UUID) = groups.removeChild(Actor.current(), id, childId)
}
