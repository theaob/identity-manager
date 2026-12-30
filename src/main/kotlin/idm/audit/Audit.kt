package idm.audit

import idm.auth.Actor
import idm.auth.Permission
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Service
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import java.time.OffsetDateTime
import java.util.UUID

data class AuditTarget(val type: String, val id: UUID?, val name: String?)

data class AuditEvent(
    val id: Long,
    val at: Instant,
    val action: String,
    val succeeded: Boolean,
    val actorId: UUID?,
    val actorName: String?,
    val targetType: String?,
    val targetId: UUID?,
    val targetName: String?,
    val ip: String?,
    val details: JsonNode,
)

/** [nextBefore] is the value of `before` for the next, older page, or null on the last page. */
data class AuditPage(val items: List<AuditEvent>, val nextBefore: Long?)

/**
 * Writes the audit log. Records join the caller's transaction, so a change and its
 * audit entry are saved together or not at all.
 */
@Service
class Audit(private val db: JdbcClient, private val json: JsonMapper) {

    fun record(actor: Actor, action: String, target: AuditTarget? = null, details: Map<String, Any?> = emptyMap(), succeeded: Boolean = true) =
        insert(action, succeeded, actor.id, actor.username, target, actor.ip, details)

    /** For events with no signed-in user, such as a failed sign-in. */
    fun recordAnonymous(
        action: String,
        succeeded: Boolean,
        ip: String?,
        target: AuditTarget? = null,
        details: Map<String, Any?> = emptyMap(),
    ) = insert(action, succeeded, null, null, target, ip, details)

    private fun insert(
        action: String,
        succeeded: Boolean,
        actorId: UUID?,
        actorName: String?,
        target: AuditTarget?,
        ip: String?,
        details: Map<String, Any?>,
    ) {
        db.sql(
            """
            insert into audit_events (action, succeeded, actor_id, actor_name, target_type, target_id, target_name, ip, details)
            values (:action, :succeeded, :actorId::uuid, :actorName, :targetType, :targetId::uuid, :targetName, :ip, :details::jsonb)
            """,
        )
            .param("action", action)
            .param("succeeded", succeeded)
            .param("actorId", actorId?.toString())
            .param("actorName", actorName)
            .param("targetType", target?.type)
            .param("targetId", target?.id?.toString())
            .param("targetName", target?.name)
            .param("ip", ip)
            .param("details", json.writeValueAsString(details))
            .update()
    }

    fun list(actor: Actor, before: Long?, target: UUID?, action: String?, limit: Int): AuditPage {
        actor.require(Permission.READ_AUDIT)
        val rows = db.sql(
            """
            select * from audit_events
            where (:before::bigint is null or id < :before::bigint)
              and (:target::uuid is null or target_id = :target::uuid or actor_id = :target::uuid)
              and (:action::text is null or starts_with(action, :action::text))
            order by id desc limit :limit
            """,
        )
            .param("before", before)
            .param("target", target?.toString())
            .param("action", action)
            .param("limit", limit + 1)
            .query { rs, _ ->
                AuditEvent(
                    id = rs.getLong("id"),
                    at = rs.getObject("at", OffsetDateTime::class.java).toInstant(),
                    action = rs.getString("action"),
                    succeeded = rs.getBoolean("succeeded"),
                    actorId = rs.getObject("actor_id", UUID::class.java),
                    actorName = rs.getString("actor_name"),
                    targetType = rs.getString("target_type"),
                    targetId = rs.getObject("target_id", UUID::class.java),
                    targetName = rs.getString("target_name"),
                    ip = rs.getString("ip"),
                    details = json.readTree(rs.getString("details")),
                )
            }.list()
        val items = rows.take(limit)
        return AuditPage(items, if (rows.size > limit) items.last().id else null)
    }
}

@RestController
@RequestMapping("/api/audit")
class AuditController(private val audit: Audit) {
    @GetMapping
    fun list(
        @RequestParam before: Long?,
        @RequestParam target: UUID?,
        @RequestParam action: String?,
        @RequestParam(defaultValue = "50") limit: Int,
    ) = audit.list(Actor.current(), before, target, action?.ifBlank { null }, limit.coerceIn(1, 200))
}
