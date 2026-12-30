package idm.auth

import idm.common.Forbidden
import org.springframework.security.core.AuthenticatedPrincipal
import org.springframework.security.core.context.SecurityContextHolder
import java.io.Serializable
import java.util.UUID

enum class Role { OWNER, USER_ADMIN, APP_ADMIN, AUDITOR }

enum class Permission(vararg roles: Role) {
    READ_DIRECTORY(Role.OWNER, Role.USER_ADMIN, Role.APP_ADMIN, Role.AUDITOR),
    MANAGE_USERS(Role.OWNER, Role.USER_ADMIN),
    MANAGE_ROLES(Role.OWNER),
    MANAGE_APPLICATIONS(Role.OWNER, Role.APP_ADMIN),
    READ_AUDIT(Role.OWNER, Role.AUDITOR);

    val roles: Set<Role> = roles.toSet()
}

/** What the session stores. Everything else is read from the database on each request. */
data class SessionPrincipal(val userId: UUID, val authVersion: Int) : AuthenticatedPrincipal, Serializable {
    override fun getName(): String = userId.toString()

    private companion object {
        private const val serialVersionUID = 1L
    }
}

/** The signed-in person making the current request, with their roles as they are right now. */
data class Actor(
    val id: UUID,
    val username: String,
    val roles: Set<Role>,
    val mustChangePassword: Boolean,
    val ip: String?,
    val authVersion: Int,
) {
    fun can(permission: Permission) = roles.any { it in permission.roles }

    fun require(permission: Permission) {
        if (!can(permission)) throw Forbidden()
    }

    companion object {
        fun current(): Actor =
            SecurityContextHolder.getContext().authentication?.principal as? Actor
                ?: error("No signed-in user on an endpoint that requires one")
    }
}
