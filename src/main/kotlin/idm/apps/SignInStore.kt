package idm.apps

import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.auth.asActor
import idm.common.sha256
import idm.directory.Account
import idm.directory.AccountStatus
import idm.directory.UserStore
import org.springframework.jdbc.core.JdbcOperations
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.OAuth2Token
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.stereotype.Component
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import java.security.Principal
import java.time.Instant
import java.util.UUID

/** The person behind a sign-in to an application, in a form that the library can store. */
object AppUser {
    private const val AUTH_VERSION = "authVersion"
    private const val SIGNED_IN_AT = "signedInAt"

    fun of(account: Account, signedInAt: Instant): Authentication =
        UsernamePasswordAuthenticationToken.authenticated(account.id.toString(), null, emptyList()).apply {
            details = linkedMapOf(AUTH_VERSION to account.authVersion.toString(), SIGNED_IN_AT to signedInAt.epochSecond.toString())
        }

    fun id(user: Authentication): UUID = UUID.fromString(user.name)
    fun authVersion(user: Authentication): Int = detail(user, AUTH_VERSION).toInt()
    fun signedInAt(user: Authentication): Instant = Instant.ofEpochSecond(detail(user, SIGNED_IN_AT).toLong())

    private fun detail(user: Authentication, name: String) = (user.details as Map<*, *>)[name] as String
}

/**
 * Keeps the codes and tokens of applications. The library's own store does the work, with two additions:
 * - Codes and tokens are stored as hashes, so a copy of the database does not open any application.
 * - Each use checks the account again. Disabling or resetting it, or closing the application to it, ends its access.
 */
@Component
class SignInStore(
    jdbc: JdbcOperations,
    clients: RegisteredClientRepository,
    keys: JWKSource<SecurityContext>,
    private val db: JdbcClient,
    private val users: UserStore,
    private val applications: ApplicationStore,
    private val audit: Audit,
) : OAuth2AuthorizationService {
    private val library = JdbcOAuth2AuthorizationService(jdbc, clients)

    /** Applications may send an ID token long after it expired, so only the signature counts. */
    private val idTokens = (OAuth2AuthorizationServerConfiguration.jwtDecoder(keys) as NimbusJwtDecoder)
        .apply { setJwtValidator { OAuth2TokenValidatorResult.success() } }

    override fun save(authorization: OAuth2Authorization) {
        library.save(authorization.mapTokens { if (it.startsWith(HASHED)) it else hash(it) })
        val justSignedIn = authorization.authorizationGrantType == AuthorizationGrantType.AUTHORIZATION_CODE &&
            authorization.accessToken == null && authorization.getToken(OAuth2AuthorizationCode::class.java)?.isInvalidated == false
        if (justSignedIn) recordSignIn(AppUser.id(authorization.user()!!), UUID.fromString(authorization.registeredClientId), allowed = true)
    }

    override fun remove(authorization: OAuth2Authorization) = library.remove(authorization)

    override fun findById(id: String): OAuth2Authorization? = library.findById(id)

    override fun findByToken(token: String, tokenType: OAuth2TokenType?): OAuth2Authorization? {
        if (tokenType?.value == OidcParameterNames.ID_TOKEN) return findByIdToken(token)
        val hashed = hash(token)
        // The library goes on to use the token it asked for, so it gets that one back in its original form.
        val authorization = library.findByToken(hashed, tokenType) ?: return null
        if (!stillAllowed(authorization)) {
            // For good. Getting the access back later must not bring old tokens back.
            library.remove(authorization)
            return null
        }
        return authorization.mapTokens { if (it == hashed) token else it }
    }

    fun recordSignIn(userId: UUID, applicationId: UUID, allowed: Boolean) {
        val account = users.find(userId) ?: return
        val target = applications.find(applicationId)?.let { AuditTarget("application", it.id, it.name) }
        val ip = (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.remoteAddr
        if (allowed) audit.record(account.asActor(ip), "application.sign_in", target)
        else audit.record(account.asActor(ip), "application.sign_in", target, mapOf("reason" to "no_access"), succeeded = false)
    }

    /**
     * Only sign-out requests carry an ID token. A refresh replaces it, but applications often keep the first one,
     * so this follows the reference inside the token instead of looking for the token itself.
     */
    private fun findByIdToken(token: String): OAuth2Authorization? = try {
        idTokens.decode(token).getClaimAsString(SIGN_IN_ID)?.let(library::findById)?.takeIf { it.getToken(OidcIdToken::class.java) != null }
    } catch (_: JwtException) {
        null
    }

    private fun stillAllowed(authorization: OAuth2Authorization): Boolean {
        // A service has no person behind it.
        val user = authorization.user() ?: return true
        val account = users.find(AppUser.id(user)) ?: return false
        return account.status == AccountStatus.ACTIVE && account.isReady && account.authVersion == AppUser.authVersion(user) &&
            applications.mayOpen(account.id, UUID.fromString(authorization.registeredClientId))
    }

    private fun OAuth2Authorization.user(): Authentication? = getAttribute(Principal::class.java.name)

    private fun hash(token: String) = HASHED + sha256(token)

    private fun OAuth2Authorization.mapTokens(change: (String) -> String): OAuth2Authorization {
        val copy = OAuth2Authorization.from(this)
        fun <T : OAuth2Token> replace(type: Class<T>, build: (T) -> T) = getToken(type)?.let { copy.token(build(it.token)) }
        replace(OAuth2AuthorizationCode::class.java) { OAuth2AuthorizationCode(change(it.tokenValue), it.issuedAt!!, it.expiresAt!!) }
        replace(OAuth2AccessToken::class.java) { OAuth2AccessToken(it.tokenType, change(it.tokenValue), it.issuedAt, it.expiresAt, it.scopes) }
        replace(OAuth2RefreshToken::class.java) { OAuth2RefreshToken(change(it.tokenValue), it.issuedAt, it.expiresAt) }
        replace(OidcIdToken::class.java) { OidcIdToken(change(it.tokenValue), it.issuedAt, it.expiresAt, it.claims) }
        return copy.build()
    }

    /** Codes that nobody used can go soon. Other entries stay for a while after their tokens expire, because a sign-out request may still refer to them. */
    @Scheduled(fixedDelay = 3_600_000, initialDelay = 120_000)
    fun removeOld() {
        db.sql(
            """
            delete from oauth2_authorization
            where greatest(authorization_code_expires_at, access_token_expires_at, oidc_id_token_expires_at, refresh_token_expires_at)
                < now() - case when access_token_value is null then interval '1 hour' else interval '30 days' end
            """,
        ).update()
    }

    companion object {
        /** The claim of an ID token that names the sign-in it came from. */
        const val SIGN_IN_ID = "sid"
        private const val HASHED = "sha256:"
    }
}
