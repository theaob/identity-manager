package idm.apps

import idm.IdmProperties
import idm.audit.Audit
import idm.audit.AuditTarget
import idm.auth.BrowserSessions
import idm.auth.MySessions
import idm.auth.SignedIn
import idm.auth.asActor
import idm.common.sha256
import idm.directory.UserStore
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.annotation.Order
import org.springframework.cache.support.NoOpCache
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration
import org.springframework.security.core.Authentication
import org.springframework.security.core.AuthenticationException
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.session.SessionInformation
import org.springframework.security.core.session.SessionRegistry
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.oidc.OidcUserInfo
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenSingleUseRegistry
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.context.SecurityContextHolderFilter
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy
import org.springframework.stereotype.Component
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.CorsConfigurationSource
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.util.UriComponentsBuilder
import org.springframework.web.util.UriUtils
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID

private const val AUTHORIZE = "/oauth2/authorize"
private const val SIGN_OUT = "/connect/logout"

/** What an application may ask for. offline_access changes nothing, but some applications insist on asking for it. */
private val SCOPES = listOf("openid", "profile", "email", "groups", "offline_access")

/** Presents our applications to the library that handles OpenID Connect. */
@Component
class Clients(private val applications: ApplicationStore, private val properties: IdmProperties) : RegisteredClientRepository {
    override fun save(client: RegisteredClient) = throw UnsupportedOperationException()

    override fun findById(id: String): RegisteredClient? =
        runCatching { UUID.fromString(id) }.getOrNull()?.let(applications::find)?.toClient()

    override fun findByClientId(clientId: String): RegisteredClient? = applications.findByClientId(clientId)?.toClient()

    private fun Application.toClient(): RegisteredClient = RegisteredClient.withId(id.toString())
        .clientId(clientId)
        .clientName(name)
        .apply {
            if (secretHash == null) {
                clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            } else {
                clientSecret(secretHash)
                clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
            }
            if (kind == ApplicationKind.SERVICE) {
                authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            } else {
                authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                // The library gives none to applications without a secret, because a stolen one would be enough.
                if (kind == ApplicationKind.WEB) authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                SCOPES.forEach(::scope)
                redirectUris.forEach(::redirectUri)
                signOutUris.forEach(::postLogoutRedirectUri)
            }
        }
        .clientSettings(ClientSettings.builder().requireProofKey(requirePkce).requireAuthorizationConsent(false).build())
        .tokenSettings(
            TokenSettings.builder()
                .accessTokenTimeToLive(ACCESS_LIFETIME)
                // Counts from the sign-in to the application. The refresh token stays the same until then.
                .refreshTokenTimeToLive(properties.sessionMaxAge)
                .build(),
        )
        .build()

    private companion object {
        val ACCESS_LIFETIME: Duration = Duration.ofMinutes(15)
    }
}

/** Compares the secrets of applications. They are long and random, so they need no slow hash. */
private object ApplicationSecrets : PasswordEncoder {
    override fun encode(secret: CharSequence?): String = sha256(secret.toString())
    override fun matches(secret: CharSequence?, hash: String?): Boolean =
        MessageDigest.isEqual(encode(secret).toByteArray(), hash.orEmpty().toByteArray())
}

/** Decides what applications learn about people. */
@Component
class Claims(private val users: UserStore, private val applications: ApplicationStore, private val keys: SigningKeys) : OAuth2TokenCustomizer<JwtEncodingContext> {
    override fun customize(context: JwtEncodingContext) {
        context.jwsHeader.keyId(keys.current().keyID)
        if (context.authorizationGrantType == AuthorizationGrantType.CLIENT_CREDENTIALS) return
        val user = context.getPrincipal<Authentication>()!!
        val about = about(AppUser.id(user), UUID.fromString(context.registeredClient.id), context.authorizedScopes)
        when (context.tokenType.value) {
            OidcParameterNames.ID_TOKEN -> {
                about.forEach(context.claims::claim)
                context.claims.claim("auth_time", Date.from(AppUser.signedInAt(user)))
                context.claims.claim(SignInStore.SIGN_IN_ID, context.authorization!!.id)
            }
            // For the application's own server, which gets nothing but this token from a page in the browser.
            OAuth2TokenType.ACCESS_TOKEN.value -> about["groups"]?.let { context.claims.claim("groups", it) }
        }
    }

    fun about(userId: UUID, applicationId: UUID, scopes: Set<String>): Map<String, Any> {
        val account = users.find(userId) ?: return emptyMap()
        return buildMap {
            if ("profile" in scopes) {
                put("name", account.displayName)
                put("preferred_username", account.username)
            }
            if ("email" in scopes) put("email", account.email)
            if ("groups" in scopes) put("groups", ArrayList(applications.groupNames(userId, applicationId)))
        }
    }
}

/**
 * Answers sign-in requests from other applications with OpenID Connect. Spring Security handles the protocol.
 * This adds our own sessions and pages, and the rule about who may open what.
 */
@Configuration
class SignInServer {
    private val log = LoggerFactory.getLogger(javaClass)

    @Bean
    @Order(1)
    fun signInServerChain(
        http: HttpSecurity,
        signedIn: SignedIn,
        sessions: BrowserSessions,
        applications: ApplicationStore,
        store: SignInStore,
        signIns: SignIns,
        mySessions: MySessions,
        claims: Claims,
        users: UserStore,
        audit: Audit,
    ): SecurityFilterChain {
        http.securityMatcher("/oauth2/**", "/userinfo", SIGN_OUT, "/.well-known/**")
        http.oauth2AuthorizationServer { server ->
            server.clientAuthentication { client ->
                client.authenticationProviders { all ->
                    all.filterIsInstance<ClientSecretAuthenticationProvider>().forEach { it.setPasswordEncoder(ApplicationSecrets) }
                }
            }
            server.tokenEndpoint { endpoint ->
                endpoint.authenticationProviders { all ->
                    // A refresh token stays the same until it expires. The library would take two refreshes
                    // at the same moment for a theft, and end the sign-in.
                    all.filterIsInstance<OAuth2RefreshTokenAuthenticationProvider>()
                        .forEach { it.setTokenSingleUseRegistry(OAuth2TokenSingleUseRegistry(NoOpCache("refresh tokens"))) }
                }
            }
            server.authorizationEndpoint { endpoint ->
                endpoint.authorizationCodeRequestAuthenticationValidator(
                    OAuth2AuthorizationCodeRequestAuthenticationValidator().andThen(::onlyPlainRequests).andThen { onlyWithAccess(it, applications, store) },
                )
                endpoint.errorResponseHandler(::refuseSignIn)
            }
            server.authorizationServerMetadataEndpoint { endpoint ->
                endpoint.authorizationServerMetadataCustomizer { it.claims(::describe) }
            }
            server.oidc { oidc ->
                oidc.providerConfigurationEndpoint { endpoint -> endpoint.providerConfigurationCustomizer { it.claims(::describe) } }
                oidc.userInfoEndpoint { endpoint ->
                    endpoint.userInfoMapper { context ->
                        val authorization = context.authorization
                        val about = claims.about(UUID.fromString(authorization.principalName), UUID.fromString(authorization.registeredClientId), context.accessToken.scopes)
                        OidcUserInfo(mapOf("sub" to authorization.principalName) + about)
                    }
                }
                oidc.logoutEndpoint { endpoint ->
                    val returnToApplication = OidcLogoutAuthenticationSuccessHandler().apply { setLogoutHandler { _, _, _ -> } }
                    endpoint.logoutResponseHandler { request, response, result ->
                        result as OidcLogoutAuthenticationToken
                        signOut(request, result, sessions, mySessions, signIns, users, audit)
                        if (result.postLogoutRedirectUri.isNullOrEmpty()) response.sendRedirect("/sign-out")
                        else returnToApplication.onAuthenticationSuccess(request, response, result)
                    }
                    // Without a usable hint about who asked, the person decides.
                    endpoint.errorResponseHandler { _, response, _ -> response.sendRedirect("/sign-out") }
                }
            }
        }
        http.authorizeHttpRequests {
            // The library tells the application that nobody is signed in. Our sign-in page must not appear.
            it.requestMatchers({ request -> request.servletPath == AUTHORIZE && isSilent(request) }).permitAll()
            it.anyRequest().authenticated()
        }
        http.addFilterAfter(AppUserFilter(signedIn, sessions), SecurityContextHolderFilter::class.java)
        http.requestCache { it.disable() }
        http.logout { it.disable() }
        http.cors { it.configurationSource(browserApplications(applications)) }
        http.headers { headers ->
            headers.httpStrictTransportSecurity { it.includeSubDomains(false) }
            headers.referrerPolicy { it.policy(ReferrerPolicy.SAME_ORIGIN) }
        }
        val bearer = BearerTokenAuthenticationEntryPoint()
        http.exceptionHandling { handling ->
            handling.authenticationEntryPoint { request, response, e ->
                if (request.servletPath == AUTHORIZE) response.sendRedirect(signInPage(request)) else bearer.commence(request, response, e)
            }
        }
        return http.build()
    }

    @Bean
    fun signInServerSettings(properties: IdmProperties): AuthorizationServerSettings =
        AuthorizationServerSettings.builder().issuer(properties.origin).build()

    /** Checks access tokens at /userinfo. */
    @Bean
    fun accessTokens(keys: SigningKeys): JwtDecoder = OAuth2AuthorizationServerConfiguration.jwtDecoder(keys)

    /** The library would keep a list of sessions in memory, which our sessions in the database never clear. */
    @Bean
    fun noSessionList(): SessionRegistry = object : SessionRegistry {
        override fun getAllPrincipals(): List<Any> = emptyList()
        override fun getAllSessions(principal: Any, includeExpiredSessions: Boolean): List<SessionInformation> = emptyList()
        override fun getSessionInformation(sessionId: String): SessionInformation? = null
        override fun refreshLastRequest(sessionId: String) = Unit
        override fun registerNewSession(sessionId: String, principal: Any) = Unit
        override fun removeSessionInformation(sessionId: String) = Unit
    }

    /** We do not read request objects. Ignoring one could mean ignoring what protects the sign-in. */
    private fun onlyPlainRequests(context: OAuth2AuthorizationCodeRequestAuthenticationContext) {
        val request = context.getAuthentication<OAuth2AuthorizationCodeRequestAuthenticationToken>()
        if ("request" in request.additionalParameters) throw OAuth2AuthorizationCodeRequestAuthenticationException(OAuth2Error("request_not_supported"), request)
    }

    /** Runs before a code is issued. Later uses of the code and its tokens are checked by [SignInStore]. */
    private fun onlyWithAccess(context: OAuth2AuthorizationCodeRequestAuthenticationContext, applications: ApplicationStore, store: SignInStore) {
        val request = context.getAuthentication<OAuth2AuthorizationCodeRequestAuthenticationToken>()
        val user = request.principal as Authentication
        if (user is AnonymousAuthenticationToken) return // Signs in first, and then comes back here.
        val applicationId = UUID.fromString(context.registeredClient.id)
        if (applications.mayOpen(AppUser.id(user), applicationId)) return
        store.recordSignIn(AppUser.id(user), applicationId, allowed = false)
        throw OAuth2AuthorizationCodeRequestAuthenticationException(OAuth2Error(NO_ACCESS), request)
    }

    /** Tells the application what went wrong. Where that is not possible or no use, a page of ours tells the person. */
    private fun refuseSignIn(request: HttpServletRequest, response: HttpServletResponse, e: AuthenticationException) {
        val refused = e as OAuth2AuthorizationCodeRequestAuthenticationException
        val asked = refused.authorizationCodeRequestAuthentication
        val page = UriComponentsBuilder.fromPath("/cannot-open").apply { request.getParameter("client_id")?.let { queryParam("app", encode(it)) } }
        if (refused.error.errorCode == NO_ACCESS && !isSilent(request)) {
            response.sendRedirect(page.queryParam("reason", NO_ACCESS).build(true).toUriString())
            return
        }
        val returnTo = asked?.redirectUri
        if (returnTo.isNullOrEmpty()) {
            val parameter = refused.error.description.orEmpty().substringAfter("OAuth 2.0 Parameter: ", "")
            log.info("A sign-in request for an application was refused: {}", if (parameter in KNOWN_PARAMETERS) parameter else refused.error.errorCode)
            response.sendRedirect(page.queryParam("reason", if (parameter in KNOWN_PARAMETERS) parameter else "invalid_request").build(true).toUriString())
            return
        }
        val answer = UriComponentsBuilder.fromUriString(returnTo)
            .queryParam("error", if (refused.error.errorCode == NO_ACCESS) "access_denied" else refused.error.errorCode)
        refused.error.description?.let { answer.queryParam("error_description", encode(it)) }
        asked.state?.let { answer.queryParam("state", encode(it)) }
        response.sendRedirect(answer.build(true).toUriString())
    }

    private fun signOut(request: HttpServletRequest, result: OidcLogoutAuthenticationToken, sessions: BrowserSessions, mySessions: MySessions, signIns: SignIns, users: UserStore, audit: Audit) {
        // The browser may not have sent its session, or have a newer one. What the application means ends anyway.
        result.idToken?.let { token -> token.getClaimAsString(SignInStore.SIGN_IN_ID)?.let(signIns::browserOf)?.let { mySessions.endBrowser(token.subject!!, it) } }
        if (!result.isPrincipalAuthenticated) return
        val account = users.find(AppUser.id(result.principal as Authentication)) ?: return
        audit.record(account.asActor(request.remoteAddr), "session.sign_out", AuditTarget("user", account.id, account.username))
        sessions.signOut(request)
    }

    /** Our sign-in page, which returns to the same request afterwards. */
    private fun signInPage(request: HttpServletRequest): String {
        val again = request.getAttribute(AppUserFilter.AGAIN) == true
        val next = UriComponentsBuilder.fromPath(AUTHORIZE)
        for ((name, values) in request.parameterMap) for (value in values) {
            // Having signed in again fulfils these two. The application checks the time of the sign-in itself.
            val kept = if (!again) value else when (name) {
                "max_age" -> continue
                "prompt" -> value.split(' ').filter { it != "login" }.joinToString(" ").ifEmpty { continue }
                else -> value
            }
            next.queryParam(encode(name), encode(kept))
        }
        return UriComponentsBuilder.fromPath("/sign-in").apply { if (again) queryParam("again", "1") }
            .queryParam("next", encode(next.build(true).toUriString())).build(true).toUriString()
    }

    /** Lets registered browser applications call these addresses from their own pages. No cookies are involved. */
    private fun browserApplications(applications: ApplicationStore) = CorsConfigurationSource { request ->
        when (request.servletPath) {
            AUTHORIZE, SIGN_OUT -> null
            "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/oauth2/jwks" ->
                CorsConfiguration().apply { allowedOrigins = listOf("*"); allowedMethods = listOf("GET") }
            else -> CorsConfiguration().apply {
                allowedOrigins = applications.browserOrigins()
                allowedMethods = listOf("GET", "POST")
                allowedHeaders = listOf("Authorization", "Content-Type")
            }
        }
    }

    /** Announces what we offer, which is less than the library could do. */
    private fun describe(claims: MutableMap<String, Any>) {
        claims["scopes_supported"] = SCOPES
        claims["grant_types_supported"] = listOf("authorization_code", "refresh_token", "client_credentials")
        claims["claims_supported"] = listOf("sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "name", "preferred_username", "email", "groups")
        claims["token_endpoint_auth_methods_supported"] = listOf("client_secret_basic", "client_secret_post", "none")
        claims["revocation_endpoint_auth_methods_supported"] = listOf("client_secret_basic", "client_secret_post")
        claims["introspection_endpoint_auth_methods_supported"] = listOf("client_secret_basic", "client_secret_post")
        claims["prompt_values_supported"] = listOf("none", "login")
        claims["backchannel_logout_supported"] = true
        claims["backchannel_logout_session_supported"] = true
        claims["request_parameter_supported"] = false
        claims["request_uri_parameter_supported"] = false
        claims -= setOf("tls_client_certificate_bound_access_tokens", "dpop_signing_alg_values_supported")
    }

    private fun isSilent(request: HttpServletRequest) = request.getParameter("prompt") == "none"

    private companion object {
        const val NO_ACCESS = "no_access"
        val KNOWN_PARAMETERS = setOf("client_id", "redirect_uri", "response_type", "scope")
        fun encode(text: String): String = UriUtils.encode(text, Charsets.UTF_8)
    }
}

/**
 * Tells the library who is signed in here. People who still have to choose a password or add a second factor
 * count as signed out, and so do those whom the application wants to sign in again. Our sign-in page does the rest.
 */
private class AppUserFilter(private val signedIn: SignedIn, private val sessions: BrowserSessions) : OncePerRequestFilter() {
    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        // The decoded path, because that is what the library looks at.
        val path = request.servletPath
        if (path == AUTHORIZE && isMalformed(request)) return response.sendRedirect("/cannot-open?reason=invalid_request")
        // At the other addresses, which are for programs, a session means nothing.
        val account = if (path == AUTHORIZE || path == SIGN_OUT) signedIn.account(request) else null
        val since = if (account != null) sessions.provedAt(request) else Instant.EPOCH
        val again = path == AUTHORIZE && wantsNewSignIn(request, since)
        request.setAttribute(AGAIN, again)
        val context = SecurityContextHolder.createEmptyContext()
        if (account != null && (path == SIGN_OUT || account.isReady && !again)) context.authentication = AppUser.of(account, since, sessions.browser(account, request))
        SecurityContextHolder.setContext(context)
        chain.doFilter(request, response)
    }

    /** OAuth forbids repeated parameters. The limit keeps people from filling the database, where the request is kept. */
    private fun isMalformed(request: HttpServletRequest): Boolean =
        request.parameterMap.values.any { it.size > 1 } || request.parameterMap.entries.sumOf { (name, values) -> name.length + values.sumOf { it.length } } > MAX_LENGTH

    private fun wantsNewSignIn(request: HttpServletRequest, since: Instant): Boolean {
        val oldest = request.getParameter("max_age")?.toLongOrNull()?.let { Instant.now().minusSeconds(it.coerceIn(0, 1_000_000_000)) }
        return "login" in request.getParameter("prompt").orEmpty().split(' ') || oldest != null && since < oldest
    }

    companion object {
        const val AGAIN = "idm.signInAgain"
        private const val MAX_LENGTH = 8000
    }
}
