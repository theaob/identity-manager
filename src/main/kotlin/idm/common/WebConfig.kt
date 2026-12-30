package idm.common

import idm.auth.ActorFilter
import idm.auth.SignedIn
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.io.Resource
import org.springframework.http.CacheControl
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.core.userdetails.UsernameNotFoundException
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter
import org.springframework.security.web.firewall.StrictHttpFirewall
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import org.springframework.web.servlet.resource.PathResourceResolver
import org.springframework.web.servlet.resource.TransformedResource
import tools.jackson.databind.json.JsonMapper
import java.security.SecureRandom
import java.time.Duration
import java.util.Base64

@Configuration
class SecurityConfig {
    @Bean
    fun securityFilterChain(
        http: HttpSecurity,
        signedIn: SignedIn,
        json: JsonMapper,
    ): SecurityFilterChain {
        http.authorizeHttpRequests {
            it.requestMatchers("/api/setup", "/api/session", "/api/session/*", "/api/session/passkey/*", "/api/settings", "/api/links/**").permitAll()
            it.requestMatchers("/api/**").authenticated()
            it.requestMatchers("/actuator/health/**").permitAll()
            it.requestMatchers("/actuator/**").denyAll()
            // What remains is the web interface itself, which holds no data.
            it.requestMatchers(HttpMethod.GET, "/**").permitAll()
            it.requestMatchers(HttpMethod.HEAD, "/**").permitAll()
            it.anyRequest().denyAll()
        }
        http.csrf { it.spa() }
        http.addFilterBefore(ActorFilter(signedIn, json), AnonymousAuthenticationFilter::class.java)
        http.requestCache { it.disable() }
        http.logout { it.disable() }
        http.headers { headers ->
            headers.addHeaderWriter { request, response ->
                response.setHeader("Content-Security-Policy", contentSecurityPolicy(request.getAttribute(STYLE_NONCE) as String?))
            }
            // Only for this host name: the organization's other servers may not use HTTPS.
            headers.httpStrictTransportSecurity { it.includeSubDomains(false) }
            headers.referrerPolicy { it.policy(ReferrerPolicy.SAME_ORIGIN) }
        }
        http.exceptionHandling { handling ->
            handling.authenticationEntryPoint { _, response, _ ->
                response.status = HttpStatus.UNAUTHORIZED.value()
                response.contentType = MediaType.APPLICATION_JSON_VALUE
                json.writeValue(response.outputStream, ErrorBody("signed_out", "Sign in to continue."))
            }
            handling.accessDeniedHandler { _, response, _ ->
                response.status = HttpStatus.FORBIDDEN.value()
                response.contentType = MediaType.APPLICATION_JSON_VALUE
                json.writeValue(response.outputStream, ErrorBody("request_refused", "The request was refused. Reload the page and try again."))
            }
        }
        return http.build()
    }

    /** PostgreSQL cannot store the character 0, so a request with it could only fail. */
    @Bean
    fun firewall() = StrictHttpFirewall().apply { setAllowedParameterValues { '\u0000' !in it } }

    /** Sign-in is handled by SignIn. This only stops Spring Boot from creating a default user. */
    @Bean
    fun noDefaultUser() = UserDetailsService { throw UsernameNotFoundException("Not used") }
}

/** Serves the web interface, and its start page for addresses such as /users/123 that the browser handles. */
@Configuration
class WebConfig : WebMvcConfigurer {
    override fun addResourceHandlers(registry: ResourceHandlerRegistry) {
        // Built files carry a hash in their name, so they never change.
        registry.addResourceHandler("/assets/**")
            .addResourceLocations("classpath:/static/assets/")
            .setCacheControl(CacheControl.maxAge(Duration.ofDays(365)).cachePublic().immutable())
        registry.addResourceHandler("/**")
            .addResourceLocations("classpath:/static/")
            // Each page has its own nonce, so a stored copy would not match the policy sent with it.
            .setCacheControl(CacheControl.noStore())
            .setUseLastModified(false)
            .resourceChain(false)
            .addResolver(object : PathResourceResolver() {
                override fun getResource(resourcePath: String, location: Resource): Resource? =
                    super.getResource(resourcePath, location)
                        ?: if (NOT_PAGES.any(resourcePath::startsWith)) null
                        else super.getResource("index.html", location)
            })
            .addTransformer { request, resource, chain ->
                val page = chain.transform(request, resource)
                if (page.filename != "index.html") return@addTransformer page
                val nonce = newNonce()
                request.setAttribute(STYLE_NONCE, nonce)
                TransformedResource(page, page.getContentAsString(Charsets.UTF_8).replace("__CSP_NONCE__", nonce).toByteArray())
            }
    }
}

/** Addresses for programs. A wrong one gets "not found" and not the start page. */
private val NOT_PAGES = listOf("api/", "actuator/", "oauth2/", ".well-known/")

private const val STYLE_NONCE = "idm.styleNonce"
private val random = SecureRandom()

private fun newNonce(): String = Base64.getEncoder().encodeToString(ByteArray(16).also(random::nextBytes))

/** The web interface adds its styles while it runs. The nonce allows those, and no styles that somebody else slips in. */
private fun contentSecurityPolicy(nonce: String?): String =
    "default-src 'self'; " +
        (if (nonce != null) "style-src 'self' 'nonce-$nonce'; " else "") +
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
