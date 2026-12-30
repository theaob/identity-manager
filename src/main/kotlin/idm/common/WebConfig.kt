package idm.common

import idm.IdmProperties
import idm.auth.ActorFilter
import idm.auth.BrowserSessions
import idm.directory.UserStore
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
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer
import org.springframework.web.servlet.resource.PathResourceResolver
import tools.jackson.databind.json.JsonMapper
import java.time.Duration

@Configuration
class SecurityConfig {
    @Bean
    fun securityFilterChain(
        http: HttpSecurity,
        users: UserStore,
        sessions: BrowserSessions,
        properties: IdmProperties,
        json: JsonMapper,
    ): SecurityFilterChain {
        http.authorizeHttpRequests {
            it.requestMatchers("/api/setup", "/api/session").permitAll()
            it.requestMatchers("/api/**").authenticated()
            it.requestMatchers("/actuator/health/**").permitAll()
            it.requestMatchers("/actuator/**").denyAll()
            // What remains is the web interface itself, which holds no data.
            it.requestMatchers(HttpMethod.GET, "/**").permitAll()
            it.requestMatchers(HttpMethod.HEAD, "/**").permitAll()
            it.anyRequest().denyAll()
        }
        http.csrf { it.spa() }
        http.addFilterBefore(ActorFilter(users, sessions, properties, json), AnonymousAuthenticationFilter::class.java)
        http.requestCache { it.disable() }
        http.logout { it.disable() }
        http.headers { headers ->
            headers.contentSecurityPolicy {
                it.policyDirectives("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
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
            .setCacheControl(CacheControl.noCache())
            .resourceChain(false)
            .addResolver(object : PathResourceResolver() {
                override fun getResource(resourcePath: String, location: Resource): Resource? =
                    super.getResource(resourcePath, location)
                        ?: if (resourcePath.startsWith("api/") || resourcePath.startsWith("actuator/")) null
                        else super.getResource("index.html", location)
            })
    }
}
