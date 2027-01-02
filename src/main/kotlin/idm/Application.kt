package idm

import idm.apps.DeclaredApplication
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.context.properties.ConfigurationPropertiesScan
import org.springframework.boot.runApplication
import org.springframework.scheduling.annotation.EnableScheduling
import java.net.URI
import java.time.Duration
import kotlin.system.exitProcess

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
class Application

@ConfigurationProperties("idm")
data class IdmProperties(
    /** Longest time a session can last, even while it is being used. */
    val sessionMaxAge: Duration = Duration.ofHours(12),
    /** The address people open the app at. Links in emails use it, because the address a browser sends can be faked. */
    val publicUrl: String,
    /** Encrypts secrets in the database. A copy of the database alone therefore does not reveal them. */
    val secretKey: String,
    val mail: MailProperties = MailProperties(),
    /** Applications that are set up here instead of in the web interface. The keys only keep them apart. */
    val applications: Map<String, DeclaredApplication> = emptyMap(),
) {
    init {
        require(secretKey.length >= 32) { "IDM_SECRET_KEY must be set to at least 32 random characters. Make one with: openssl rand -hex 32" }
        val ids = applications.values.map { it.id }.filter { it.isNotBlank() }
        require(ids.distinct().size == ids.size) { "${DeclaredApplication.SETTING} names the same ID twice" }
    }

    /** [publicUrl] as browsers write an origin: without a path, a final slash or a default port. */
    val origin: String = originOf(publicUrl)
}

enum class MailSecurity { STARTTLS, TLS, NONE }

data class MailProperties(
    /** Empty when there is no mail server. Administrators then pass links on themselves. */
    val host: String = "",
    val port: Int = 587,
    val username: String = "",
    val password: String = "",
    val from: String = "",
    val security: MailSecurity = MailSecurity.STARTTLS,
) {
    init {
        require(host.isBlank() || from.isNotBlank()) { "IDM_MAIL_FROM must be set when IDM_MAIL_HOST is" }
    }

    val enabled get() = host.isNotBlank()
}

fun originOf(url: String): String {
    val uri = runCatching { URI(url.trim()) }.getOrNull()
    val scheme = uri?.scheme?.lowercase()
    require(uri?.host != null && scheme in setOf("http", "https") && uri.path.orEmpty().trim('/').isEmpty()) {
        "IDM_PUBLIC_URL must be an address such as https://id.example.com, without a path"
    }
    val port = uri.port.takeUnless { it == -1 || it == (if (scheme == "https") 443 else 80) }
    return "$scheme://${uri.host.lowercase()}" + (port?.let { ":$it" } ?: "")
}

fun main(args: Array<String>) {
    if (args.firstOrNull() == "recover") {
        val result = recover(args.drop(1), System.getenv())
        println(result.message)
        exitProcess(if (result.succeeded) 0 else 1)
    }
    runApplication<Application>(*args)
}
