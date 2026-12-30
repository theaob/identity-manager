package idm

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.context.properties.ConfigurationPropertiesScan
import org.springframework.boot.runApplication
import org.springframework.scheduling.annotation.EnableScheduling
import java.time.Duration

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
class Application

@ConfigurationProperties("idm")
data class IdmProperties(
    /** Longest time a session can last, even while it is being used. */
    val sessionMaxAge: Duration = Duration.ofHours(12),
)

fun main(args: Array<String>) {
    runApplication<Application>(*args)
}
