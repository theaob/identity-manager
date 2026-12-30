package idm.common

import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/** What the web interface needs to know before anyone signs in. */
data class Settings(val mail: Boolean)

@RestController
class SettingsController(private val mail: Mail) {
    @GetMapping("/api/settings")
    fun settings() = Settings(mail.enabled)
}
