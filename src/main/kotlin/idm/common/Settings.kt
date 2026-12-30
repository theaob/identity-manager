package idm.common

import idm.IdmProperties
import idm.auth.Passkeys
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/** What the web interface needs to know before anyone signs in. Passkeys only work at [passkeyOrigin]. Applications know this server by its [origin]. */
data class Settings(val mail: Boolean, val passkeyOrigin: String?, val origin: String)

@RestController
class SettingsController(private val mail: Mail, private val passkeys: Passkeys, private val properties: IdmProperties) {
    @GetMapping("/api/settings")
    fun settings() = Settings(mail.enabled, properties.origin.takeIf { passkeys.available }, properties.origin)
}
