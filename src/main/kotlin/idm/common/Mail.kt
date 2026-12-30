package idm.common

import idm.IdmProperties
import idm.MailSecurity
import org.slf4j.LoggerFactory
import org.springframework.mail.MailException
import org.springframework.mail.SimpleMailMessage
import org.springframework.mail.javamail.JavaMailSenderImpl
import org.springframework.stereotype.Component

/** Sends mail when a mail server is set up. */
@Component
class Mail(properties: IdmProperties) {
    private val log = LoggerFactory.getLogger(javaClass)
    private val settings = properties.mail
    val enabled = settings.enabled

    private val sender = JavaMailSenderImpl().apply {
        host = settings.host
        port = settings.port
        settings.username.ifBlank { null }?.let {
            username = it
            password = settings.password
        }
        defaultEncoding = "UTF-8"
        protocol = "smtp"
        javaMailProperties.putAll(
            mapOf(
                "mail.smtp.auth" to "${settings.username.isNotBlank()}",
                "mail.smtp.starttls.enable" to "${settings.security == MailSecurity.STARTTLS}",
                // Never fall back to an unencrypted connection, because these mails carry links.
                "mail.smtp.starttls.required" to "${settings.security == MailSecurity.STARTTLS}",
                "mail.smtp.ssl.enable" to "${settings.security == MailSecurity.TLS}",
                "mail.smtp.ssl.checkserveridentity" to "true",
                "mail.smtp.connectiontimeout" to "5000",
                "mail.smtp.timeout" to "5000",
                "mail.smtp.writetimeout" to "5000",
            ),
        )
    }

    /** Returns whether the mail server accepted the message. The reason for a failure goes to the server log. */
    fun send(to: String, subject: String, text: String): Boolean {
        check(enabled) { "No mail server is set up" }
        return try {
            sender.send(SimpleMailMessage().apply {
                from = settings.from
                setTo(to)
                this.subject = subject
                this.text = text
            })
            true
        } catch (e: MailException) {
            log.error("Mail could not be sent through {}:{}: {}", settings.host, settings.port, e.message)
            false
        }
    }
}
