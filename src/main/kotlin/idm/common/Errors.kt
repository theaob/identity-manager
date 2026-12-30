package idm.common

import org.slf4j.LoggerFactory
import org.springframework.dao.DuplicateKeyException
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.http.converter.HttpMessageNotReadableException
import org.springframework.security.web.firewall.RequestRejectedException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.RestControllerAdvice
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException

/** Body of every error response. [fields] maps an input name to what is wrong with it. */
data class ErrorBody(val code: String, val message: String, val fields: Map<String, String> = emptyMap())

open class ApiException(
    val status: HttpStatus,
    val body: ErrorBody,
    val retryAfterSeconds: Long? = null,
) : RuntimeException(body.message)

class NotFound(what: String) : ApiException(HttpStatus.NOT_FOUND, ErrorBody("not_found", "$what was not found."))
class Forbidden(message: String = "Your role does not allow this.") :
    ApiException(HttpStatus.FORBIDDEN, ErrorBody("forbidden", message))
class Conflict(code: String, message: String) : ApiException(HttpStatus.CONFLICT, ErrorBody(code, message))
class Invalid(fields: Map<String, String>) :
    ApiException(HttpStatus.UNPROCESSABLE_CONTENT, ErrorBody("invalid", "Check the highlighted fields.", fields))

/** Collects problems with input so the user sees all of them at once. */
class Checks {
    private val problems = linkedMapOf<String, String>()

    fun that(ok: Boolean, field: String, message: String) {
        if (!ok) problems.putIfAbsent(field, message)
    }

    fun done() {
        if (problems.isNotEmpty()) throw Invalid(problems)
    }
}

@RestControllerAdvice
class ErrorHandler {
    private val log = LoggerFactory.getLogger(javaClass)

    @ExceptionHandler
    fun api(e: ApiException): ResponseEntity<ErrorBody> =
        ResponseEntity.status(e.status)
            .apply { e.retryAfterSeconds?.let { header(HttpHeaders.RETRY_AFTER, it.toString()) } }
            .body(e.body)

    @ExceptionHandler
    fun duplicate(e: DuplicateKeyException): ResponseEntity<ErrorBody> {
        val index = e.message.orEmpty()
        val fields = when {
            "users_username_key" in index -> mapOf("username" to "This username is already taken.")
            "users_email_key" in index -> mapOf("email" to "Another account already uses this email address.")
            "applications_name_key" in index -> mapOf("name" to "An application with this name already exists.")
            "groups_name_key" in index -> mapOf("name" to "A group with this name already exists.")
            else -> {
                log.error("Unexpected duplicate key", e)
                emptyMap()
            }
        }
        return ResponseEntity.status(HttpStatus.CONFLICT)
            .body(ErrorBody("duplicate", fields.values.firstOrNull() ?: "This already exists.", fields))
    }

    @ExceptionHandler(HttpMessageNotReadableException::class, MethodArgumentTypeMismatchException::class, RequestRejectedException::class)
    fun unreadable(e: Exception): ResponseEntity<ErrorBody> =
        ResponseEntity.badRequest().body(ErrorBody("bad_request", "The request could not be read."))
}
