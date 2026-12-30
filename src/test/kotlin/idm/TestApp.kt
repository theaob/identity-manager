package idm

import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.context.TestConfiguration
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.testcontainers.service.connection.ServiceConnection
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Import
import org.springframework.jdbc.core.simple.JdbcClient
import org.junit.jupiter.api.BeforeEach
import org.springframework.test.context.DynamicPropertyRegistrar
import org.testcontainers.postgresql.PostgreSQLContainer
import com.icegreen.greenmail.util.GreenMail
import com.icegreen.greenmail.util.ServerSetup
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.net.CookieManager
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.concurrent.atomic.AtomicInteger

@TestConfiguration(proxyBeanMethods = false)
class Database {
    @Bean
    @ServiceConnection
    fun postgres() = PostgreSQLContainer("postgres:18-alpine")

    @Bean
    fun mailSettings() = DynamicPropertyRegistrar { registry ->
        registry.add("idm.mail.host") { "localhost" }
        registry.add("idm.mail.port") { mailbox.smtp.port }
        registry.add("idm.mail.from") { "idm@example.test" }
        registry.add("idm.mail.security") { "none" }
        registry.add("idm.public-url") { "https://id.example.test/" }
    }
}

/** A mail server inside the tests. */
val mailbox = GreenMail(ServerSetup(ServerSocket(0).use { it.localPort }, "localhost", "smtp")).also { it.start() }

data class Reply(val status: Int, val body: JsonNode?, val headers: java.net.http.HttpHeaders, val content: String) {
    operator fun get(path: String): JsonNode = body!!.at("/" + path.replace('.', '/'))
    fun text(path: String): String = this[path].asString()
}

/** Talks to the app over HTTP the way a browser does, with its own cookies. */
class Browser(private val base: String) {
    private val cookies = CookieManager()
    private val http = HttpClient.newBuilder().cookieHandler(cookies).proxy(HttpClient.Builder.NO_PROXY).build()
    var sendCsrf = true

    init {
        get("/api/session")
    }

    fun cookie(name: String): String? = cookies.cookieStore.cookies.firstOrNull { it.name == name }?.value
    fun get(path: String) = send("GET", path, null)
    fun head(path: String) = send("HEAD", path, null)
    fun post(path: String, body: Any? = null) = send("POST", path, body)
    fun put(path: String, body: Any? = null) = send("PUT", path, body)
    fun delete(path: String) = send("DELETE", path, null)

    fun signIn(login: String, password: String) = post("/api/session", mapOf("username" to login, "password" to password))

    private fun send(method: String, path: String, body: Any?): Reply {
        val content = body?.let { HttpRequest.BodyPublishers.ofString(json.writeValueAsString(it)) } ?: HttpRequest.BodyPublishers.noBody()
        val request = HttpRequest.newBuilder(URI(base + path)).method(method, content).header("Content-Type", "application/json")
        if (sendCsrf) cookie("XSRF-TOKEN")?.let { request.header("X-XSRF-TOKEN", it) }
        val response = http.send(request.build(), HttpResponse.BodyHandlers.ofString())
        val isJson = response.headers().firstValue("Content-Type").orElse("").contains("json")
        return Reply(response.statusCode(), if (isJson && method != "HEAD") json.readTree(response.body()) else null, response.headers(), response.body())
    }

    private companion object {
        val json = JsonMapper()
    }
}

class Person(val id: String, val username: String, val password: String, val browser: Browser)

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Import(Database::class)
abstract class AppTest {
    @LocalServerPort
    private var port = 0

    @Autowired
    lateinit var db: JdbcClient

    protected lateinit var owner: Browser

    protected fun browser() = Browser("http://localhost:$port")

    @BeforeEach
    fun signInOwner() {
        db.sql("delete from sign_in_throttle").update()
        if (db.sql("select completed_at is null from setup_state").query(Boolean::class.java).single()) {
            setCode()
            check(browser().post("/api/setup", OWNER + ("code" to CODE)).status == 201)
        }
        owner = browser()
        check(owner.signIn("root", OWNER_PASSWORD).status == 200)
    }

    protected fun setCode() {
        db.sql("update setup_state set completed_at = null, code_hash = encode(sha256(:code::bytea), 'hex')").param("code", CODE).update()
    }

    /** Creates an account, gives it roles, and signs it in with a password of its own. */
    protected fun person(vararg roles: String): Person {
        val name = "person${counter.incrementAndGet()}"
        val created = owner.post("/api/users", mapOf("username" to name, "email" to "$name@example.test", "displayName" to "Person $name"))
        check(created.status == 201) { "create failed: ${created.body}" }
        val id = created.text("user.id")
        if (roles.isNotEmpty()) check(owner.put("/api/users/$id/roles", mapOf("roles" to roles.toList())).status == 200)
        val browser = browser()
        val password = "correct horse $id"
        val chosen = browser.post("/api/links/password", mapOf("token" to linkFor(id), "password" to password))
        check(chosen.status == 200) { "choosing a password failed: ${chosen.body}" }
        return Person(id, name, password, browser)
    }

    /** Has an administrator make a link to pass on by hand, and returns its token. */
    protected fun linkFor(userId: String): String =
        owner.post("/api/users/$userId/reset-password", mapOf("email" to false)).text("link.token")

    companion object {
        const val CODE = "test-setup-code"
        const val OWNER_PASSWORD = "a long first password"
        val OWNER = mapOf("username" to "root", "email" to "root@example.test", "displayName" to "First Owner", "password" to OWNER_PASSWORD)
        private val counter = AtomicInteger()
    }
}
