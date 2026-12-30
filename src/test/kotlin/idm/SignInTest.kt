package idm

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class SignInTest : AppTest() {

    @Test
    fun `setup needs the code from the log and works once`() {
        assertThat(browser().post("/api/setup", OWNER + ("code" to CODE)).text("code")).isEqualTo("setup_done")

        setCode()
        try {
            assertThat(browser().get("/api/setup")["required"].asBoolean()).isTrue()
            val wrong = browser().post("/api/setup", OWNER + mapOf("code" to "guess", "username" to "intruder", "email" to "i@example.test"))
            assertThat(wrong.status).isEqualTo(422)
            assertThat(wrong["fields.code"].isMissingNode).isFalse()
            val weak = browser().post("/api/setup", OWNER + mapOf("code" to CODE, "password" to "short", "username" to "x"))
            assertThat(weak["fields"].propertyNames()).contains("password", "username")
        } finally {
            db.sql("update setup_state set completed_at = now(), code_hash = null").update()
        }
        assertThat(db.sql("select count(*) from users where username = 'intruder'").query(Int::class.java).single()).isZero()
    }

    @Test
    fun `wrong password, unknown user and disabled user look the same`() {
        val person = person()
        owner.post("/api/users/${person.id}/disable")
        val replies = listOf(
            browser().signIn("root", "not the password"),
            browser().signIn("nobody-here", "not the password"),
            browser().signIn(person.username, person.password),
        )
        assertThat(replies.map { it.status }).containsOnly(401)
        assertThat(replies.map { it.body.toString() }.toSet()).hasSize(1)
    }

    @Test
    fun `people can sign in with either name in any letter case`() {
        assertThat(browser().signIn("ROOT", OWNER_PASSWORD).status).isEqualTo(200)
        assertThat(browser().signIn(" Root@Example.test ", OWNER_PASSWORD).status).isEqualTo(200)
    }

    @Test
    fun `repeated failures block the account from that address only for that account`() {
        val target = person()
        val other = person()
        repeat(5) { assertThat(browser().signIn(target.username, "wrong password $it").status).isEqualTo(401) }
        val blocked = browser().signIn(target.username, target.password)
        assertThat(blocked.status).isEqualTo(429)
        assertThat(blocked.headers.firstValue("Retry-After").get().toInt()).isBetween(1, 30)
        assertThat(browser().signIn(other.username, other.password).status).isEqualTo(200)
        // The person already signed in keeps working.
        assertThat(target.browser.get("/api/session")["user"].isNull).isFalse()
    }

    @Test
    fun `parallel guesses cannot get past the limit`() {
        val target = person()
        val browsers = (1..20).map { browser() }
        val pool = Executors.newFixedThreadPool(20)
        val statuses = try {
            pool.invokeAll(browsers.mapIndexed { i, b -> Callable { b.signIn(target.username, "parallel guess $i").status } }).map { it.get() }
        } finally {
            pool.shutdown()
        }
        assertThat(statuses.count { it == 401 }).isEqualTo(5)
        assertThat(statuses.count { it == 429 }).isEqualTo(15)
    }

    @Test
    fun `a right password clears earlier failures`() {
        val person = person()
        repeat(3) {
            repeat(4) { assertThat(browser().signIn(person.username, "wrong password").status).isEqualTo(401) }
            assertThat(browser().signIn(person.username, person.password).status).isEqualTo(200)
        }
    }

    @Test
    fun `a temporary password only allows choosing a new one`() {
        // Version 0.1 handed these out, so an upgraded installation may still have some.
        val created = owner.post("/api/users", mapOf("username" to "newcomer", "email" to "newcomer@example.test", "displayName" to "New Comer"))
        owner.put("/api/users/${created.text("user.id")}/roles", mapOf("roles" to listOf("OWNER")))
        val temporary = "abcde-fghjk-mnpqr"
        db.sql("update users set password_hash = :hash, must_change_password = true where username = 'newcomer'")
            .param("hash", idm.auth.PasswordHasher().hash(temporary)).update()
        val browser = browser()
        assertThat(browser.signIn("newcomer", temporary)["user.mustChangePassword"].asBoolean()).isTrue()
        assertThat(browser.get("/api/users").text("code")).isEqualTo("password_change_required")
        assertThat(browser.post("/api/me/password", mapOf("currentPassword" to temporary, "newPassword" to "newcomer is here")).status).isEqualTo(422)
        assertThat(browser.post("/api/me/password", mapOf("currentPassword" to temporary, "newPassword" to "my very own secret")).status).isEqualTo(200)
        assertThat(browser.get("/api/users").text("code")).isEqualTo("second_factor_required")
        addApp(browser)
        assertThat(browser.get("/api/users").status).isEqualTo(200)
        owner.put("/api/users/${created.text("user.id")}/roles", mapOf("roles" to emptyList<String>()))
    }

    @Test
    fun `changing the password ends other sessions but not this one`() {
        val person = person()
        val elsewhere = browser().also { it.signIn(person.username, person.password) }
        assertThat(person.browser.post("/api/me/password", mapOf("currentPassword" to "nope", "newPassword" to "another good secret"))["fields.currentPassword"].isMissingNode).isFalse()
        assertThat(person.browser.post("/api/me/password", mapOf("currentPassword" to person.password, "newPassword" to "another good secret")).status).isEqualTo(200)
        assertThat(person.browser.get("/api/session")["user"].isNull).isFalse()
        assertThat(elsewhere.get("/api/session")["user"].isNull).isTrue()
    }

    @Test
    fun `people see their own sessions and can end them`() {
        val person = person()
        val second = browser().also { it.signIn(person.username, person.password) }
        val third = browser().also { it.signIn(person.username, person.password) }

        val list = person.browser.get("/api/me/sessions")
        assertThat(list.body!!.toList().map { it.get("current").asBoolean() }).containsExactly(true, false, false)
        assertThat(list.text("0.ip")).isEqualTo("127.0.0.1")
        assertThat(list.text("0.userAgent")).contains("Java")
        listOf(person.browser, second, third).forEach { assertThat(list.content).doesNotContain(sessionId(it)) }

        val secondsOwn = second.get("/api/me/sessions").text("0.id")
        assertThat(owner.delete("/api/me/sessions/$secondsOwn").status).describedAs("someone else's session").isEqualTo(404)
        assertThat(person.browser.delete("/api/me/sessions/$secondsOwn").status).isEqualTo(204)
        assertThat(second.get("/api/session")["user"].isNull).isTrue()
        assertThat(third.get("/api/session")["user"].isNull).isFalse()

        assertThat(person.browser.delete("/api/me/sessions").status).isEqualTo(204)
        assertThat(third.get("/api/session")["user"].isNull).isTrue()
        assertThat(person.browser.get("/api/me/sessions").body!!.size()).isEqualTo(1)
        assertThat(browser().get("/api/me/sessions").status).isEqualTo(401)
    }

    @Test
    fun `the session gets a new id at sign-in and dies at sign-out`() {
        val person = person()
        val browser = browser()
        browser.signIn(person.username, person.password)
        val first = browser.cookie("IDM_SESSION")
        browser.signIn(person.username, person.password)
        assertThat(browser.cookie("IDM_SESSION")).isNotNull().isNotEqualTo(first)
        assertThat(browser.delete("/api/session").status).isEqualTo(204)
        assertThat(browser.get("/api/session")["user"].isNull).isTrue()
        assertThat(browser.get("/api/users").status).isEqualTo(401)
    }

    @Test
    fun `sessions end after an hour without use and after twelve hours in any case`() {
        val hour = 3_600_000L
        val shift = { person: Person, column: String, hours: Long ->
            db.sql("""update spring_session set $column = $column - :ms where primary_id in
                (select session_primary_id from spring_session_attributes) and session_id = :id""")
                .param("ms", hours * hour).param("id", sessionId(person.browser)).update()
        }
        val busy = person()
        assertThat(shift(busy, "creation_time", 11)).isEqualTo(1)
        assertThat(busy.browser.get("/api/session")["user"].isNull).isFalse()
        shift(busy, "creation_time", 2)
        assertThat(busy.browser.get("/api/session")["user"].isNull).isTrue()

        val idle = person()
        shift(idle, "last_access_time", 2)
        shift(idle, "expiry_time", 2)
        assertThat(idle.browser.get("/api/session")["user"].isNull).isTrue()
    }

    private fun sessionId(browser: Browser) = String(java.util.Base64.getDecoder().decode(browser.cookie("IDM_SESSION")))

    @Test
    fun `requests from other sites are refused`() {
        owner.sendCsrf = false
        val reply = owner.post("/api/users", mapOf("username" to "forged", "email" to "f@example.test", "displayName" to "Forged"))
        assertThat(reply.status).isEqualTo(403)
        assertThat(reply.text("code")).isEqualTo("request_refused")
    }

    @Test
    fun `each page allows only its own styles`() {
        val nonces = listOf("/", "/", "/users/some-page", "/index.html").map { path ->
            val page = browser().get(path)
            val nonce = Regex("nonce=\"([^\"]+)\"").find(page.content)!!.groupValues[1]
            assertThat(page.headers.firstValue("Content-Security-Policy").get())
                .contains("style-src 'self' 'nonce-$nonce'").doesNotContain("unsafe")
            assertThat(page.headers.firstValue("Cache-Control").get()).contains("no-store")
            nonce
        }
        assertThat(nonces.toSet()).hasSize(4)
        assertThat(nonces).allMatch { it.length == 24 }
        assertThat(browser().get("/api/session").headers.firstValue("Content-Security-Policy").get()).doesNotContain("nonce")
    }

    @Test
    fun `only the health check and the web interface are public`() {
        val visitor = browser()
        assertThat(visitor.get("/actuator/health").text("status")).isEqualTo("UP")
        assertThat(visitor.get("/actuator/env").status).isIn(401, 403, 404)
        assertThat(visitor.get("/users/some-page").status).isEqualTo(200)
        assertThat(visitor.get("/api/no-such-thing").status).isEqualTo(401)
        assertThat(owner.get("/api/no-such-thing").status).isEqualTo(404)
        assertThat(visitor.head("/").status).isEqualTo(200)
        assertThat(visitor.head("/api/users").status).isEqualTo(401)
        listOf("/api/users", "/api/groups", "/api/audit").forEach { assertThat(visitor.get(it).status).describedAs(it).isEqualTo(401) }
        assertThat(visitor.get("/").headers.firstValue("Content-Security-Policy").get()).contains("frame-ancestors 'none'")
    }
}
