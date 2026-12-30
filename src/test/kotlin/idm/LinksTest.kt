package idm

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.testcontainers.postgresql.PostgreSQLContainer
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class LinksTest : AppTest() {
    @Autowired
    lateinit var postgres: PostgreSQLContainer

    private val address = Regex("https://id\\.example\\.test/link#([\\w-]{43})")

    @BeforeEach
    fun emptyMailbox() = mailbox.purgeEmailFromAllMailboxes()

    private fun invite(name: String): Reply =
        owner.post("/api/users", mapOf("username" to name, "email" to "$name@example.test", "displayName" to "Person $name"))

    private fun choose(token: String, password: String = "a freshly chosen one") =
        browser().post("/api/links/password", mapOf("token" to token, "password" to password))

    private fun check(token: String) = browser().post("/api/links/check", mapOf("token" to token))

    private fun mailTo(name: String): List<String> = mailbox.receivedMessages
        .filter { it.allRecipients.single().toString() == "$name@example.test" }.map { it.content as String }

    @Test
    fun `an invited person chooses a password with the emailed link`() {
        val invited = invite("zeynep")
        assertThat(invited.text("link.emailedTo")).isEqualTo("zeynep@example.test")
        assertThat(invited["link.token"].isNull).describedAs("the administrator does not see the link").isTrue()
        assertThat(invited["user.waiting"].asBoolean()).isTrue()
        assertThat(browser().signIn("zeynep", "").status).isEqualTo(422)

        val token = address.find(mailTo("zeynep").single())!!.groupValues[1]
        assertThat(check(token).text("username")).isEqualTo("zeynep")
        assertThat(check(token).text("purpose")).isEqualTo("INVITATION")
        val weak = choose(token, "short")
        assertThat(weak.status).isEqualTo(422)
        assertThat(weak["fields.password"].isMissingNode).isFalse()

        val newBrowser = browser()
        val chosen = newBrowser.post("/api/links/password", mapOf("token" to token, "password" to "a freshly chosen one"))
        assertThat(chosen.text("user.username")).isEqualTo("zeynep")
        assertThat(newBrowser.get("/api/session")["user"].isNull).describedAs("signed in").isFalse()
        assertThat(browser().signIn("zeynep", "a freshly chosen one").status).isEqualTo(200)
        assertThat(choose(token).status).describedAs("the link works once").isEqualTo(410)
        assertThat(db.sql("select count(*) from account_links where token_hash = :t").param("t", token).query(Int::class.java).single()).isZero()
    }

    @Test
    fun `a link cannot be used twice at the same moment`() {
        val person = person()
        val token = linkFor(person.id)
        val pool = Executors.newFixedThreadPool(8)
        val statuses = try {
            pool.invokeAll((1..8).map { i -> Callable { choose(token, "parallel password $i").status } }).map { it.get() }
        } finally {
            pool.shutdown()
        }
        assertThat(statuses.count { it == 200 }).isEqualTo(1)
        assertThat(statuses.count { it == 410 }).isEqualTo(7)
    }

    @Test
    fun `two links and an administrator at the same moment do not get in each other's way`() {
        val pool = Executors.newFixedThreadPool(3)
        try {
            repeat(5) {
                val person = person()
                val token = linkFor(person.id)
                // A reset replaces earlier links, so put a second one in place directly.
                db.sql("insert into account_links (token_hash, user_id, purpose, expires_at) values (encode(sha256('second'::bytea), 'hex'), :id::uuid, 'RESET', now() + interval '1 hour')")
                    .param("id", person.id).update()
                val replies = pool.invokeAll(
                    listOf(
                        Callable { choose(token, "first parallel secret").status },
                        Callable { choose("second", "second parallel secret").status },
                        Callable { owner.post("/api/users/${person.id}/disable").status },
                    ),
                ).map { it.get() }
                assertThat(replies.take(2)).allMatch { it == 200 || it == 410 }
                assertThat(replies.count { it == 200 }).isLessThanOrEqualTo(2)
                assertThat(replies[2]).isEqualTo(200)
            }
        } finally {
            pool.shutdown()
        }
    }

    @Test
    fun `a user administrator cannot keep a link into an account that becomes an administrator`() {
        val helper = person("USER_ADMIN").browser
        val id = helper.post("/api/users", mapOf("username" to "secondowner", "email" to "so@example.test", "displayName" to "Second")).text("user.id")
        val token = helper.post("/api/users/$id/reset-password", mapOf("email" to false)).text("link.token")
        owner.put("/api/users/$id/roles", mapOf("roles" to listOf("OWNER")))
        assertThat(choose(token).status).isEqualTo(410)
        assertThat(helper.post("/api/users/$id/reset-password").status).isEqualTo(403)
        owner.put("/api/users/$id/roles", mapOf("roles" to emptyList<String>()))
    }

    @Test
    fun `links stop working when they expire, are replaced, or the account changes`() {
        val person = person()
        val first = linkFor(person.id)
        val second = linkFor(person.id)
        assertThat(check(first).status).describedAs("replaced").isEqualTo(410)
        assertThat(check(second).status).isEqualTo(200)

        db.sql("update account_links set expires_at = now() - interval '1 second' where user_id = :id::uuid").param("id", person.id).update()
        assertThat(choose(second).status).describedAs("expired").isEqualTo(410)

        val third = linkFor(person.id)
        owner.put("/api/users/${person.id}", mapOf("username" to person.username, "email" to "moved-${person.username}@example.test", "displayName" to "Moved"))
        assertThat(choose(third).status).describedAs("email address changed").isEqualTo(410)

        val fourth = linkFor(person.id)
        owner.post("/api/users/${person.id}/disable")
        assertThat(choose(fourth).status).describedAs("disabled").isEqualTo(410)
        assertThat(owner.post("/api/users/${person.id}/reset-password").text("code")).isEqualTo("disabled")
        owner.post("/api/users/${person.id}/enable")
        assertThat(choose(fourth).status).describedAs("enabled again").isEqualTo(410)
        assertThat(choose("made-up").status).isEqualTo(410)
    }

    @Test
    fun `a reset takes the old password away at once`() {
        val person = person()
        val reset = owner.post("/api/users/${person.id}/reset-password")
        assertThat(reset.text("link.purpose")).isEqualTo("RESET")
        assertThat(person.browser.get("/api/session")["user"].isNull).isTrue()
        assertThat(browser().signIn(person.username, person.password).status).isEqualTo(401)
        assertThat(mailTo(person.username).last()).contains("within 24 hours")
    }

    @Test
    fun `a forgotten password is reset by email, and strangers learn nothing`() {
        val person = person()
        mailbox.purgeEmailFromAllMailboxes()
        val known = browser().post("/api/links/forgot", mapOf("login" to person.username))
        val unknown = browser().post("/api/links/forgot", mapOf("login" to "nobody-at-all"))
        assertThat(known.status).isEqualTo(202)
        assertThat(unknown.status).isEqualTo(202)
        assertThat(known.content).isEqualTo(unknown.content)

        assertThat(mailbox.waitForIncomingEmail(5000, 1)).isTrue()
        val mail = mailTo(person.username).single()
        assertThat(mail).contains("within an hour")
        assertThat(person.browser.get("/api/session")["user"].isNull).describedAs("asking changes nothing yet").isFalse()
        assertThat(choose(address.find(mail)!!.groupValues[1]).status).isEqualTo(200)
        assertThat(person.browser.get("/api/session")["user"].isNull).describedAs("old sessions end").isTrue()
        assertThat(browser().signIn(person.username, person.password).status).isEqualTo(401)
    }

    @Test
    fun `nobody can fill a mailbox or block sign-in with reset requests`() {
        val person = person()
        mailbox.purgeEmailFromAllMailboxes()
        val statuses = (1..7).map { browser().post("/api/links/forgot", mapOf("login" to person.username)).status }
        assertThat(statuses).containsExactly(202, 202, 202, 202, 202, 429, 429)
        val requests = { db.sql("select count(*) from audit_events where action = 'user.reset_requested' and target_id = :id::uuid").param("id", person.id).query(Int::class.java).single() }
        repeat(50) { if (requests() < 5) Thread.sleep(100) }
        assertThat(requests()).isEqualTo(5)
        assertThat(mailTo(person.username)).hasSize(3)
        assertThat(browser().signIn(person.username, person.password).status).isEqualTo(200)
    }

    @Test
    fun `the administrator gets the link when mail fails`() {
        mailbox.stop()
        try {
            val invited = invite("mailless")
            assertThat(invited.status).isEqualTo(201)
            assertThat(invited["link.mailFailed"].asBoolean()).isTrue()
            assertThat(choose(invited.text("link.token")).status).isEqualTo(200)
        } finally {
            mailbox.start()
        }
    }

    @Test
    fun `an owner who has not accepted the invitation does not count as an owner`() {
        val rootId = owner.get("/api/session").text("user.id")
        val invited = invite("futureowner").text("user.id")
        owner.put("/api/users/$invited/roles", mapOf("roles" to listOf("OWNER")))
        assertThat(owner.put("/api/users/$rootId/roles", mapOf("roles" to emptyList<String>())).text("code")).isEqualTo("last_owner")
        owner.put("/api/users/$invited/roles", mapOf("roles" to emptyList<String>()))
    }

    @Test
    fun `the recovery command helps the only owner back in`() {
        val env = mapOf("IDM_DB_URL" to postgres.jdbcUrl, "IDM_DB_USER" to postgres.username, "IDM_DB_PASSWORD" to postgres.password, "IDM_PUBLIC_URL" to "https://ID.example.test:443/")
        assertThat(recover(emptyList(), env).succeeded).isFalse()
        assertThat(recover(listOf("nobody"), env).message).contains("no account called nobody")

        assertThat(recover(listOf("root"), env + ("IDM_DB_PASSWORD" to "wrong")).message).contains("cannot be reached")

        val result = recover(listOf("root"), env)
        assertThat(result.succeeded).isTrue()
        assertThat(browser().signIn("root", OWNER_PASSWORD).status).describedAs("nothing changes until the link is used").isEqualTo(200)
        // Recovery also removes the second factor, so the owner has to add a new one.
        val back = browser()
        val chosen = back.post("/api/links/password", mapOf("token" to address.find(result.message)!!.groupValues[1], "password" to OWNER_PASSWORD))
        assertThat(chosen["user.mustAddSecondFactor"].asBoolean()).isTrue()
        assertThat(back.get("/api/me/security")["recoveryCodesLeft"].asInt()).isZero()
    }

    @Test
    fun `the public address is checked and tidied`() {
        assertThat(originOf("https://ID.Example.com:443/")).isEqualTo("https://id.example.com")
        assertThat(originOf("http://localhost:8080")).isEqualTo("http://localhost:8080")
        listOf("id.example.com", "ftp://id.example.com", "https://example.com/id", "").forEach {
            assertThatThrownBy { originOf(it) }.describedAs(it).isInstanceOf(IllegalArgumentException::class.java)
        }
    }
}
