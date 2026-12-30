package idm

import idm.auth.Totp
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class SecondFactorTest : AppTest() {

    private fun enter(browser: Browser, code: String) = browser.post("/api/session/code", mapOf("code" to code))

    private fun passwordStep(person: Person) = browser().also {
        val reply = it.signIn(person.username, person.password)
        assertThat(reply["user"].isNull).describedAs("the password alone does not sign in").isTrue()
    }

    private fun forgetProof(person: Person) {
        db.sql(
            """
            delete from spring_session_attributes where attribute_name = 'provedAt' and session_primary_id in
            (select primary_id from spring_session where principal_name = :id)
            """,
        ).param("id", person.id).update()
    }

    private fun addPasskey(browser: Browser, device: Authenticator, name: String = "Laptop"): Reply =
        browser.post("/api/me/passkeys", mapOf("name" to name, "credential" to device.register(browser.post("/api/me/passkeys/options").body!!)))

    private fun usePasskey(browser: Browser, device: Authenticator, path: String = "/api/session/passkey"): Reply =
        browser.post(path, mapOf("credential" to device.signIn(browser.post("/api/session/passkey/options").body!!)))

    @Test
    fun `codes match the examples of the standard`() {
        val secret = "12345678901234567890".toByteArray()
        mapOf(59L to "287082", 1111111109L to "081804", 1111111111L to "050471", 1234567890L to "005924", 20000000000L to "353130")
            .forEach { (time, code) -> assertThat(Totp.code(secret, time / 30)).isEqualTo(code) }
        assertThat(Totp.base32(secret)).isEqualTo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        val now = 1000L
        assertThat((now - 2..now + 2).map { Totp.match(secret, Totp.code(secret, it), now) }).containsExactly(null, now - 1, now, now + 1, null)
    }

    @Test
    fun `an administrator can do nothing until they have a second factor`() {
        val person = person()
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to listOf("OWNER")))
        assertThat(person.browser.get("/api/session")["user.mustAddSecondFactor"].asBoolean()).isTrue()
        listOf("/api/users", "/api/groups", "/api/audit").forEach {
            assertThat(person.browser.get(it).text("code")).describedAs(it).isEqualTo("second_factor_required")
        }
        assertThat(person.browser.put("/api/users/${person.id}/roles", mapOf("roles" to emptyList<String>())).status).isEqualTo(403)
        addApp(person.browser)
        assertThat(person.browser.get("/api/users").status).isEqualTo(200)

        assertThat(person.browser.delete("/api/me/app").text("code")).describedAs("needed for the role").isEqualTo("second_factor_needed")
        assertThat(person.browser.get("/api/me/security")["appAddedAt"].isNull).isFalse()
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to emptyList<String>()))
        assertThat(person.browser.delete("/api/me/app").status).isEqualTo(200)
        assertThat(person.browser.get("/api/me/security")["recoveryCodesLeft"].asInt()).isZero()
        assertThat(browser().signIn(person.username, person.password)["user"].isNull).isFalse()
    }

    @Test
    fun `signing in needs the password and then a new code`() {
        val person = person("AUDITOR")
        val browser = passwordStep(person)
        assertThat(browser.get("/api/session")["secondFactor.app"].asBoolean()).describedAs("survives a reload").isTrue()
        assertThat(browser.get("/api/users").status).isEqualTo(401)
        assertThat(browser.get("/api/me/security").status).isEqualTo(401)
        assertThat(enter(browser, "000000").status).isEqualTo(422)
        assertThat(enter(browser(), Totp.code(person.appSecret!!, Totp.step())).text("code")).describedAs("no password yet").isEqualTo("start_again")

        // The time may have moved on to the next code since then.
        val step = db.sql("select last_step from authenticator_apps where user_id = :id::uuid").param("id", person.id).query(Long::class.java).single()
        val code = Totp.code(person.appSecret, step)
        assertThat(enter(browser, code).status).describedAs("used when the app was added").isEqualTo(422)
        allowSameCodeAgain(person.username)
        assertThat(enter(browser, code).text("user.username")).isEqualTo(person.username)
        assertThat(browser.get("/api/users").status).isEqualTo(200)
        assertThat(enter(passwordStep(person), code).status).describedAs("a code works once").isEqualTo(422)
    }

    @Test
    fun `the first step expires, and ends when the account changes`() {
        val person = person("AUDITOR")
        val waiting = passwordStep(person)
        owner.post("/api/users/${person.id}/reset-password", mapOf("email" to false))
        assertThat(enterCode(waiting, person.username, person.appSecret!!).text("code")).isEqualTo("start_again")
    }

    @Test
    fun `codes cannot be guessed`() {
        val person = person("AUDITOR")
        val browser = passwordStep(person)
        assertThat((1..5).map { enter(browser, "00000$it").status }).containsOnly(422)
        assertThat(enterCode(browser, person.username, person.appSecret!!).status).isEqualTo(429)
        assertThat(enterCode(passwordStep(person), person.username, person.appSecret).status).describedAs("a new sign-in does not help").isEqualTo(429)
    }

    @Test
    fun `each recovery code works once`() {
        val person = person()
        val key = person.browser.post("/api/me/app/start")
        assertThat(key.text("uri")).startsWith("otpauth://totp/Identity%20Manager:${person.username}?secret=${key.text("key")}")
        assertThat(person.browser.post("/api/me/app", mapOf("code" to "000000"))["fields.code"].isMissingNode).isFalse()
        val elsewhere = browser().also { it.signIn(person.username, person.password) }
        val secret = addApp(person.browser)
        assertThat(elsewhere.get("/api/session")["user"].isNull).describedAs("other sessions end").isTrue()

        val codes = person.browser.post("/api/me/recovery-codes")["recoveryCodes"].toList().map { it.asString() }
        assertThat(codes).hasSize(10).allMatch { it.matches(Regex("[a-z2-9]{5}(-[a-z2-9]{5}){2}")) }
        assertThat(enter(passwordStep(person), " ${codes[0].uppercase()} ").status).isEqualTo(200)
        assertThat(enter(passwordStep(person), codes[0]).status).isEqualTo(422)
        assertThat(person.browser.get("/api/me/security")["recoveryCodesLeft"].asInt()).isEqualTo(9)

        val pool = Executors.newFixedThreadPool(4)
        val browsers = List(4) { passwordStep(person) }
        val statuses = try {
            pool.invokeAll(browsers.map { Callable { enter(it, codes[1]).status } }).map { it.get() }
        } finally {
            pool.shutdown()
        }
        assertThat(statuses.count { it == 200 }).isEqualTo(1)

        val stored = db.sql("select secret from authenticator_apps where user_id = :id::uuid").param("id", person.id).query(String::class.java).single()
        assertThat(stored).startsWith("v1:").doesNotContain(Totp.base32(secret))
        assertThat(db.sql("select count(*) from recovery_codes where code_hash like '%-%' or length(code_hash) <> 64").query(Int::class.java).single()).isZero()
    }

    @Test
    fun `changing second factors needs a recent proof`() {
        val person = person("AUDITOR")
        val device = Authenticator()
        assertThat(addPasskey(person.browser, device).status).isEqualTo(200)
        val attempts = listOf(
            { person.browser.post("/api/me/app/start") }, { person.browser.delete("/api/me/app") },
            { person.browser.post("/api/me/recovery-codes") }, { person.browser.post("/api/me/passkeys/options") },
        )
        forgetProof(person)
        attempts.forEach { assertThat(it().text("code")).isEqualTo("confirm_required") }
        assertThat(person.browser.post("/api/me/confirm/password", mapOf("password" to "wrong"))["fields.password"].isMissingNode).isFalse()
        assertThat(attempts[0]().status).isEqualTo(403)
        assertThat(person.browser.post("/api/me/confirm/password", mapOf("password" to person.password)).status).isEqualTo(204)
        assertThat(attempts[0]().status).isEqualTo(200)

        forgetProof(person)
        val foreign = Authenticator().also { addPasskey(person().browser, it) }
        assertThat(usePasskey(person.browser, foreign, "/api/me/confirm/passkey").text("code")).isEqualTo("other_account")
        assertThat(usePasskey(person.browser, device, "/api/me/confirm/passkey").status).isEqualTo(204)
        assertThat(attempts[1]().status).isEqualTo(200)
    }

    @Test
    fun `a sign-in question cannot be used to add a passkey`() {
        val person = person("AUDITOR")
        forgetProof(person)
        val device = Authenticator()
        val question = person.browser.post("/api/session/passkey/options").body!!
        val registration = JsonMapper().valueToTree<JsonNode>(mapOf("challenge" to question.get("challenge").asString(), "user" to mapOf("id" to "AAAA")))
        val reply = person.browser.post("/api/me/passkeys", mapOf("name" to "Thief", "credential" to device.register(registration)))
        assertThat(reply.text("code")).isEqualTo("start_again")
        assertThat(person.browser.get("/api/me/security")["passkeys"].size()).isZero()
    }

    @Test
    fun `a change under way cannot undo a reset by an administrator`() {
        val person = person()
        val newPassword = "a thief's new secret"
        repeat(10) { round ->
            val browser = browser()
            val current = "current secret $round"
            browser.post("/api/links/password", mapOf("token" to linkFor(person.id), "password" to current))
            val pool = Executors.newFixedThreadPool(2)
            try {
                val change = pool.submit(Callable { browser.post("/api/me/password", mapOf("currentPassword" to current, "newPassword" to newPassword)).status })
                Thread.sleep(8L * round)
                val token = linkFor(person.id)
                assertThat(change.get()).isIn(200, 401, 422)
                assertThat(browser().signIn(person.username, newPassword).status).describedAs("round $round").isIn(401, 429)
                assertThat(browser.get("/api/session")["user"].isNull).describedAs("round $round").isTrue()
                assertThat(browser().post("/api/links/check", mapOf("token" to token)).status).describedAs("round $round").isEqualTo(200)
            } finally {
                pool.shutdown()
            }
            db.sql("delete from sign_in_throttle").update()
        }
    }

    @Test
    fun `new recovery codes end other sessions, and a lost key is explained`() {
        val person = person("AUDITOR")
        val elsewhere = passwordStep(person).also { enterCode(it, person.username, person.appSecret!!) }
        assertThat(elsewhere.get("/api/users").status).isEqualTo(200)
        val codes = person.browser.post("/api/me/recovery-codes")["recoveryCodes"].toList().map { it.asString() }
        assertThat(elsewhere.get("/api/users").status).isEqualTo(401)
        assertThat(person.browser.get("/api/users").status).isEqualTo(200)

        db.sql("update authenticator_apps set secret = (select secret from authenticator_apps where user_id <> :id::uuid limit 1) where user_id = :id::uuid").param("id", person.id).update()
        val browser = passwordStep(person)
        assertThat(enter(browser, "123456").text("code")).isEqualTo("app_key_lost")
        assertThat(enter(browser, codes[0]).status).isEqualTo(200)
    }

    @Test
    fun `a passkey signs in without a password`() {
        val person = person()
        val device = Authenticator()
        val added = addPasskey(person.browser, device)
        assertThat(added["recoveryCodes"].size()).isEqualTo(10)
        assertThat(addPasskey(person.browser, Authenticator(), "Phone")["recoveryCodes"].isNull).describedAs("only with the first one").isTrue()
        assertThat(addPasskey(person.browser, device).status).describedAs("the same one again").isEqualTo(409)

        val browser = browser()
        assertThat(usePasskey(browser, device).text("user.username")).isEqualTo(person.username)
        assertThat(browser.get("/api/session")["user"].isNull).isFalse()
        val passkeys = browser.get("/api/me/security")["passkeys"]
        assertThat(passkeys.toList().map { it.get("name").asString() }).containsExactly("Laptop", "Phone")
        assertThat(passkeys.get(0).get("lastUsedAt").isNull).isFalse()

        // It also serves as the second step after the password.
        val second = passwordStep(person)
        assertThat(second.get("/api/session")["secondFactor.passkey"].asBoolean()).isTrue()
        assertThat(usePasskey(second, device)["user"].isNull).isFalse()

        assertThat(browser.delete("/api/me/passkeys/${passkeys.get(0).get("id").asString()}").status).isEqualTo(200)
        assertThat(usePasskey(browser(), device).status).isEqualTo(401)
        owner.post("/api/users/${person.id}/disable")
    }

    @Test
    fun `passkey answers that break the rules are refused`() {
        val person = person()
        val device = Authenticator()
        addPasskey(person.browser, device)
        val signInWith = { change: Authenticator.() -> Unit, undo: Authenticator.() -> Unit ->
            device.change()
            usePasskey(browser(), device).status.also { device.undo() }
        }
        assertThat(signInWith({ origin = "https://evil.example.test" }, { origin = "https://id.example.test" })).describedAs("another website").isEqualTo(401)
        assertThat(signInWith({ serverName = "example.test" }, { serverName = "id.example.test" })).describedAs("another name").isEqualTo(401)
        assertThat(signInWith({ verifiesPerson = false }, { verifiesPerson = true })).describedAs("no fingerprint or PIN").isEqualTo(401)
        assertThat(signInWith({}, {})).isEqualTo(200)
        assertThat(signInWith({ count = 0 }, { count = 100 })).describedAs("a copied device").isEqualTo(401)

        val browser = browser()
        val answer = mapOf("credential" to device.signIn(browser.post("/api/session/passkey/options").body!!))
        assertThat(browser().post("/api/session/passkey", answer).text("code")).describedAs("another browser").isEqualTo("start_again")
        assertThat(browser.post("/api/session/passkey", answer).status).isEqualTo(200)
        assertThat(browser.post("/api/session/passkey", answer).text("code")).describedAs("the same answer again").isEqualTo("start_again")
        assertThat(browser().let { it.post("/api/session/passkey/options"); it.post("/api/session/passkey", mapOf("credential" to mapOf("id" to "x"))) }.status).isEqualTo(401)

        val careless = Authenticator(verifiesPerson = false)
        assertThat(addPasskey(person.browser, careless).text("code")).isEqualTo("passkey_failed")
    }

    @Test
    fun `an invited person can choose a passkey instead of a password`() {
        val name = "passkeyonly"
        val id = owner.post("/api/users", mapOf("username" to name, "email" to "$name@example.test", "displayName" to name)).text("user.id")
        val token = linkFor(id)
        val browser = browser()
        val device = Authenticator()
        assertThat(browser.post("/api/links/check", mapOf("token" to token))["canUsePasskey"].asBoolean()).isTrue()
        val options = browser.post("/api/links/passkey/options", mapOf("token" to token)).body!!
        val chosen = browser.post("/api/links/passkey", mapOf("token" to token, "name" to "Laptop", "credential" to device.register(options)))
        assertThat(chosen["recoveryCodes"].size()).isEqualTo(10)
        assertThat(browser.post("/api/links/check", mapOf("token" to token)).status).isEqualTo(410)
        assertThat(usePasskey(browser(), device).text("user.username")).isEqualTo(name)
        assertThat(owner.get("/api/users/$id")["waiting"].asBoolean()).isFalse()

        val passkey = browser.get("/api/me/security")["passkeys.0.id"].asString()
        assertThat(browser.delete("/api/me/passkeys/$passkey").text("code")).describedAs("the only way in").isEqualTo("password_needed")
        assertThat(browser.post("/api/me/password", mapOf("newPassword" to "now also a password")).status).isEqualTo(200)
        assertThat(browser.delete("/api/me/passkeys/$passkey").status).isEqualTo(200)
    }

    @Test
    fun `a password link does not get around the second factor`() {
        val person = person("AUDITOR")
        val token = linkFor(person.id)
        val browser = browser()
        assertThat(browser.post("/api/links/check", mapOf("token" to token))["canUsePasskey"].asBoolean()).isFalse()
        assertThat(browser.post("/api/links/passkey/options", mapOf("token" to token)).text("code")).isEqualTo("second_factor_kept")
        val chosen = browser.post("/api/links/password", mapOf("token" to token, "password" to "a password from a link"))
        assertThat(chosen["user"].isNull).isTrue()
        assertThat(chosen["secondFactor.app"].asBoolean()).isTrue()
        assertThat(browser.get("/api/users").status).isEqualTo(401)
        assertThat(enterCode(browser, person.username, person.appSecret!!).status).isEqualTo(200)
    }

    @Test
    fun `an administrator can remove a lost second factor`() {
        val person = person("AUDITOR")
        val helper = person("USER_ADMIN")
        assertThat(owner.get("/api/users/${person.id}")["hasSecondFactor"].asBoolean()).isTrue()
        assertThat(helper.browser.post("/api/users/${person.id}/remove-second-factor").status).describedAs("only owners touch administrators").isEqualTo(403)
        assertThat(owner.post("/api/users/${person.id}/remove-second-factor")["hasSecondFactor"].asBoolean()).isFalse()
        assertThat(person.browser.get("/api/session")["user"].isNull).isTrue()
        val again = browser().signIn(person.username, person.password)
        assertThat(again["user.mustAddSecondFactor"].asBoolean()).isTrue()
        val rootId = owner.get("/api/session").text("user.id")
        assertThat(owner.post("/api/users/$rootId/remove-second-factor").text("code")).isEqualTo("own_account")
    }
}
