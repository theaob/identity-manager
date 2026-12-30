package idm

import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.SignedJWT
import idm.apps.SigningKeys
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import tools.jackson.databind.JsonNode
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

class ApplicationsTest : AppTest() {
    @Autowired
    lateinit var keys: SigningKeys

    private class App(val id: String, val clientId: String, val secret: String?)

    private fun app(kind: String = "WEB", groups: List<String> = emptyList(), everyone: Boolean = false, pkce: Boolean = true, redirect: String = CALLBACK): App {
        val created = owner.post(
            "/api/applications",
            mapOf(
                "kind" to kind, "groupIds" to groups,
                "settings" to mapOf(
                    "name" to "App ${counter.incrementAndGet()}", "homeUrl" to "https://app.example.test/", "redirectUris" to listOf(redirect),
                    "signOutUris" to listOf(SIGNED_OUT), "forEveryone" to everyone, "requirePkce" to pkce,
                ),
            ),
        )
        assertThat(created.status).describedAs("${created.body}").isEqualTo(201)
        return App(created.text("application.id"), created.text("application.clientId"), created["secret"].asString(null))
    }

    private fun group(vararg members: Person): String {
        val id = owner.post("/api/groups", mapOf("name" to "Group ${counter.incrementAndGet()}")).text("id")
        members.forEach { owner.put("/api/groups/$id/users/${it.id}") }
        return id
    }

    private fun encode(values: Map<String, String?>) = values.filterValues { it != null }.map { (k, v) -> "$k=${URLEncoder.encode(v, Charsets.UTF_8)}" }.joinToString("&")

    private fun authorizeUrl(app: App, vararg more: Pair<String, String?>) = "/oauth2/authorize?" + encode(
        mapOf(
            "response_type" to "code", "client_id" to app.clientId, "redirect_uri" to CALLBACK, "scope" to "openid profile email groups", "state" to "st&te",
            "nonce" to "n1", "code_challenge" to CHALLENGE, "code_challenge_method" to "S256",
        ) + more,
    )

    /** Where the server sends the browser, and the values it adds. */
    private fun Reply.location(): String = headers.firstValue("Location").orElse("")
    private fun Reply.query(name: String): String? =
        URI(location()).rawQuery.orEmpty().split('&').firstOrNull { it.startsWith("$name=") }?.substringAfter('=')?.let { URLDecoder.decode(it, Charsets.UTF_8) }

    private fun Browser.open(app: App, vararg more: Pair<String, String?>) = get(authorizeUrl(app, *more))

    private fun code(browser: Browser, app: App, vararg more: Pair<String, String?>): String {
        val reply = browser.open(app, *more)
        assertThat(reply.location()).startsWith("$CALLBACK?")
        assertThat(reply.query("state")).isEqualTo("st&te")
        return reply.query("code") ?: error("no code: ${reply.location()}")
    }

    private fun tokens(app: App, vararg form: Pair<String, String?>, secret: String? = app.secret, path: String = "/oauth2/token"): Reply =
        browser().form(path, encode(form.toMap() + if (secret == null) mapOf("client_id" to app.clientId) else emptyMap()), secret?.let { basic(app.clientId, it) })

    private fun exchange(app: App, code: String, verifier: String? = VERIFIER) =
        tokens(app, "grant_type" to "authorization_code", "code" to code, "redirect_uri" to CALLBACK, "code_verifier" to verifier)

    private fun refresh(app: App, token: String) = tokens(app, "grant_type" to "refresh_token", "refresh_token" to token)

    private fun basic(user: String, password: String) = "Basic " + Base64.getEncoder().encodeToString("$user:$password".toByteArray())

    private fun userInfo(token: String) = browser().get("/userinfo", mapOf("Authorization" to "Bearer $token"))

    private fun claims(jwt: String): JsonNode {
        val token = SignedJWT.parse(jwt)
        val key = JWKSet.parse(browser().get("/oauth2/jwks").content).getKeyByKeyId(token.header.keyID)
        assertThat(token.verify(RSASSAVerifier(key.toRSAKey()))).isTrue()
        return json.readTree(token.payload.toString())
    }

    @Test
    fun `someone signs in to an application, stays signed in, and signs out`() {
        val person = person()
        val group = group(person)
        val app = app(groups = listOf(group))
        val got = exchange(app, code(person.browser, app))
        assertThat(got.status).describedAs(got.content).isEqualTo(200)

        val id = claims(got.text("id_token"))
        assertThat(id["iss"].asString()).isEqualTo("https://id.example.test")
        assertThat(id["sub"].asString()).isEqualTo(person.id)
        assertThat(id["aud"].asString()).isEqualTo(app.clientId)
        assertThat(id["nonce"].asString()).isEqualTo("n1")
        assertThat(id["preferred_username"].asString()).isEqualTo(person.username)
        assertThat(id["email"].asString()).isEqualTo("${person.username}@example.test")
        assertThat(id["groups"].toList()).hasSize(1)
        assertThat(id["auth_time"].asLong()).isBetween(Instant.now().epochSecond - 60, Instant.now().epochSecond)

        val info = userInfo(got.text("access_token"))
        assertThat(info.text("sub")).isEqualTo(person.id)
        assertThat(info.text("name")).isEqualTo("Person ${person.username}")
        assertThat(claims(got.text("access_token"))["groups"].toList()).hasSize(1)

        val again = refresh(app, got.text("refresh_token"))
        assertThat(again.status).describedAs(again.content).isEqualTo(200)
        assertThat(claims(again.text("id_token"))["auth_time"]).isEqualTo(id["auth_time"])
        assertThat(userInfo(again.text("access_token")).status).isEqualTo(200)
        assertThat(refresh(app, again.text("refresh_token")).status).isEqualTo(200)

        // Applications often keep the first ID token for this.
        val out = person.browser.get("/connect/logout?" + encode(mapOf("id_token_hint" to got.text("id_token"), "post_logout_redirect_uri" to SIGNED_OUT, "state" to "x")))
        assertThat(out.location()).isEqualTo("$SIGNED_OUT?state=x")
        assertThat(person.browser.get("/api/session")["user"].isNull).isTrue()
        assertThat(owner.get("/api/audit?action=application.").body.toString()).contains("application.sign_in", person.username)
    }

    @Test
    fun `only the assigned groups may open an application, and it sees no others`() {
        val inside = person()
        val outside = person()
        val parent = group()
        val child = group(inside)
        owner.put("/api/groups/$parent/groups/$child")
        val unrelated = group(inside)
        val app = app(groups = listOf(parent))

        val groups = claims(exchange(app, code(inside.browser, app)).text("id_token"))["groups"].toList().map { it.asString() }
        assertThat(groups).containsExactly(owner.get("/api/groups/$parent").text("group.name"))
        assertThat(inside.browser.get("/api/me/applications").body.toString()).contains(app.id)

        val refused = outside.browser.open(app)
        assertThat(refused.location()).isEqualTo("/cannot-open?app=${app.clientId}&reason=no_access")
        assertThat(outside.browser.open(app, "prompt" to "none").query("error")).isEqualTo("access_denied")
        assertThat(outside.browser.get("/api/me/applications").body.toString()).doesNotContain(app.id)
        assertThat(owner.get("/api/audit?target=${app.id}").body.toString()).contains("no_access")

        val open = app(everyone = true)
        assertThat(code(outside.browser, open)).isNotEmpty()
        assertThat(owner.get("/api/groups/$parent")["applications"].toList().map { it["id"].asString() }).containsExactly(app.id)
        assertThat(unrelated).isNotIn(groups)
    }

    @Test
    fun `access ends when the group, the account or the application goes away`() {
        fun signedIn(): Triple<Person, App, Reply> {
            val person = person()
            val group = group(person)
            val app = app(groups = listOf(group))
            return Triple(person, app, exchange(app, code(person.browser, app)))
        }
        fun assertEnded(app: App, got: Reply) {
            assertThat(refresh(app, got.text("refresh_token")).status).isBetween(400, 401)
            assertThat(userInfo(got.text("access_token")).status).isEqualTo(401)
        }
        signedIn().let { (person, app, got) ->
            owner.delete("/api/applications/${app.id}/groups/${owner.get("/api/applications/${app.id}").text("groups.0.id")}")
            assertEnded(app, got)
            assertThat(person.browser.get("/api/session")["user"].isNull).isFalse()
        }
        signedIn().let { (person, app, got) ->
            owner.post("/api/users/${person.id}/disable")
            assertEnded(app, got)
            owner.post("/api/users/${person.id}/enable")
            assertEnded(app, got)
        }
        signedIn().let { (person, app, got) ->
            val waiting = code(person.browser, app)
            linkFor(person.id)
            assertEnded(app, got)
            assertThat(exchange(app, waiting).text("error")).isEqualTo("invalid_grant")
        }
        signedIn().let { (_, app, got) ->
            assertThat(owner.delete("/api/applications/${app.id}").status).isEqualTo(204)
            assertEnded(app, got)
            assertThat(db.sql("select count(*) from oauth2_authorization where registered_client_id = :id").param("id", app.id).query(Int::class.java).single()).isZero()
        }
    }

    @Test
    fun `people sign in on our page first and then return to the application`() {
        val person = person()
        val app = app(everyone = true)
        val stranger = browser()
        val asked = stranger.open(app)
        assertThat(asked.location()).startsWith("/sign-in?next=")
        val next = asked.query("next")!!
        assertThat(next).startsWith("/oauth2/authorize?")
        assertThat(stranger.open(app, "prompt" to "none").query("error")).isEqualTo("login_required")

        stranger.signIn(person.username, person.password)
        assertThat(stranger.get(next).location()).startsWith("$CALLBACK?code=")
        assertThat(stranger.get("/api/session/application?clientId=${app.clientId}").text("name")).startsWith("App ")
    }

    @Test
    fun `an application can ask for a new sign-in`() {
        val person = person()
        val app = app(everyone = true)
        for (demand in listOf("prompt" to "login", "max_age" to "0")) {
            db.sql("select pg_sleep(1.1)").query { _, _ -> 1 }.list()
            val asked = person.browser.open(app, demand)
            assertThat(asked.location()).startsWith("/sign-in?again=1&next=")
            val next = asked.query("next")!!
            assertThat(next).doesNotContain(demand.first + "=").contains("state=st%26te")
            assertThat(person.browser.open(app, "prompt" to "none", "max_age" to "0").query("error")).isEqualTo("login_required")
            person.browser.signIn(person.username, person.password)
            val at = claims(exchange(app, URI(person.browser.get(next).location()).rawQuery.substringAfter("code=").substringBefore('&')).text("id_token"))["auth_time"].asLong()
            assertThat(at).isGreaterThanOrEqualTo(Instant.now().epochSecond - 3)
        }
        assertThat(code(person.browser, app, "max_age" to "1000")).isNotEmpty()
    }

    @Test
    fun `an administrator without a second factor cannot open applications`() {
        val person = person()
        val app = app(everyone = true)
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to listOf("AUDITOR")))
        assertThat(person.browser.open(app).location()).startsWith("/sign-in?next=")
    }

    @Test
    fun `wrong requests are refused`() {
        val person = person()
        val app = app(everyone = true)
        assertThat(person.browser.open(app, "redirect_uri" to "https://evil.example.test/").location()).isEqualTo("/cannot-open?app=${app.clientId}&reason=redirect_uri")
        assertThat(person.browser.open(app, "redirect_uri" to "$CALLBACK/more").location()).startsWith("/cannot-open?")
        assertThat(person.browser.open(App("", "nobody", null)).location()).isEqualTo("/cannot-open?app=nobody&reason=client_id")
        assertThat(person.browser.open(app, "code_challenge" to null).query("error")).isEqualTo("invalid_request")
        assertThat(person.browser.open(app, "scope" to "openid admin").query("error")).isEqualTo("invalid_scope")
        assertThat(person.browser.open(app, "response_type" to "token").location()).startsWith("/cannot-open?")

        assertThat(person.browser.open(app, "request" to "eyJhbGciOiJub25lIn0.e30.").query("error")).isEqualTo("request_not_supported")
        assertThat(person.browser.open(app, "request_uri" to "https://app.example.test/request").status).isEqualTo(302)

        val code = code(person.browser, app)
        assertThat(exchange(app, code, verifier = "x".repeat(43)).status).isEqualTo(400)
        assertThat(exchange(App(app.id, app.clientId, "wrong"), code).status).isEqualTo(401)
        assertThat(exchange(app(everyone = true), code(person.browser, app)).text("error")).isEqualTo("invalid_grant")
        val used = code(person.browser, app)
        val got = exchange(app, used)
        assertThat(exchange(app, used).text("error")).isEqualTo("invalid_grant")
        // A code that is used twice was stolen, so everything it led to ends.
        assertThat(refresh(app, got.text("refresh_token")).status).isEqualTo(400)

        val old = app(everyone = true, pkce = false)
        assertThat(exchange(old, code(person.browser, old, "code_challenge" to null, "code_challenge_method" to null), verifier = null).status).isEqualTo(200)
    }

    @Test
    fun `tokens are stored as hashes, and a stored hash is worth nothing`() {
        val person = person()
        val app = app(everyone = true)
        val got = exchange(app, code(person.browser, app))
        val stored = db.sql("select * from oauth2_authorization where registered_client_id = :id").param("id", app.id).query().singleRow()
        for (name in listOf("access_token", "refresh_token", "id_token")) assertThat(stored.values.map { "$it" }).noneMatch { got.text(name) in it }
        assertThat(refresh(app, stored["refresh_token_value"].toString()).status).isEqualTo(400)
        assertThat(owner.get("/api/applications/${app.id}").content).doesNotContain(app.secret, "secretHash")
    }

    @Test
    fun `an application in the browser has no secret and gets no refresh token`() {
        val person = person()
        val app = app("BROWSER", everyone = true)
        assertThat(app.secret).isNull()
        val got = exchange(app, code(person.browser, app))
        assertThat(got.status).describedAs(got.content).isEqualTo(200)
        assertThat(got.body!!.has("refresh_token")).isFalse()

        val allowed = browser().get("/userinfo", mapOf("Authorization" to "Bearer ${got.text("access_token")}", "Origin" to "https://app.example.test"))
        assertThat(allowed.headers.firstValue("Access-Control-Allow-Origin")).hasValue("https://app.example.test")
        assertThat(browser().get("/userinfo", mapOf("Origin" to "https://evil.example.test")).headers.firstValue("Access-Control-Allow-Origin")).isEmpty()
        assertThat(browser().get("/.well-known/openid-configuration", mapOf("Origin" to "https://any.example.test")).headers.firstValue("Access-Control-Allow-Origin")).hasValue("*")
    }

    @Test
    fun `a service signs in as itself`() {
        val app = app("SERVICE")
        val got = tokens(app, "grant_type" to "client_credentials")
        assertThat(got.status).describedAs(got.content).isEqualTo(200)
        assertThat(claims(got.text("access_token"))["sub"].asString()).isEqualTo(app.clientId)
        assertThat(userInfo(got.text("access_token")).status).isIn(401, 403)
        assertThat(tokens(app, "token" to got.text("access_token"), path = "/oauth2/introspect")["active"].asBoolean()).isTrue()
        assertThat(tokens(app(everyone = true), "grant_type" to "client_credentials").status).isEqualTo(400)
        assertThat(person().browser.open(app).location()).startsWith("/cannot-open?")
        assertThat(browser().get("/api/users", mapOf("Authorization" to "Bearer ${got.text("access_token")}")).status).isEqualTo(401)
    }

    @Test
    fun `sign-out needs a hint for the same person and a known address`() {
        val person = person()
        val app = app(everyone = true)
        val token = exchange(app, code(person.browser, app)).text("id_token")
        assertThat(person.browser.get("/connect/logout").location()).isEqualTo("/sign-out")
        assertThat(person.browser.get("/connect/logout?" + encode(mapOf("id_token_hint" to token, "post_logout_redirect_uri" to "https://evil.example.test/"))).location()).isEqualTo("/sign-out")
        assertThat(person().browser.get("/connect/logout?id_token_hint=$token").location()).isEqualTo("/sign-out")
        assertThat(person.browser.get("/connect/logout?id_token_hint=${token.dropLast(4)}AAAA").location()).isEqualTo("/sign-out")
        assertThat(person.browser.get("/api/session")["user"].isNull).isFalse()
        assertThat(person.browser.get("/connect/logout?id_token_hint=$token").location()).isEqualTo("/sign-out")
        assertThat(person.browser.get("/api/session")["user"].isNull).isTrue()
    }

    @Test
    fun `administrators manage applications`() {
        val admin = person("APP_ADMIN").browser
        val auditor = person("AUDITOR").browser
        val settings = mapOf("name" to "Wiki", "redirectUris" to listOf(" $CALLBACK ", ""))
        val created = admin.post("/api/applications", mapOf("kind" to "WEB", "settings" to settings))
        val id = created.text("application.id")
        assertThat(created.text("application.clientId")).matches("wiki-[0-9a-f]{8}")
        assertThat(created["application.redirectUris"].toList().map { it.asString() }).containsExactly(CALLBACK)
        assertThat(auditor.get("/api/applications?q=wik")[""].size()).isEqualTo(1)
        assertThat(auditor.post("/api/applications", mapOf("kind" to "WEB", "settings" to settings)).status).isEqualTo(403)
        assertThat(auditor.post("/api/applications/$id/secret").status).isEqualTo(403)
        assertThat(person().browser.get("/api/applications").status).isEqualTo(403)
        assertThat(admin.post("/api/applications", mapOf("kind" to "WEB", "settings" to settings))["fields.name"].asString()).contains("already exists")

        val app = App(id, created.text("application.clientId"), created.text("secret"))
        val replaced = admin.post("/api/applications/$id/secret").text("secret")
        assertThat(tokens(app, "grant_type" to "client_credentials").status).isEqualTo(401)
        assertThat(tokens(app, "grant_type" to "client_credentials", secret = replaced).status).isEqualTo(400)

        for (bad in listOf("javascript:alert(1)", "https://*.example.test/", "https://a.test/#x", "wiki.example.test", "https://u@a.test/", "com.app:/x", "https://ü.test/")) {
            assertThat(admin.put("/api/applications/$id", settings + ("redirectUris" to listOf(bad))).status).describedAs(bad).isEqualTo(422)
        }
        assertThat(admin.put("/api/applications/$id", settings + ("homeUrl" to "javascript:alert(1)")).status).isEqualTo(422)
        assertThat(admin.put("/api/applications/$id", settings + ("redirectUris" to emptyList<String>())).status).isEqualTo(422)
        assertThat(admin.put("/api/applications/$id", settings + ("forEveryone" to true)).status).isEqualTo(200)
        assertThat(owner.get("/api/audit?target=$id").body.toString()).contains("application.created", "application.updated", "application.secret_replaced")
        assertThat(app("BROWSER", redirect = "com.example.app:/signed-in").secret).isNull()
    }

    @Test
    fun `signing keys are replaced in time and old ones stay for a while`() {
        val app = app("SERVICE")
        fun token() = tokens(app, "grant_type" to "client_credentials").text("access_token")
        fun published() = JWKSet.parse(browser().get("/oauth2/jwks").content).keys.map { it.keyID }
        fun age(id: String, days: Int) = db.sql("update signing_keys set created_at = now() - make_interval(days => :days) where id = :id").param("days", days).param("id", id).update()
        db.sql("delete from signing_keys").update()

        val first = token()
        val old = SignedJWT.parse(first).header.keyID
        assertThat(browser().get("/oauth2/jwks").content).doesNotContain("\"d\"", "\"p\"")
        assertThat(db.sql("select key from signing_keys").query(String::class.java).single()).startsWith("v1:")

        age(old, 91)
        keys.rotateOnSchedule()
        val new = published().single { it != old }
        assertThat(SignedJWT.parse(token()).header.keyID).describedAs("the new key is only announced").isEqualTo(old)
        age(new, 2)
        keys.rotateOnSchedule()
        assertThat(SignedJWT.parse(token()).header.keyID).isEqualTo(new)
        claims(first)
        age(new, 32)
        keys.rotateOnSchedule()
        assertThat(published()).containsExactly(new)

        // As after a restore without IDM_SECRET_KEY.
        db.sql("insert into signing_keys (id, key) select 'unreadable', key from signing_keys").update()
        assertThat(SignedJWT.parse(token()).header.keyID).isEqualTo(new)
    }

    @Test
    fun `the server describes itself`() {
        val about = browser().get("/.well-known/openid-configuration")
        assertThat(about.text("issuer")).isEqualTo("https://id.example.test")
        assertThat(about.text("token_endpoint")).isEqualTo("https://id.example.test/oauth2/token")
        assertThat(about["grant_types_supported"].toList().map { it.asString() }).containsExactly("authorization_code", "refresh_token", "client_credentials")
        assertThat(about["code_challenge_methods_supported"].toList().map { it.asString() }).containsExactly("S256")
        assertThat(browser().get("/oauth2/nothing").status).isEqualTo(401)
    }

    private companion object {
        const val CALLBACK = "https://app.example.test/callback"
        const val SIGNED_OUT = "https://app.example.test/signed-out"
        val VERIFIER = "v".repeat(50)
        val CHALLENGE: String = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(VERIFIER.toByteArray()))
        val counter = AtomicInteger()
    }
}
