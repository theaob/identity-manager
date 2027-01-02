package idm

import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.SignedJWT
import com.sun.net.httpserver.HttpServer
import idm.apps.ApplicationKind
import idm.apps.DeclaredApplication
import idm.apps.DeclaredApplications
import idm.apps.SignInStore
import idm.apps.SigningKeys
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.context.properties.bind.Binder
import org.springframework.core.env.StandardEnvironment
import org.springframework.core.env.SystemEnvironmentPropertySource
import org.springframework.transaction.support.TransactionTemplate
import tools.jackson.databind.JsonNode
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class ApplicationsTest : AppTest() {
    @Autowired
    lateinit var keys: SigningKeys

    @Autowired
    lateinit var store: SignInStore

    @Autowired
    lateinit var declared: DeclaredApplications

    @Autowired
    lateinit var transaction: TransactionTemplate

    private class App(val id: String, val clientId: String, val secret: String?)

    private fun app(kind: String = "WEB", groups: List<String> = emptyList(), everyone: Boolean = false, pkce: Boolean = true, redirect: String = CALLBACK, noticesAt: String = ""): App {
        val created = owner.post(
            "/api/applications",
            mapOf(
                "kind" to kind, "groupIds" to groups,
                "settings" to mapOf(
                    "name" to "App ${counter.incrementAndGet()}", "homeUrl" to "https://app.example.test/", "redirectUris" to listOf(redirect),
                    "signOutUris" to listOf(SIGNED_OUT), "signOutNoticeUri" to noticesAt, "forEveryone" to everyone, "requirePkce" to pkce,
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
    fun `someone who is signed out signs in only once, even if the application asks for a new sign-in`() {
        val person = person()
        val app = app(everyone = true)
        for (demand in listOf("prompt" to "login", "max_age" to "0")) {
            val stranger = browser()
            val asked = stranger.open(app, demand)
            assertThat(asked.location()).startsWith("/sign-in?again=1&next=")
            stranger.signIn(person.username, person.password)
            assertThat(stranger.get(asked.query("next")!!).location()).startsWith("$CALLBACK?code=")
        }
    }

    @Test
    fun `an administrator without a second factor cannot open applications`() {
        val person = person()
        val app = app(everyone = true)
        val got = exchange(app, code(person.browser, app))
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to listOf("AUDITOR")))
        assertThat(person.browser.open(app).location()).startsWith("/sign-in?next=")
        assertThat(refresh(app, got.text("refresh_token")).status).isEqualTo(400)
    }

    @Test
    fun `other spellings of the address follow the same rules`() {
        val outsider = person()
        val app = app()
        for (path in listOf("/oauth2/%61uthorize", "/%6Fauth2/authorize")) {
            fun ask(browser: Browser, vararg more: Pair<String, String?>) = browser.get(authorizeUrl(app, *more).replace("/oauth2/authorize", path)).location()
            assertThat(ask(outsider.browser)).startsWith("/cannot-open?")
            assertThat(ask(outsider.browser, "prompt" to "login")).startsWith("/sign-in?again=1")
            assertThat(ask(browser())).startsWith("/sign-in?next=")
        }
        owner.post("/api/users/${outsider.id}/disable")
        assertThat(outsider.browser.get("/%61pi/me/applications").status).isEqualTo(401)
    }

    @Test
    fun `refreshing twice at the same moment keeps the sign-in`() {
        val person = person()
        val app = app(everyone = true)
        val token = exchange(app, code(person.browser, app)).text("refresh_token")
        repeat(10) {
            val replies = List(3) { CompletableFuture.supplyAsync { refresh(app, token).status } }.map { it.join() }
            assertThat(replies).containsOnly(200)
        }
    }

    @Test
    fun `getting access back does not bring old tokens back`() {
        val person = person()
        val group = group(person)
        val app = app(groups = listOf(group))
        val got = exchange(app, code(person.browser, app))
        owner.delete("/api/applications/${app.id}/groups/$group")
        assertThat(tokens(app, "token" to got.text("refresh_token"), path = "/oauth2/revoke").status).isEqualTo(200)
        owner.put("/api/applications/${app.id}/groups/$group")
        assertThat(refresh(app, got.text("refresh_token")).status).isEqualTo(400)
        assertThat(code(person.browser, app)).isNotEmpty()
    }

    @Test
    fun `odd requests are refused before they do harm`() {
        val person = person()
        val app = app(everyone = true)
        for (more in listOf("&x=" + "y".repeat(9000), "&prompt=&prompt=x", "&code_challenge=&code_challenge=x")) {
            assertThat(person.browser.get(authorizeUrl(app) + more).location()).describedAs(more.take(30)).isEqualTo("/cannot-open?reason=invalid_request")
        }
        val state = "+/".repeat(2000)
        assertThat(browser().open(app, "state" to state).query("next")).contains("state=" + "%2B%2F".repeat(2000))
        for (path in listOf("/api/session/application?clientId=%00", "/oauth2/authorize?response_type=code&client_id=%00&prompt=none")) {
            assertThat(browser().get(path).status).describedAs(path).isEqualTo(400)
        }
        assertThat(owner.get("/api/applications?q=%00").status).isEqualTo(400)
        assertThat(browser().form("/oauth2/token", "grant_type=client_credentials&client_id=%00&client_secret=x", null).status).isEqualTo(400)
    }

    @Test
    fun `codes that nobody used are removed soon`() {
        val person = person()
        val app = app(everyone = true)
        exchange(app, code(person.browser, app))
        code(person.browser, app)
        fun age(hours: Int) = db.sql(
            """
            update oauth2_authorization set authorization_code_expires_at = now() - make_interval(hours => :hours), access_token_expires_at = now() - make_interval(hours => :hours),
                oidc_id_token_expires_at = null, refresh_token_expires_at = null where registered_client_id = :id
            """,
        ).param("hours", hours).param("id", app.id).update()
        fun count() = db.sql("select count(*) from oauth2_authorization where registered_client_id = :id").param("id", app.id).query(Int::class.java).single()
        age(2)
        store.removeOld()
        assertThat(count()).isEqualTo(1)
        age(24 * 31)
        store.removeOld()
        assertThat(count()).isZero()
    }

    @Test
    fun `tokens are found without reading the whole table`() {
        val columns = listOf("state", "authorization_code_value", "access_token_value", "oidc_id_token_value", "refresh_token_value", "user_code_value", "device_code_value")
        val plan = transaction.execute {
            db.sql("set local enable_seqscan = off").update()
            db.sql("explain select * from oauth2_authorization where " + columns.joinToString(" or ") { "$it = 'x'" }).query(String::class.java).list()
        }
        assertThat(plan.joinToString("\n")).contains("BitmapOr").doesNotContain("Seq Scan")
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

        for (bad in listOf("javascript:alert(1)", "https://*.example.test/", "https://a.test/#x", "wiki.example.test", "https://u@a.test/", "com.app:/x", "https://ü.test/", "https://a.test/?x[]=1", "https://a.test:99999/")) {
            assertThat(admin.put("/api/applications/$id", settings + ("redirectUris" to listOf(bad))).status).describedAs(bad).isEqualTo(422)
        }
        assertThat(admin.put("/api/applications/$id", settings + ("homeUrl" to "javascript:alert(1)")).status).isEqualTo(422)
        assertThat(admin.put("/api/applications/$id", settings + ("redirectUris" to emptyList<String>())).status).isEqualTo(422)
        assertThat(admin.put("/api/applications/$id", settings + ("forEveryone" to true)).status).isEqualTo(200)
        assertThat(owner.get("/api/audit?target=$id").body.toString()).contains("application.created", "application.updated", "application.secret_replaced")
        assertThat(app("BROWSER", redirect = "com.example.app:/signed-in").secret).isNull()
        val lost = mapOf("kind" to "BROWSER", "settings" to mapOf("name" to "Phone", "redirectUris" to listOf("com.example.app:signed-in")))
        assertThat(admin.post("/api/applications", lost).status).isEqualTo(422)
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

    /** An application that hears about sign-outs. It answers with the [statuses] in turn, and keeps the last one. */
    private inner class Listener(vararg statuses: Int) : AutoCloseable {
        private val tokens = LinkedBlockingQueue<String>()
        private val left = ArrayDeque(statuses.toList())
        private val server = HttpServer.create(InetSocketAddress("localhost", 0), 0)
        val address = "http://localhost:${server.address.port}/signed-out"

        init {
            server.createContext("/signed-out") { exchange ->
                val content = String(exchange.requestBody.readAllBytes())
                val status = if (left.size > 1) left.removeFirst() else left.first()
                exchange.sendResponseHeaders(if (exchange.requestMethod == "POST") status else 405, -1)
                exchange.close()
                tokens += content.removePrefix("logout_token=")
            }
            server.start()
        }

        fun next(): String = tokens.poll(8, TimeUnit.SECONDS) ?: error("no notice came")

        /** The sign-ins that [count] notices are about. */
        fun signIns(count: Int): Set<String> = List(count) { claims(next())["sid"].asString() }.toSet()
        fun assertQuiet() = assertThat(tokens.poll(3, TimeUnit.SECONDS)).isNull()
        override fun close() = server.stop(0)
    }

    /** JUnit leaves out tests that return something, so this returns nothing. */
    private fun listening(vararg statuses: Int, test: (Listener) -> Unit) = Listener(*statuses).use(test)

    private fun signInId(tokens: Reply) = claims(tokens.text("id_token"))["sid"].asString()

    private fun signOutUrl(tokens: Reply) = "/connect/logout?" + encode(mapOf("id_token_hint" to tokens.text("id_token"), "post_logout_redirect_uri" to SIGNED_OUT))

    @Test
    fun `signing out ends what was opened in the same browser, and tells the applications`() = listening(200) { listener ->
        val person = person()
        val first = app(everyone = true, noticesAt = listener.address)
        val second = app(everyone = true, noticesAt = listener.address)
        val quiet = app(everyone = true)
        val one = exchange(first, code(person.browser, first))
        // Signing in again on top does not separate them.
        person.browser.signIn(person.username, person.password)
        val two = exchange(second, code(person.browser, second))
        val three = exchange(quiet, code(person.browser, quiet))
        val elsewhere = browser().also { it.signIn(person.username, person.password) }
        val other = exchange(first, code(elsewhere, first))

        assertThat(person.browser.get(signOutUrl(one)).location()).isEqualTo(SIGNED_OUT)
        val notices = List(2) { SignedJWT.parse(listener.next()) }
        val notice = notices.single { it.jwtClaimsSet.audience == listOf(first.clientId) }
        assertThat(notice.header.type.type).isEqualTo("logout+jwt")
        val about = claims(notice.serialize())
        assertThat(about["iss"].asString()).isEqualTo("https://id.example.test")
        assertThat(about["sub"].asString()).isEqualTo(person.id)
        assertThat(about["sid"].asString()).isEqualTo(signInId(one))
        assertThat(about["events"].toString()).isEqualTo("""{"http://schemas.openid.net/event/backchannel-logout":{}}""")
        assertThat(about["exp"].asLong() - about["iat"].asLong()).isEqualTo(120)
        assertThat(about["jti"].asString()).isNotEmpty()
        assertThat(about.has("nonce")).isFalse()
        assertThat(claims(notices.single { it !== notice }.serialize())["sid"].asString()).isEqualTo(signInId(two))
        listener.assertQuiet()

        assertThat(refresh(first, one.text("refresh_token")).status).isEqualTo(400)
        assertThat(refresh(second, two.text("refresh_token")).status).isEqualTo(400)
        assertThat(refresh(quiet, three.text("refresh_token")).status).isEqualTo(400)
        assertThat(userInfo(two.text("access_token")).status).isEqualTo(401)
        assertThat(refresh(first, other.text("refresh_token")).status).describedAs("another browser").isEqualTo(200)
        assertThat(person.browser.get(signOutUrl(two)).location()).describedAs("signing out there as well still leads back").isEqualTo(SIGNED_OUT)
    }

    @Test
    fun `every way to sign out here reaches the applications`() = listening(204) { listener ->
        val app = app(everyone = true, noticesAt = listener.address)
        val person = person()
        val left = exchange(app, code(person.browser, app))
        person.browser.delete("/api/session")
        assertThat(listener.signIns(1)).containsExactly(signInId(left))

        // From the list of sessions
        val lost = browser().also { it.signIn(person.username, person.password) }
        val there = exchange(app, code(lost, app))
        person.browser.signIn(person.username, person.password)
        val here = exchange(app, code(person.browser, app))
        assertThat(person.browser.delete("/api/me/sessions").status).isEqualTo(204)
        assertThat(listener.signIns(1)).containsExactly(signInId(there))

        // Even if the rows of several sessions are mixed in the database
        val many = List(6) { browser().also { it.signIn(person.username, person.password) } }
        val opened = many.map { signInId(exchange(app, code(it, app))) }
        db.sql("create table shuffled as select * from spring_session_attributes order by attribute_name, random()").update()
        db.sql("delete from spring_session_attributes").update()
        db.sql("insert into spring_session_attributes select * from shuffled").update()
        db.sql("drop table shuffled").update()
        db.sql("analyze spring_session, spring_session_attributes").update() // So that it reads them in this order.
        assertThat(person.browser.get("/api/me/sessions").body!!.size()).isEqualTo(7)
        person.browser.delete("/api/me/sessions")
        assertThat(listener.signIns(6)).isEqualTo(opened.toSet())

        // By signing in on top as somebody else
        val shared = browser().also { it.signIn(person.username, person.password) }
        val forgotten = exchange(app, code(shared, app))
        val next = person()
        shared.signIn(next.username, next.password)
        assertThat(listener.signIns(1)).containsExactly(signInId(forgotten))

        // From the application, without the cookie of this browser
        val posted = browser().also { it.signIn(person.username, person.password) }
        val form = exchange(app, code(posted, app))
        assertThat(browser().get(signOutUrl(form)).location()).isEqualTo(SIGNED_OUT)
        assertThat(listener.signIns(1)).containsExactly(signInId(form))
        assertThat(posted.get("/api/session")["user"].isNull).isTrue()

        // From the application, after the session here has timed out
        db.sql("delete from spring_session where principal_name = :id").param("id", person.id).update()
        listener.assertQuiet()
        assertThat(refresh(app, here.text("refresh_token")).status).describedAs("a timeout here ends nothing there").isEqualTo(200)
        assertThat(person.browser.get(signOutUrl(here)).location()).isEqualTo(SIGNED_OUT)
        assertThat(listener.signIns(1)).containsExactly(signInId(here))
    }

    @Test
    fun `losing access tells the application, and getting it back does not undo that`() = listening(200) { listener ->
        fun signedIn(app: App, person: Person) = exchange(app, code(person.browser, app))
        val person = person()
        val stays = person()
        val parent = group(stays)
        val child = group(person)
        owner.put("/api/groups/$parent/groups/$child")
        val app = app(groups = listOf(parent), noticesAt = listener.address)
        val kept = signedIn(app, stays)

        val viaGroup = signedIn(app, person)
        owner.delete("/api/groups/$parent/groups/$child")
        assertThat(listener.signIns(1)).containsExactly(signInId(viaGroup))
        owner.put("/api/groups/$parent/groups/$child")
        assertThat(refresh(app, viaGroup.text("refresh_token")).status).isEqualTo(400)

        val viaRole = signedIn(app, person)
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to listOf("AUDITOR")))
        assertThat(listener.signIns(1)).describedAs("has no second factor yet").containsExactly(signInId(viaRole))
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to emptyList<String>()))

        val both = setOf(signInId(signedIn(app, person)), signInId(signedIn(app, person)))
        owner.post("/api/users/${person.id}/disable")
        assertThat(listener.signIns(2)).isEqualTo(both)

        listener.assertQuiet()
        assertThat(refresh(app, kept.text("refresh_token")).status).isEqualTo(200)
    }

    @Test
    fun `access that comes back soon does not bring old sign-ins back`() {
        val person = person()
        val group = group(person)
        val app = app(groups = listOf(group))
        val got = exchange(app, code(person.browser, app))
        owner.delete("/api/applications/${app.id}/groups/$group")
        Thread.sleep(3_000) // Nobody uses the tokens in the meantime.
        owner.put("/api/applications/${app.id}/groups/$group")
        assertThat(refresh(app, got.text("refresh_token")).status).isEqualTo(400)
    }

    @Test
    fun `nothing survives a sign-out at the same moment`() {
        val person = person()
        val app = app(everyone = true)
        repeat(25) { round ->
            val browser = browser().also { it.signIn(person.username, person.password) }
            val opening = CompletableFuture.supplyAsync { browser.open(app).query("code") }
            val leaving = CompletableFuture.supplyAsync { Thread.sleep(round % 10L); browser.delete("/api/session") }
            leaving.join()
            val code = opening.join() ?: return@repeat
            assertThat(exchange(app, code).status).isEqualTo(400)
        }
    }

    @Test
    fun `an answer that never ends counts as none`() = ServerSocket(0).use<_, Unit> { server ->
        Thread.startVirtualThread {
            val open = mutableListOf<Any>()
            while (!server.isClosed) runCatching {
                val socket = server.accept().also(open::add)
                socket.outputStream.write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n".toByteArray())
            }
        }
        val person = person()
        val app = app(everyone = true, noticesAt = "http://localhost:${server.localPort}/")
        val id = signInId(exchange(app, code(person.browser, app)))
        db.sql("insert into sign_out_notices (sign_in_id, application_id, user_id, attempts) values (:id, :app::uuid, :user::uuid, 4)")
            .param("id", id).param("app", app.id).param("user", person.id).update()
        fun waiting() = db.sql("select count(*) from sign_out_notices where sign_in_id = :id").param("id", id).query(Int::class.java).single()
        repeat(160) { if (waiting() > 0) Thread.sleep(100) }
        assertThat(waiting()).describedAs("given up").isZero()
    }

    @Test
    fun `a notice that does not arrive is sent again, but not forever`() = listening(500, 302, 200) { listener ->
        val person = person()
        val app = app(everyone = true, noticesAt = listener.address)
        val got = exchange(app, code(person.browser, app))
        fun waiting() = db.sql("select attempts from sign_out_notices where sign_in_id = :id").param("id", signInId(got)).query(Int::class.java).list()
        fun hurry(attempts: Int) = db.sql("update sign_out_notices set due_at = now(), attempts = :attempts where sign_in_id = :id")
            .param("attempts", attempts).param("id", signInId(got)).update()
        fun settle(expected: List<Int>) {
            repeat(50) { if (waiting() != expected) Thread.sleep(100) }
            assertThat(waiting()).isEqualTo(expected)
        }
        person.browser.delete("/api/session")
        val first = claims(listener.next())
        listener.assertQuiet()
        settle(listOf(1))
        hurry(1)
        assertThat(claims(listener.next())["jti"]).describedAs("each one is new").isNotEqualTo(first["jti"])
        settle(listOf(2))
        hurry(2)
        listener.next()
        settle(emptyList())

        Listener(500).use { broken ->
            val other = app(everyone = true, noticesAt = broken.address)
            person.browser.signIn(person.username, person.password)
            val id = signInId(exchange(other, code(person.browser, other)))
            person.browser.delete("/api/session")
            broken.next()
            db.sql("update sign_out_notices set due_at = now(), attempts = 4 where sign_in_id = :id").param("id", id).update()
            broken.next()
            repeat(50) { if (db.sql("select count(*) from sign_out_notices where sign_in_id = :id").param("id", id).query(Int::class.java).single() > 0) Thread.sleep(100) }
            assertThat(db.sql("select count(*) from sign_out_notices where sign_in_id = :id").param("id", id).query(Int::class.java).single()).isZero()
        }
    }

    @Test
    fun `an application from the settings works without the web interface`() {
        val person = person()
        val app = App(owner.get("/api/applications?q=Declared").text("0.id"), "declared", "declared-".repeat(4))
        assertThat(exchange(app, code(person.browser, app)).status).isEqualTo(200)

        val now = owner.get("/api/applications/${app.id}")
        assertThat(now["setBySettings"].asBoolean()).isTrue()
        assertThat(now.content).doesNotContain(app.secret)
        val settings = mapOf("name" to "Declared", "homeUrl" to "", "redirectUris" to listOf(CALLBACK), "forEveryone" to false)
        assertThat(owner.put("/api/applications/${app.id}", settings + ("name" to "Other")).text("code")).isEqualTo("set_by_settings")
        assertThat(owner.post("/api/applications/${app.id}/secret").text("code")).isEqualTo("set_by_settings")
        assertThat(owner.delete("/api/applications/${app.id}").text("code")).isEqualTo("set_by_settings")

        // Who may open it is up to the web interface, also after the next start.
        assertThat(owner.put("/api/applications/${app.id}", settings).status).isEqualTo(200)
        val declaration = DeclaredApplication(id = "declared", secret = app.secret!!, name = "Declared", signInAddresses = listOf(CALLBACK), everyone = true)
        declared.apply(declaration)
        assertThat(owner.get("/api/applications/${app.id}")["forEveryone"].asBoolean()).isFalse()
        owner.put("/api/applications/${app.id}", settings + ("forEveryone" to true))
    }

    @Test
    fun `settings bring applications up to date at the next start`() {
        fun start(change: DeclaredApplication.() -> DeclaredApplication) =
            declared.apply(DeclaredApplication(id = "turning", secret = "a".repeat(32), name = "Turning", signInAddresses = listOf(CALLBACK), everyone = true).change())
        fun stored() = owner.get("/api/applications?q=Turning")["0"]
        fun history() = owner.get("/api/audit?target=${stored()["id"].asString()}")["items"].toList().map { it["action"].asString() }
        start { this }
        start { this }
        assertThat(history()).containsExactly("application.created")

        val person = person()
        val signedIn = App(stored()["id"].asString(), "turning", "a".repeat(32)).let { exchange(it, code(person.browser, it)) }
        start { copy(secret = "b".repeat(32), signOutAddresses = listOf(SIGNED_OUT), signOutNoticeAddress = "http://users:8094/out", homeAddress = "https://app.example.test/") }
        assertThat(history()).containsExactly("application.secret_replaced", "application.updated", "application.sign_in", "application.created")
        assertThat(stored()["signOutNoticeUri"].asString()).isEqualTo("http://users:8094/out")
        val app = App(stored()["id"].asString(), "turning", "b".repeat(32))
        assertThat(refresh(app, signedIn.text("refresh_token")).status).isEqualTo(200)
        assertThat(refresh(App(app.id, app.clientId, "a".repeat(32)), signedIn.text("refresh_token")).status).isEqualTo(401)

        declared.apply(DeclaredApplication(name = "Not in use"))
        assertThat(owner.get("/api/applications?q=Not").body!!.size()).isZero()
        assertThatThrownBy { start { copy(signInAddresses = listOf("nowhere")) } }.hasMessageContaining("\"turning\"").hasMessageContaining("SIGN_IN_ADDRESSES")
        assertThatThrownBy { start { copy(kind = ApplicationKind.BROWSER, secret = "") } }.hasMessageContaining("already exists as WEB")
        assertThatThrownBy { start { copy(id = "second") } }.hasMessageContaining("already called \"Turning\"")
        assertThatThrownBy { start { copy(secret = "short") } }.hasMessageContaining("32 random characters")
        assertThatThrownBy { start { copy(id = "a:b") } }.hasMessageContaining("letters, digits")
        owner.delete("/api/applications/${app.id}")
    }

    @Test
    fun `environment variables can describe an application`() {
        val environment = StandardEnvironment()
        val variables = mapOf(
            "IDM_SECRET_KEY" to "x".repeat(32), "IDM_PUBLIC_URL" to "https://id.example.test",
            "IDM_APPLICATIONS_TURNA_ID" to "turna", "IDM_APPLICATIONS_TURNA_SECRET" to "s".repeat(32), "IDM_APPLICATIONS_TURNA_NAME" to "Turna",
            "IDM_APPLICATIONS_TURNA_HOME_ADDRESS" to "https://a.test/", "IDM_APPLICATIONS_TURNA_SIGN_IN_ADDRESSES" to "https://a.test/in, https://b.test/in",
            "IDM_APPLICATIONS_TURNA_SIGN_OUT_ADDRESSES" to "https://a.test/", "IDM_APPLICATIONS_TURNA_SIGN_OUT_NOTICE_ADDRESS" to "http://users:8094/out",
            "IDM_APPLICATIONS_TURNA_EVERYONE" to "true",
            "IDM_APPLICATIONS_7_ID" to "", "IDM_APPLICATIONS_7_SECRET" to "", "IDM_APPLICATIONS_7_NAME" to "Later", "IDM_APPLICATIONS_7_KIND" to "service", "IDM_APPLICATIONS_7_EVERYONE" to "",
        )
        environment.propertySources.addFirst(SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, variables))
        val found = Binder.get(environment).bind("idm", IdmProperties::class.java).get().applications.values
        assertThat(found).containsExactlyInAnyOrder(
            DeclaredApplication(
                "turna", "s".repeat(32), "Turna", ApplicationKind.WEB, "https://a.test/", listOf("https://a.test/in", "https://b.test/in"),
                listOf("https://a.test/"), "http://users:8094/out", true,
            ),
            DeclaredApplication(name = "Later", kind = ApplicationKind.SERVICE),
        )
    }

    @Test
    fun `the server describes itself`() {
        val about = browser().get("/.well-known/openid-configuration")
        assertThat(about.text("issuer")).isEqualTo("https://id.example.test")
        assertThat(about.text("token_endpoint")).isEqualTo("https://id.example.test/oauth2/token")
        assertThat(about["grant_types_supported"].toList().map { it.asString() }).containsExactly("authorization_code", "refresh_token", "client_credentials")
        assertThat(about["code_challenge_methods_supported"].toList().map { it.asString() }).containsExactly("S256")
        assertThat(about["backchannel_logout_supported"].asBoolean() && about["backchannel_logout_session_supported"].asBoolean()).isTrue()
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
