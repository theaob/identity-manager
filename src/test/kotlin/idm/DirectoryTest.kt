package idm

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class DirectoryTest : AppTest() {

    @Test
    fun `each role can do its job and no more`() {
        val target = person()
        val newUser = { n: String -> mapOf("username" to n, "email" to "$n@example.test", "displayName" to n) }
        data class Case(val role: String?, val read: Int, val write: Int, val audit: Int)
        listOf(
            Case(null, 403, 403, 403),
            Case("AUDITOR", 200, 403, 200),
            Case("APP_ADMIN", 200, 403, 403),
            Case("USER_ADMIN", 200, 201, 403),
        ).forEach { case ->
            val who = (if (case.role == null) person() else person(case.role)).browser
            val label = case.role ?: "no role"
            assertThat(who.get("/api/users").status).describedAs("$label reads users").isEqualTo(case.read)
            assertThat(who.get("/api/groups").status).describedAs("$label reads groups").isEqualTo(case.read)
            assertThat(who.get("/api/audit").status).describedAs("$label reads audit").isEqualTo(case.audit)
            assertThat(who.post("/api/users", newUser("by-$label".replace(' ', '-').lowercase())).status).describedAs("$label creates").isEqualTo(case.write)
            assertThat(who.post("/api/groups", mapOf("name" to "Group by $label")).status).describedAs("$label creates group").isEqualTo(case.write)
            assertThat(who.put("/api/users/${target.id}/roles", mapOf("roles" to listOf("OWNER"))).status).describedAs("$label sets roles").isEqualTo(403)
        }
    }

    @Test
    fun `a user administrator cannot take over an administrator`() {
        val admin = person("USER_ADMIN")
        val auditor = person("AUDITOR")
        val rootId = owner.get("/api/session").text("user.id")
        for (id in listOf(rootId, auditor.id, admin.id)) {
            assertThat(admin.browser.post("/api/users/$id/reset-password").status).isEqualTo(403)
            assertThat(admin.browser.post("/api/users/$id/disable").status).isEqualTo(403)
            assertThat(admin.browser.put("/api/users/$id", mapOf("username" to "x1", "email" to "x1@example.test", "displayName" to "x")).status).isEqualTo(403)
        }
    }

    @Test
    fun `disabling, role changes and resets take effect at once`() {
        val person = person("AUDITOR")
        assertThat(person.browser.get("/api/users").status).isEqualTo(200)
        owner.put("/api/users/${person.id}/roles", mapOf("roles" to emptyList<String>()))
        assertThat(person.browser.get("/api/users").status).isEqualTo(403)

        owner.post("/api/users/${person.id}/disable")
        assertThat(person.browser.get("/api/users").status).isEqualTo(401)
        owner.post("/api/users/${person.id}/enable")
        assertThat(person.browser.get("/api/users").status).describedAs("old session stays dead").isEqualTo(401)

        val again = browser().also {
            assertThat(it.signIn(person.username, person.password).status).isEqualTo(200)
            assertThat(enterCode(it, person.username, person.appSecret!!).status).isEqualTo(200)
        }
        val token = linkFor(person.id)
        assertThat(again.get("/api/session")["user"].isNull).isTrue()
        assertThat(browser().signIn(person.username, person.password).status).isEqualTo(401)
        val chosen = browser().post("/api/links/password", mapOf("token" to token, "password" to "brand new secret"))
        assertThat(chosen.status).isEqualTo(200)
        assertThat(browser().signIn(person.username, "brand new secret").status).isEqualTo(200)
    }

    @Test
    fun `there is always an active owner`() {
        val rootId = owner.get("/api/session").text("user.id")
        assertThat(owner.put("/api/users/$rootId/roles", mapOf("roles" to listOf("AUDITOR"))).text("code")).isEqualTo("last_owner")
        assertThat(owner.post("/api/users/$rootId/disable").text("code")).isEqualTo("own_account")

        // Two owners removing each other at the same moment: exactly one may succeed.
        repeat(5) {
            val second = person("OWNER")
            val pool = Executors.newFixedThreadPool(2)
            val statuses = try {
                pool.invokeAll(
                    listOf(
                        Callable { owner.put("/api/users/${second.id}/roles", mapOf("roles" to emptyList<String>())).status },
                        Callable { second.browser.put("/api/users/$rootId/roles", mapOf("roles" to emptyList<String>())).status },
                    ),
                ).map { it.get() }
            } finally {
                pool.shutdown()
            }
            val owners = db.sql("select user_id::text from user_roles where role = 'OWNER'").query(String::class.java).list()
            assertThat(owners).describedAs("statuses $statuses").hasSize(1)
            db.sql("delete from user_roles where role = 'OWNER'").update()
            db.sql("insert into user_roles values (:id::uuid, 'OWNER')").param("id", rootId).update()
        }
    }

    @Test
    fun `users are checked, unique and searchable`() {
        val bad = owner.post("/api/users", mapOf("username" to "a b", "email" to "nope", "displayName" to " "))
        assertThat(bad.status).isEqualTo(422)
        assertThat(bad["fields"].propertyNames()).containsExactlyInAnyOrder("username", "email", "displayName")

        val first = mapOf("username" to "Ayse.Kaya", "email" to "ayse@example.test", "displayName" to "Ayşe Kaya 100%")
        assertThat(owner.post("/api/users", first).status).isEqualTo(201)
        val sameName = owner.post("/api/users", first + mapOf("username" to "ayse.kaya", "email" to "other@example.test"))
        assertThat(sameName.status).isEqualTo(409)
        assertThat(sameName["fields.username"].isMissingNode).isFalse()
        val sameEmail = owner.post("/api/users", first + mapOf("username" to "someone", "email" to "AYSE@example.test"))
        assertThat(sameEmail["fields.email"].isMissingNode).isFalse()

        assertThat(owner.get("/api/users?q=kaya")["total"].asInt()).isEqualTo(1)
        assertThat(owner.get("/api/users?q=100%25").text("items.0.username")).isEqualTo("Ayse.Kaya")
        assertThat(owner.get("/api/users?q=a%25a")["total"].asInt()).describedAs("% is not a wildcard").isZero()
        assertThat(owner.get("/api/users?status=WRONG").status).isEqualTo(400)
        assertThat(owner.get("/api/users/00000000-0000-0000-0000-000000000000").status).isEqualTo(404)
    }

    @Test
    fun `groups nest without loops and membership is inherited`() {
        val person = person()
        val (all, dept, team) = listOf("All staff", "Engineering", "Platform team").map { owner.post("/api/groups", mapOf("name" to it)).text("id") }
        assertThat(owner.post("/api/groups", mapOf("name" to "ALL STAFF")).status).isEqualTo(409)
        assertThat(owner.put("/api/groups/$all/groups/$dept").status).isEqualTo(204)
        assertThat(owner.put("/api/groups/$dept/groups/$team").status).isEqualTo(204)
        assertThat(owner.put("/api/groups/$team/groups/$all").text("code")).isEqualTo("group_loop")
        assertThat(owner.put("/api/groups/$team/groups/$team").text("code")).isEqualTo("group_loop")

        assertThat(owner.put("/api/groups/$team/users/${person.id}").status).isEqualTo(204)
        assertThat(owner.put("/api/groups/$team/users/${person.id}").status).describedAs("adding twice is harmless").isEqualTo(204)
        val memberships = owner.get("/api/users/${person.id}/groups").body!!.associate { it.get("name").asString() to it.get("direct").asBoolean() }
        assertThat(memberships).isEqualTo(mapOf("All staff" to false, "Engineering" to false, "Platform team" to true))

        assertThat(owner.put("/api/groups/$all/groups/$team").status).isEqualTo(204)
        val parents = owner.get("/api/groups").body!!.associate { g -> g.get("name").asString() to g.get("parents").toList().map { it.get("name").asString() } }
        assertThat(parents).containsEntry("All staff", emptyList()).containsEntry("Engineering", listOf("All staff"))
            .containsEntry("Platform team", listOf("All staff", "Engineering"))
        assertThat(owner.get("/api/groups/$team").text("group.parents.1.id")).isEqualTo(dept)
        assertThat(owner.delete("/api/groups/$all/groups/$team").status).isEqualTo(204)

        assertThat(owner.get("/api/groups/$team")["users"].size()).isEqualTo(1)
        assertThat(owner.delete("/api/groups/$dept").status).isEqualTo(204)
        assertThat(owner.get("/api/users/${person.id}/groups").body!!.size()).isEqualTo(1)
    }

    @Test
    fun `a group can be created inside others`() {
        val (first, second) = listOf("Offices", "Sites").map { owner.post("/api/groups", mapOf("name" to it)).text("id") }
        val created = owner.post("/api/groups", mapOf("name" to "Izmir", "parentIds" to listOf(second, first)))
        assertThat(created.status).isEqualTo(201)
        assertThat(created["parents"].toList().map { it.get("name").asString() }).containsExactly("Offices", "Sites")
        assertThat(owner.get("/api/groups/$first").text("children.0.name")).isEqualTo("Izmir")
        val event = owner.get("/api/audit?target=$first")
        assertThat(event.text("items.0.action")).isEqualTo("group.group_added")
        assertThat(event.text("items.0.details.group")).isEqualTo("Izmir")

        val missing = mapOf("name" to "Ankara", "parentIds" to listOf(first, "00000000-0000-0000-0000-000000000000"))
        assertThat(owner.post("/api/groups", missing).status).isEqualTo(404)
        assertThat(owner.get("/api/groups?q=Ankara").body!!.size()).describedAs("nothing is left behind").isZero()
    }

    @Test
    fun `every change is audited and the log cannot be altered`() {
        val created = owner.post("/api/users", mapOf("username" to "audited", "email" to "audited@example.test", "displayName" to "Audited"))
        val id = created.text("user.id")
        val token = linkFor(id)
        owner.put("/api/users/$id", mapOf("username" to "audited", "email" to "audited@example.test", "displayName" to "Renamed"))
        owner.post("/api/users/$id/disable")
        browser().signIn("audited", "wrong password")
        browser().signIn("My-Secret-Typed-Here", "wrong password")

        val events = owner.get("/api/audit?target=$id")
        assertThat(events["items"].toList().map { it.get("action").asString() }).containsExactly("session.sign_in", "user.disabled", "user.updated", "user.invited", "user.created")
        assertThat(events.text("items.2.details.displayName.1")).isEqualTo("Renamed")
        assertThat(events.text("items.1.actorName")).isEqualTo("root")

        val everything = db.sql("select coalesce(string_agg(a::text, ' '), '') from audit_events a").query(String::class.java).single()
        assertThat(everything).doesNotContain(token).doesNotContain("My-Secret-Typed-Here").doesNotContain("argon2")

        assertThatThrownBy { db.sql("update audit_events set action = 'x'").update() }.hasStackTraceContaining("append-only")
        assertThatThrownBy { db.sql("delete from audit_events").update() }.hasStackTraceContaining("append-only")

        val page = owner.get("/api/audit?limit=2")
        val next = owner.get("/api/audit?limit=2&before=${page["nextBefore"].asLong()}")
        assertThat(next["items.0.id"].asLong()).isLessThan(page["items.1.id"].asLong())
    }

    @Test
    fun `a failed change leaves no audit entry`() {
        val count = { db.sql("select count(*) from audit_events").query(Int::class.java).single() }
        val before = count()
        assertThat(owner.post("/api/users", mapOf("username" to "root", "email" to "zz@example.test", "displayName" to "Zz")).status).isEqualTo(409)
        assertThat(count()).isEqualTo(before)
    }
}
