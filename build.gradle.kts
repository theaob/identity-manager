import org.springframework.boot.gradle.plugin.SpringBootPlugin

plugins {
    kotlin("jvm") version "2.4.21"
    kotlin("plugin.spring") version "2.4.21"
    id("org.springframework.boot") version "4.2.1"
}

group = "idm"
version = "0.3.0"

kotlin {
    jvmToolchain(21)
    compilerOptions { freeCompilerArgs.addAll("-Xjsr305=strict") }
}

repositories { mavenCentral() }

dependencies {
    implementation(platform(SpringBootPlugin.BOM_COORDINATES))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-security")
    // Without its starter, so that nothing is set up on its own. See apps/SignInServer.
    implementation("org.springframework.security:spring-security-oauth2-authorization-server")
    implementation("org.springframework.boot:spring-boot-starter-jdbc")
    implementation("org.springframework.boot:spring-boot-starter-flyway")
    implementation("org.springframework.boot:spring-boot-starter-session-jdbc")
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    implementation("org.springframework.boot:spring-boot-starter-mail")
    implementation("org.jetbrains.kotlin:kotlin-reflect")
    implementation("tools.jackson.module:jackson-module-kotlin")
    implementation("com.webauthn4j:webauthn4j-core:0.32.1.RELEASE")
    // Spring Security's Argon2 password encoder needs Bouncy Castle.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    runtimeOnly("org.flywaydb:flyway-database-postgresql")
    runtimeOnly("org.postgresql:postgresql")

    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
    testImplementation("org.springframework.boot:spring-boot-testcontainers")
    testImplementation("org.testcontainers:testcontainers-postgresql")
    testImplementation("com.icegreen:greenmail:2.1.19")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    // Each part starts its own database.
    maxParallelForks = 2
}

// The web interface is built by npm and packaged into the server jar.
// Pass -PwebDist=<folder> to package an existing build instead (the Dockerfile does this).
val prebuiltWeb = providers.gradleProperty("webDist")

val npmCi by tasks.registering(Exec::class) {
    workingDir = file("web")
    commandLine("npm", "ci", "--no-audit", "--no-fund")
    inputs.files("web/package.json", "web/package-lock.json")
    outputs.file("web/node_modules/.package-lock.json")
}

val buildWeb by tasks.registering(Exec::class) {
    dependsOn(npmCi)
    workingDir = file("web")
    commandLine("npm", "run", "build")
    inputs.dir("web/src")
    inputs.files("web/index.html", "web/package.json", "web/package-lock.json", "web/vite.config.ts", "web/tsconfig.json")
    outputs.dir("web/dist")
}

tasks.bootJar {
    archiveFileName = "identity-manager.jar"
    if (prebuiltWeb.isPresent) {
        from(prebuiltWeb.get()) { into("BOOT-INF/classes/static") }
    } else {
        dependsOn(buildWeb)
        from("web/dist") { into("BOOT-INF/classes/static") }
    }
}
