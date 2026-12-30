# The first two stages make files that run on any kind of processor, so they are built only once.
FROM --platform=$BUILDPLATFORM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM eclipse-temurin:21-jdk AS server
WORKDIR /build
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle/ gradle/
COPY src/main/ src/main/
COPY --from=web /web/dist /web/dist
RUN --mount=type=cache,target=/root/.gradle/caches --mount=type=cache,target=/root/.gradle/wrapper \
    ./gradlew --no-daemon -q bootJar -PwebDist=/web/dist

FROM eclipse-temurin:21-jre
LABEL org.opencontainers.image.source=https://github.com/theaob/identity-manager
COPY --from=server /build/build/libs/identity-manager.jar /app/identity-manager.jar
USER 10001:10001
EXPOSE 8080 8443
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-jar", "/app/identity-manager.jar"]
