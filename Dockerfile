FROM maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
WORKDIR /build
COPY pom.xml ./
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -DskipTests package

# Section 9.3: the test stage. `docker build --target test .` compiles and runs the unit tests inside the same
# pinned Maven and JDK image that builds the server, so a laptop and the hosted runner test the same way.
# The lab worksheet checks (LabWorksheetTest) are left out: they check your answers, not LedgerGate.
FROM build AS test
COPY . .
ARG TESTS="!LabWorksheetTest"
RUN mvn -B -ntp -Dtest="$TESTS" -Dsurefire.failIfNoSpecifiedTests=false verify

# The image that runs. A plain build skips the test stage; only --target test builds it.
FROM eclipse-temurin:21-jre@sha256:d77e090ae1f6970c047b443c6f0a6c1358b0426d44432bb5a7753408cd43de0d
RUN useradd --create-home ledgergate
# Section 12.3: the audit log's folder, owned by the server's user (a new volume copies this ownership).
RUN mkdir -p /var/lib/ledgergate/audit && chown ledgergate /var/lib/ledgergate/audit
USER ledgergate
LABEL org.opencontainers.image.title="ledgergate" org.opencontainers.image.version="0.1.0"
# Size the heap from the container's memory limit, not the host's.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75"
WORKDIR /app
COPY --from=build /build/target/ledgergate-0.1.0.jar ./ledgergate.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/ledgergate.jar"]
