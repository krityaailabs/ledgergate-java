FROM maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS build
WORKDIR /build
COPY pom.xml ./
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -DskipTests package

FROM eclipse-temurin:21-jre@sha256:d77e090ae1f6970c047b443c6f0a6c1358b0426d44432bb5a7753408cd43de0d
RUN useradd --create-home ledgergate
USER ledgergate
WORKDIR /app
COPY --from=build /build/target/ledgergate-0.1.0.jar ./ledgergate.jar
EXPOSE 8080
CMD ["java", "-jar", "/app/ledgergate.jar"]
