FROM maven:3.9.12-eclipse-temurin-21 AS build
WORKDIR /workspace
COPY pom.xml .
COPY src/crypto-common src/crypto-common
COPY src/crypto-server src/crypto-server
COPY src/crypto-client src/crypto-client
RUN mvn -B -ntp clean verify
FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /workspace/src/crypto-server/target/crypto-server-0.0.1-SNAPSHOT.jar app.jar
USER 10001
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
