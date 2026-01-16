plugins {
    `java-library`
}

group = "ai.haltstate"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    // Jackson for JSON processing
    implementation("com.fasterxml.jackson.core:jackson-databind:2.15.2")
    implementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310:2.15.2") // Java 8 Time support

    // SLF4J API only (let consumer choose impl)
    implementation("org.slf4j:slf4j-api:2.0.7")

    // Testing
    testImplementation(platform("org.junit:junit-bom:5.9.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.mockito:mockito-core:5.3.1")
    testImplementation("org.mockito:mockito-junit-jupiter:5.3.1")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

tasks.test {
    useJUnitPlatform()
}

task<JavaExec>("runVerify") {
    mainClass.set("ai.haltstate.VerifySDK")
    classpath = sourceSets["main"].runtimeClasspath
    environment("HALTSTATE_TENANT_ID", System.getenv("HALTSTATE_TENANT_ID"))
    environment("HALTSTATE_API_KEY", System.getenv("HALTSTATE_API_KEY"))
    environment("HALTSTATE_BASE_URL", System.getenv("HALTSTATE_BASE_URL") ?: "http://localhost:7860")
}

