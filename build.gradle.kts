plugins {
    `java-library`
    `maven-publish`
}

group = System.getenv("GROUP") ?: "ai.haltstate"
version = System.getenv("VERSION") ?: "0.3.0-dev.3"

repositories {
    mavenCentral()
}

dependencies {
    // Jackson for JSON processing
    implementation("com.fasterxml.jackson.core:jackson-databind:2.22.1")
    implementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310:2.22.1") // Java 8 Time support

    // SLF4J API only (let consumer choose impl)
    implementation("org.slf4j:slf4j-api:2.0.7")

    // Testing
    testImplementation(platform("org.junit:junit-bom:5.9.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.mockito:mockito-core:5.3.1")
    testImplementation("org.mockito:mockito-junit-jupiter:5.3.1")
}

java {
    withSourcesJar()
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            artifactId = System.getenv("ARTIFACT") ?: "haltstate-sdk"
            pom {
                url.set("https://github.com/haltstate-ai/sdk-java")
                scm { url.set("https://github.com/haltstate-ai/sdk-java") }
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/license/mit")
                    }
                }
            }
        }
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
    doFirst {
        require(!System.getenv("HALTSTATE_BASE_URL").isNullOrBlank()) {
            "Set HALTSTATE_BASE_URL to the endpoint you intend to verify."
        }
    }
}
