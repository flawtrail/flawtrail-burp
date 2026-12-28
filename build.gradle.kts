plugins {
    java
}

group = "com.flawtrail"
version = "0.1.0"

/**
 * The oldest Burp that has all we call. The check compiles against its API too. Dependabot only
 * raises versions that are written behind a name, so it leaves this one alone.
 */
val oldestBurp = "2024.12"

val oldApi = configurations.create("oldApi")

dependencies {
    compileOnly(libs.montoya)
    testImplementation(libs.montoya)
    testImplementation(libs.junit)
    testImplementation(libs.flatlaf)
    testRuntimeOnly(libs.junit.launcher)
    add(oldApi.name, "${libs.montoya.get().module}:$oldestBurp")
}

tasks.withType<JavaCompile>().configureEach {
    // The Java that Burp has inside.
    options.release = 21
    options.encoding = "UTF-8"
    // A lock is held and never read, and no screen is ever written to a file.
    options.compilerArgs.addAll(listOf("-Xlint:all,-try,-serial", "-Werror"))
}

val compileForOldBurp = tasks.register<JavaCompile>("compileForOldBurp") {
    description = "Compiles against the API of Burp $oldestBurp."
    group = "verification"
    source = sourceSets.main.get().java
    classpath = oldApi
    destinationDirectory = layout.buildDirectory.dir("classes/old-burp")
}

tasks.processResources {
    val version = project.version.toString()
    inputs.property("version", version)
    filesMatching("flawtrail-version.txt") { expand("version" to version) }
}

tasks.test {
    useJUnitPlatform()
    systemProperty("java.awt.headless", "true")
    testLogging { exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

val style = tasks.register("style") {
    description = "Looks for tabs, spaces at the end of a line, line breaks of Windows, and files without a last line break."
    group = "verification"
    val files = fileTree(".") {
        include("**/*.java", "**/*.kts", "**/*.toml", "**/*.md", "**/*.yml", "**/*.txt")
        exclude("build", ".gradle", ".idea")
    }
    inputs.files(files)
    val root = projectDir
    doLast {
        val wrong = files.files.sorted().flatMap { file ->
            val text = file.readText()
            val name = file.relativeTo(root).invariantSeparatorsPath
            buildList {
                if ('\r' in text) add("$name has line breaks of Windows")
                if (text.isNotEmpty() && !text.endsWith("\n")) add("$name has no last line break")
                text.lines().forEachIndexed { i, line ->
                    if ('\t' in line) add("$name:${i + 1} has a tab")
                    if (line.endsWith(' ')) add("$name:${i + 1} ends in a space")
                }
            }
        }
        if (wrong.isNotEmpty()) throw GradleException(wrong.joinToString("\n"))
    }
}

tasks.check { dependsOn(style, compileForOldBurp) }

tasks.jar {
    from("LICENSE") { into("META-INF") }
}

// The same sources give the same .jar, byte for byte.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

tasks.register<JavaExec>("pictures") {
    description = "Draws the screens to build/pictures, in a light and a dark look."
    group = "documentation"
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "com.flawtrail.burp.ui.Pictures"
    systemProperty("java.awt.headless", "true")
    args(layout.buildDirectory.dir("pictures").get().asFile.path)
}
