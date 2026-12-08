plugins { id("org.jetbrains.kotlin.jvm"); application }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach { kotlinOptions.jvmTarget = "17" }
dependencies { implementation(project(":core")); implementation("org.conscrypt:conscrypt-openjdk-uber:2.5.2"); implementation("org.json:json:20231013") }
application { mainClass.set("com.tunnelix.test.TestMainKt") }
tasks.named<JavaExec>("run") { workingDir = rootProject.projectDir; standardInput = System.`in` }
