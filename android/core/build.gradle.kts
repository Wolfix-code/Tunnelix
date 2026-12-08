plugins { id("org.jetbrains.kotlin.jvm"); id("com.android.lint") }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach { kotlinOptions.jvmTarget = "17" }

// Built-in Iran IPv4 list for the bypass preset (single source of truth in /shared)
sourceSets { main { resources.srcDir("../../shared") } }

// org.json is part of Android; the JVM build only compiles against it (coretest adds it at runtime)
dependencies { compileOnly("org.json:json:20231013") }
