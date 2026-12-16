import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore/keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.tunnelix.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.tunnelix.app"
        minSdk = 24
        targetSdk = 34
        versionCode = 16
        versionName = "2.3.0"
    }

    // One APK per CPU type plus a universal one. Xray-core (libv2ray.aar) ships 32- and 64-bit ARM only.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a")
            isUniversalApk = true
        }
    }

    signingConfigs {
        create("release") {
            if (keystoreProps.isNotEmpty()) {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // signed only with YOUR key (android/keystore/keystore.properties – tools/new-keystore); otherwise the build
            // produces app-release-unsigned.apk that you sign later with tools/sign-apk
            signingConfig = if (keystoreProps.isNotEmpty()) signingConfigs.getByName("release") else null
        }
        debug { applicationIdSuffix = ".debug" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { buildConfig = true }
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { it.maxHeapSize = "640m"; it.testLogging.showStandardStreams = true; it.systemProperty("robolectric.graphicsMode", "NATIVE"); it.systemProperty("java.io.tmpdir", "/var/tmp/robotmp") }
        }
    }
    // compressed native libs: the Xray library is ~35 MB per ABI uncompressed
    packaging { jniLibs { useLegacyPackaging = true } }
    lint { abortOnError = false; checkReleaseBuilds = false; checkDependencies = true }
}

dependencies {
    implementation(project(":core"))
    implementation(files("libs/libv2ray.aar"))
    // QR codes: share V2Ray servers / read them with the camera or from a picture (Apache-2.0)
    implementation("com.google.zxing:core:3.5.4")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.13")
}

// The official libv2ray.aar bundles Xray's geoip/geosite databases (~7 MB in the APK).
// Tunnelix never uses geoip:/geosite: rules, so drop them from the merged assets.
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("Assets") }.configureEach {
    doLast {
        outputs.files.forEach { dir ->
            dir.walkTopDown().filter { it.isFile && it.name.matches(Regex("geo(ip|site).*\\.dat")) }.forEach { it.delete() }
        }
    }
}
