import java.util.Base64
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
}

// The one place the app version is written; tools/check_version.py checks it
// against elftrace-core/Cargo.toml and CHANGELOG.md (CI runs it).
val appVersion = "3.6.2"

// Release signing: local signing/keystore.properties (sdude.jks) or CI env
// base64. Both v1-off and v2+v3+v4-on are required for this build.
val keystoreProperties = Properties()
val ciKeystore = (System.getenv("ELFT_KEYSTORE_BASE64")
    ?: System.getenv("ELFT_RELEASE_KEYSTORE_B64"))?.let { encoded ->
    val file = layout.buildDirectory.file("ci-signing/ci.jks").get().asFile
    file.parentFile.mkdirs()
    file.writeBytes(Base64.getDecoder().decode(encoded))
    file
}
val localKeystoreProperties = rootProject.file("signing/keystore.properties")
if (localKeystoreProperties.exists()) {
    localKeystoreProperties.inputStream().use { keystoreProperties.load(it) }
}
val releaseStoreFile = ciKeystore ?: keystoreProperties.getProperty("storeFile")
    ?.let { rootProject.file("signing/$it") }
val releaseStorePassword = System.getenv("ELFT_KEYSTORE_PASSWORD")
    ?: System.getenv("ELFT_RELEASE_KEYSTORE_PASSWORD")
    ?: keystoreProperties.getProperty("storePassword")
val releaseKeyAlias = System.getenv("ELFT_KEY_ALIAS")
    ?: System.getenv("ELFT_RELEASE_KEYSTORE_ALIAS")
    ?: keystoreProperties.getProperty("keyAlias")
val releaseKeyPassword = System.getenv("ELFT_KEY_PASSWORD")
    ?: System.getenv("ELFT_RELEASE_KEYSTORE_PASS")
    ?: keystoreProperties.getProperty("keyPassword")
val hasReleaseKey = releaseStoreFile?.exists() == true

// major*1000 + minor*100 + patch: 3100 for 3.1.0, 3200 for 3.2.0, 3201 for
// 3.2.1. One digit for the minor and two for the patch, so the code always
// grows with the version.
fun versionCodeOf(version: String): Int {
    val (major, minor, patch) = version.split('.').map { it.toInt() }
    require(minor in 0..9 && patch in 0..99) { "$version does not fit the versionCode scheme" }
    return major * 1000 + minor * 100 + patch
}

android {
    namespace = "io.elftrace.app"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "io.elftrace.app"
        minSdk = 24
        targetSdk = 36
        // Derived from appVersion. ELFT_VERSION_CODE overrides it for a
        // one-off build; CI does not set it.
        versionCode = System.getenv("ELFT_VERSION_CODE")?.toIntOrNull() ?: versionCodeOf(appVersion)
        versionName = appVersion

        ndk {
            abiFilters.addAll(listOf("arm64-v8a"))
        }
    }

    androidResources {
        localeFilters += listOf("en")
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = releaseStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = if (hasReleaseKey) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    // CI fails on any finding. What is off here has a reason to stay.
    lint {
        warningsAsErrors = true
        disable += setOf(
            // Dependabot proposes updates; a new release must not fail a build.
            "GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable",
            // Raised by hand, after testing on that Android version.
            "OldTargetApi",
            // Reading the user's files is what the app does; it is not on Play.
            "ScopedStorage",
            // Dialogs are sized against the screen, not the window they are in.
            "ConfigurationScreenWidthHeight"
        )
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
        // Extract the native libraries at install time. The Ghidra decompiler
        // runs in a helper process (libelftrace_decomp.so, an executable named
        // like a library so the package manager extracts it), and only an
        // extracted file can be executed. Cost: the libraries also take disk
        // space outside the APK. Without the helper file the engine falls back
        // to running the decompiler in-process.
        jniLibs {
            useLegacyPackaging = true
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                // The suites do not share anything, so a few run side by side.
                it.maxParallelForks = (Runtime.getRuntime().availableProcessors() / 4).coerceIn(1, 4)
                val home = System.getenv("HOME") ?: System.getProperty("user.home")
                it.systemProperty("maven.repo.local", File(home, ".m2/repository").absolutePath)
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
}

dependencies {
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.11.1")
    implementation("androidx.activity:activity-compose:1.13.0")

    val composeBom = platform("androidx.compose:compose-bom:2026.12.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("com.google.code.gson:gson:2.15.0")

    // Signs and aligns a rebuilt app, the code behind Google's own apksigner.
    implementation("com.android.tools.build:apksig:9.5.3")

    val roomVersion = "2.8.5"
    implementation("androidx.room:room-runtime:$roomVersion")
    implementation("androidx.room:room-ktx:$roomVersion")
    ksp("androidx.room:room-compiler:$roomVersion")

    testImplementation("junit:junit:4.13.2")

    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("androidx.test.ext:junit:1.2.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

tasks.register("checkNativeLib") {
    doLast {
        val libPath = file("src/main/jniLibs/arm64-v8a/libelftrace.so")
        if (!file("src/main/jniLibs/arm64-v8a/libelftrace_decomp.so").exists()) {
            logger.warn(
                "libelftrace_decomp.so is missing: the APK will run the Ghidra decompiler " +
                    "in-process. Copy target/aarch64-linux-android/release/elftrace_decomp " +
                    "to app/src/main/jniLibs/arm64-v8a/libelftrace_decomp.so."
            )
        }
        if (!libPath.exists()) {
            throw GradleException(
                "\n\n" +
                    "================================================================\n" +
                    "  libelftrace.so is missing.\n" +
                    "  Build it first from elftrace-core/:\n" +
                    "\n" +
                    "    cd elftrace-core\n" +
                    "    cargo ndk -t arm64-v8a -p 24 -o ../app/src/main/jniLibs build --release\n" +
                    "    cd ..\n" +
                    "    ./gradlew assembleRelease\n" +
                    "\n" +
                    "  (The .so is generated by cargo, not committed to the repo.)\n" +
                    "================================================================\n\n"
            )
        }
    }
}

tasks.named("preBuild") {
    dependsOn("checkNativeLib")
}
