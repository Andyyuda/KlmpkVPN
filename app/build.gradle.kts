import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystoreProps = Properties().apply {
    val f = rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.klmpk.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.klmpk.vpn"
        minSdk = 21
        targetSdk = 35
        versionCode = 3100
        versionName = "1.1.0"
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            isUniversalApk = false
        }
    }

    signingConfigs {
        create("release") {
            storeFile = rootProject.file("release.keystore")
            storePassword = keystoreProps.getProperty("KEYSTORE_PASS") ?: "KlmpkVPN2026"
            keyAlias = keystoreProps.getProperty("ALIAS_NAME") ?: "klmpkvpn"
            keyPassword = keystoreProps.getProperty("ALIAS_PASS") ?: "KlmpkVPN2026"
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
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
    packaging {
        resources.excludes += setOf(
            "META-INF/*.version", "META-INF/LICENSE*", "META-INF/DEPENDENCIES",
            "META-INF/README*", "META-INF/AL2.0", "META-INF/LGPL2.1"
        )
    }
}

dependencies {
    // engine sing-box (libcore.aar) — dibangun oleh `./run lib core`
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar"))))
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    // SSH client modern (rsa-sha2, chacha20, curve25519) — drop-in jsch
    implementation("com.github.mwiede:jsch:0.2.18")
}
