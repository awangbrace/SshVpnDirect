import java.net.HttpURLConnection
import java.net.URL

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val hevAarFile = file("libs/hev-socks5-tunnel.aar")

val downloadHevSocks5TunnelAar by tasks.registering {
    description = "Downloads the official prebuilt hev-socks5-tunnel Android AAR (all ABIs) if missing."
    outputs.file(hevAarFile)
    onlyIf { !hevAarFile.exists() }
    doLast {
        hevAarFile.parentFile.mkdirs()
        val apiUrl = URL("https://api.github.com/repos/heiher/hev-socks5-tunnel/releases/latest")
        val conn = (apiUrl.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "SshVpnDirect-Gradle")
            connectTimeout = 15000
            readTimeout = 30000
        }
        val json = conn.inputStream.bufferedReader().use { it.readText() }
        val match = Regex("\"browser_download_url\"\\s*:\\s*\"([^\"]+hev-socks5-tunnel\\.aar)\"").find(json)
            ?: error(
                "Could not locate hev-socks5-tunnel.aar in latest GitHub release. " +
                    "Please download it manually from https://github.com/heiher/hev-socks5-tunnel/releases " +
                    "and place it at app/libs/hev-socks5-tunnel.aar"
            )
        val downloadUrl = match.groupValues[1]
        logger.lifecycle("Downloading hev-socks5-tunnel.aar from $downloadUrl")
        URL(downloadUrl).openStream().use { input ->
            hevAarFile.outputStream().use { output -> input.copyTo(output) }
        }
    }
}

tasks.named("preBuild") {
    dependsOn(downloadHevSocks5TunnelAar)
}

android {
    namespace = "com.sshvpn.direct"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.sshvpn.direct"
        minSdk = 29
        targetSdk = 35
        versionCode = 4
        versionName = "1.5.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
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
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // Official prebuilt tun2socks native engine (all Android ABIs + hev.htproxy.TProxyService)
    implementation(files("libs/hev-socks5-tunnel.aar"))

    // Modern actively-maintained JSch fork supporting Ed25519, RSA-SHA2-256/512, OpenSSH keys
    implementation("com.github.mwiede:jsch:2.28.9")

    // Encrypted credential storage backed by Android Keystore
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // AndroidX & Material 3 UI
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
