import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystoreProps = Properties()
val keystorePropsFile = rootProject.file("keystore.properties")
if (keystorePropsFile.isFile) {
    keystorePropsFile.inputStream().use { keystoreProps.load(it) }
}

val releaseStorePath = keystoreProps.getProperty("storeFile")
    ?: System.getenv("NEEO_KEYSTORE_PATH")
    ?: ""
val releaseStorePassword = keystoreProps.getProperty("storePassword")
    ?: System.getenv("NEEO_KEYSTORE_PASSWORD")
    ?: ""
val releaseKeyAlias = keystoreProps.getProperty("keyAlias")
    ?: System.getenv("NEEO_KEY_ALIAS")
    ?: ""
val releaseKeyPassword = keystoreProps.getProperty("keyPassword")
    ?: System.getenv("NEEO_KEY_PASSWORD")
    ?: releaseStorePassword
val hasReleaseSigning = releaseStorePath.isNotBlank()
    && file(releaseStorePath).isFile
    && releaseStorePassword.isNotBlank()
    && releaseKeyAlias.isNotBlank()

android {
    namespace = "com.neeovpn.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.neeovpn.android"
        minSdk = 24
        targetSdk = 35
        // Reserve the last slot of each thousand for the stable APK.
        versionCode = 900999
        versionName = "0.9.0"
        providers.gradleProperty("neeoTestNumber").orNull?.let { value ->
            val number = value.toInt()
            require(number in 1..998)
            versionCode = versionCode!! - 999 + number
            versionName = "$versionName.$number"
        }

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    buildFeatures { buildConfig = true }
    flavorDimensions += "device"
    productFlavors {
        create("phone") { dimension = "device" }
        create("tv") { dimension = "device" }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseStorePath)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                null
            }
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

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("androidx.webkit:webkit:1.13.0")
    implementation("com.google.zxing:core:3.5.3")
    add("phoneImplementation", "com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
}

// Allow debug builds without release credentials. Never silently sign a release with a debug key.
tasks.matching { it.name in setOf("prePhoneReleaseBuild", "preTvReleaseBuild") }.configureEach {
    doFirst {
        check(hasReleaseSigning) { "Для release и make build-test требуется ключ подписи Neeo VPN. Для локальной отладки доступен assembleDebug." }
    }
}
