plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "io.github.blancatora.aropass"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.blancatora.aropass"
        minSdk = 26
        targetSdk = 35
        versionCode = 1000
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("play") {
            dimension = "distribution"
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"play\"")
            buildConfigField("boolean", "ENABLE_NOTIFICATION_OTP", "false")
            buildConfigField("boolean", "ENABLE_ACCESSIBILITY_AUTOFILL", "false")
            buildConfigField("boolean", "ENABLE_EXTERNAL_PAYMENT_LINKS", "false")
        }
        create("fdroid") {
            dimension = "distribution"
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"fdroid\"")
            buildConfigField("boolean", "ENABLE_NOTIFICATION_OTP", "true")
            buildConfigField("boolean", "ENABLE_ACCESSIBILITY_AUTOFILL", "false")
            buildConfigField("boolean", "ENABLE_EXTERNAL_PAYMENT_LINKS", "true")
        }
        create("github") {
            dimension = "distribution"
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"github\"")
            buildConfigField("boolean", "ENABLE_NOTIFICATION_OTP", "true")
            buildConfigField("boolean", "ENABLE_ACCESSIBILITY_AUTOFILL", "true")
            buildConfigField("boolean", "ENABLE_EXTERNAL_PAYMENT_LINKS", "true")
        }
    }

    sourceSets {
        getByName("play") {
            java.srcDirs("src/play/java")
        }
        getByName("fdroid") {
            java.srcDirs("src/notifOtp/java", "src/fdroid/java")
            manifest.srcFile("src/fdroid/AndroidManifest.xml")
        }
        getByName("github") {
            java.srcDirs("src/notifOtp/java", "src/github/java")
            res.srcDirs("src/github/res")
            manifest.srcFile("src/github/AndroidManifest.xml")
        }
        getByName("testFdroid") {
            java.srcDirs("src/testNotifOtp/java")
        }
        getByName("testGithub") {
            java.srcDirs("src/testNotifOtp/java")
        }
    }

    signingConfigs {
        val ksPath = System.getenv("AROPASS_KEYSTORE_PATH")
        if (!ksPath.isNullOrBlank()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("AROPASS_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("AROPASS_KEY_ALIAS")
                keyPassword = System.getenv("AROPASS_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.02.00"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment:1.8.9")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.autofill:autofill:1.1.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.camera:camera-core:1.4.0")
    implementation("androidx.camera:camera-camera2:1.4.0")
    implementation("androidx.camera:camera-lifecycle:1.4.0")
    implementation("androidx.camera:camera-view:1.4.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("net.java.dev.jna:jna:5.15.0@aar")

    testImplementation("junit:junit:4.13.2")
    debugImplementation("androidx.compose.ui:ui-tooling")
}
