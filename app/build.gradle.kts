plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val versionNameOverride = (project.findProperty("VERSION_NAME") as String?)?.takeIf { it.isNotBlank() } ?: "0.1.0"
val versionCodeOverride = (project.findProperty("VERSION_CODE") as String?)?.toIntOrNull() ?: 1

android {
    namespace = "org.valgorithms.rigmesh"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.valgorithms.rigmesh"
        minSdk = 26
        targetSdk = 35
        versionCode = versionCodeOverride
        versionName = versionNameOverride
    }

    val keystorePath = System.getenv("RIGMESH_KEYSTORE_FILE")
    val keystorePassword = System.getenv("RIGMESH_KEYSTORE_PASSWORD")
    val keyAliasEnv = System.getenv("RIGMESH_KEY_ALIAS")
    val keyPasswordEnv = System.getenv("RIGMESH_KEY_PASSWORD")

    signingConfigs {
        if (!keystorePath.isNullOrBlank() && !keystorePassword.isNullOrBlank() &&
            !keyAliasEnv.isNullOrBlank() && !keyPasswordEnv.isNullOrBlank()
        ) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = keystorePassword
                keyAlias = keyAliasEnv
                keyPassword = keyPasswordEnv
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/BCKEY.DSA",
                "META-INF/BCKEY.SF",
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
