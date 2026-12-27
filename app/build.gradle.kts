import com.android.build.api.dsl.ApplicationExtension
import com.android.build.api.variant.BuildConfigField
import com.android.build.api.variant.impl.VariantOutputImpl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.io.FileInputStream
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.androidx.room3)
    alias(libs.plugins.hilt)
    alias(libs.plugins.kotlin.compose.compiler)
    alias(libs.plugins.kotlin.parcelize)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
}

val userProperties = Properties().apply {
    val buildPropertiesFile = File(rootDir, "user.properties")
    if (buildPropertiesFile.exists()) {
        FileInputStream(buildPropertiesFile).use { load(it) }
    }
}

val ciProperties = Properties().apply {
    val ciPropsFile = File(rootDir, "ci.properties")
    if (ciPropsFile.exists()) {
        FileInputStream(ciPropsFile).use { load(it) }
    }
}

base {
    archivesName.set("org.kysecurity.vault")
}

room3 {
    schemaDirectory("$projectDir/schemas")
}

configure<ApplicationExtension> {
    namespace = "com.x8bit.bitwarden"
    compileSdk {
        version = release(libs.versions.compileSdk.get().toInt())
    }

    defaultConfig {
        applicationId = "org.kysecurity.vault"
        minSdk {
            version = release(libs.versions.minSdk.get().toInt())
        }
        targetSdk {
            version = release(libs.versions.targetSdk.get().toInt())
        }
        versionCode = libs.versions.appVersionCode.get().toInt()
        versionName = libs.versions.appVersionName.get()

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        testInstrumentationRunnerArguments["clearPackageData"] = "true"

        buildConfigField(
            type = "String",
            name = "CI_INFO",
            value = "${ciProperties.getOrDefault("ci.info", "\"local\"")}",
        )
        buildConfigField(
            type = "String",
            name = "SDK_VERSION",
            value = "\"${libs.versions.bitwardenSdk.get()}\"",
        )
    }

    androidResources {
        @Suppress("UnstableApiUsage")
        generateLocaleConfig = true
    }

    signingConfigs {
        create("release") {
            val storePath = System.getenv("KY_RELEASE_STORE_FILE")
            if (!storePath.isNullOrBlank()) {
                storeFile = file(storePath)
                storePassword = System.getenv("KY_RELEASE_STORE_PASSWORD")
                keyAlias = System.getenv("KY_RELEASE_KEY_ALIAS")
                keyPassword = System.getenv("KY_RELEASE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".dev"
            isDebuggable = true
            isMinifyEnabled = false

            buildConfigField(type = "boolean", name = "HAS_DEBUG_MENU", value = "true")
            buildConfigField(type = "boolean", name = "HAS_LOGS_ENABLED", value = "true")
        }

        create("staging") {
            initWith(getByName("debug"))
            matchingFallbacks += listOf("debug")
            isDebuggable = true
            applicationIdSuffix = ".staging"
            manifestPlaceholders["hostedVaultHost"] = "vault.staging.krotri.app"
        }

        release {
            isDebuggable = false
            isMinifyEnabled = true
            isShrinkResources = true
            if (!System.getenv("KY_RELEASE_STORE_FILE").isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )

            buildConfigField(type = "boolean", name = "HAS_DEBUG_MENU", value = "false")
            buildConfigField(type = "boolean", name = "HAS_LOGS_ENABLED", value = "false")
        }
    }

    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applicationId = "org.kysecurity.vault"
            manifestPlaceholders["hostedVaultHost"] = "vault.krotri.app"
            manifestPlaceholders["kyBrand"] = "krotri"
            buildConfigField(type = "boolean", name = "IS_HOSTED_BRAND", value = "true")
            buildConfigField(type = "String", name = "APP_DISPLAY_NAME", value = "\"Krotri Vault\"")
        }
        create("ky") {
            dimension = "brand"
            applicationId = "org.kysecurity.kyvault"
            manifestPlaceholders["kyBrand"] = "ky"
            buildConfigField(type = "boolean", name = "IS_HOSTED_BRAND", value = "false")
            buildConfigField(type = "String", name = "APP_DISPLAY_NAME", value = "\"Ky Vault\"")
        }

        create("play") {
            dimension = "channel"
            isDefault = true
            manifestPlaceholders["kyChannel"] = "play"
            buildConfigField(type = "String", name = "DISTRIBUTION_CHANNEL", value = "\"play\"")
        }
        create("github") {
            dimension = "channel"
            manifestPlaceholders["kyChannel"] = "github"
            buildConfigField(type = "String", name = "DISTRIBUTION_CHANNEL", value = "\"github\"")
        }
        create("fdroid") {
            dimension = "channel"
            manifestPlaceholders["kyChannel"] = "fdroid"
            buildConfigField(type = "String", name = "DISTRIBUTION_CHANNEL", value = "\"fdroid\"")
        }
    }

    sourceSets {
        listOf(
            "krotriPlayDebug",
            "krotriGithubDebug",
            "krotriFdroidDebug",
            "krotriPlayStaging",
            "krotriGithubStaging",
            "krotriFdroidStaging",
        ).forEach { variant ->
            maybeCreate(variant).res.directories.add("src/krotriDebug/res")
        }
    }

    compileOptions {
        sourceCompatibility(libs.versions.jvmTarget.get())
        targetCompatibility(libs.versions.jvmTarget.get())
    }
    buildFeatures {
        buildConfig = true
        compose = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    testOptions {
        execution = "ANDROIDX_TEST_ORCHESTRATOR"
        unitTests.isIncludeAndroidResources = true
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            // The SDK that `scripts/build-sdk.sh --host-only` builds, for the tests that run it.
            it.systemProperty(
                "jna.library.path",
                rootDir.resolve(".sdk-build/sdk-internal/target/debug").path,
            )
        }
    }
    lint {
        disable += listOf(
            "MissingTranslation",
            "ExtraTranslation",
        )
    }
}

androidComponents {
    beforeVariants { variantBuilder ->
        val flavors = variantBuilder.productFlavors.toMap()
        val brand = flavors["brand"]
        val channel = flavors["channel"]
        // Krotri ships on Play, GitHub, and our own F-Droid repo; Ky self-hosted ships on F-Droid.
        // Staging buildType is restricted to hosted Krotri debug builds.
        if (brand == "ky" && (channel != "fdroid" || variantBuilder.buildType == "staging")) {
            variantBuilder.enable = false
        }
    }
    onVariants { appVariant ->
        val flavors = appVariant.productFlavors.toMap()
        val brand = flavors["brand"]
        val isStagingVariant = brand == "krotri" && appVariant.buildType == "staging"
        val hostedHost = when {
            brand != "krotri" -> ""
            isStagingVariant -> "vault.staging.krotri.app"
            else -> "vault.krotri.app"
        }
        val hostedOrigin = if (hostedHost.isNotEmpty()) "https://$hostedHost" else ""
        val hostedIssuer = when {
            brand != "krotri" -> ""
            isStagingVariant -> "https://id.staging.krotri.app"
            else -> "https://id.krotri.app"
        }
        appVariant.buildConfigFields?.put(
            "IS_STAGING",
            BuildConfigField("boolean", isStagingVariant.toString(), null),
        )
        appVariant.buildConfigFields?.put(
            "HOSTED_VAULT_HOST",
            BuildConfigField("String", "\"$hostedHost\"", null),
        )
        appVariant.buildConfigFields?.put(
            "HOSTED_VAULT_ORIGIN",
            BuildConfigField("String", "\"$hostedOrigin\"", null),
        )
        appVariant.buildConfigFields?.put(
            "HOSTED_ISSUER_ORIGIN",
            BuildConfigField("String", "\"$hostedIssuer\"", null),
        )
        if (brand == "krotri") {
            appVariant.manifestPlaceholders.put("hostedVaultHost", hostedHost)
            appVariant.hostTests.values.forEach { hostTest ->
                hostTest.manifestPlaceholders.put("hostedVaultHost", hostedHost)
            }
        }
        val applicationId = appVariant.applicationId.get()
        val flavorName = appVariant.flavorName
        appVariant
            .outputs
            .mapNotNull { it as? VariantOutputImpl }
            .forEach { output ->
                output.outputFileName.set("$applicationId-$flavorName-${appVariant.buildType}.apk")
            }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.fromTarget(libs.versions.jvmTarget.get()))
    }
}

tasks.matching { it.name.startsWith("testKrotri") && it.name.endsWith("UnitTest") }.configureEach {
    dependsOn(
        "generateKrotriPlayStagingBuildConfig",
        "processKrotriPlayStagingMainManifest",
        "generateKrotriPlayReleaseBuildConfig",
        "generateKrotriGithubReleaseBuildConfig",
        "generateKrotriFdroidReleaseBuildConfig",
        "processKrotriPlayReleaseMainManifest",
        "processKrotriGithubReleaseMainManifest",
        "processKrotriFdroidReleaseMainManifest",
        "processKyFdroidReleaseMainManifest",
    )
}

tasks.matching { it.name.startsWith("testKyFdroid") && it.name.endsWith("UnitTest") }.configureEach {
    dependsOn(
        "processKrotriPlayReleaseMainManifest",
        "processKrotriGithubReleaseMainManifest",
        "processKrotriFdroidReleaseMainManifest",
        "processKyFdroidReleaseMainManifest",
    )
}

dependencies {
    implementation(project(":authenticatorbridge"))
    implementation(project(":annotation"))
    implementation(project(":core"))
    implementation(project(":cxf"))
    implementation(project(":data"))
    implementation(project(":network"))
    implementation(project(":ui"))

    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.autofill)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.animation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material3.adaptive)
    implementation(libs.androidx.compose.runtime)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.providerevents)
    implementation(libs.androidx.hilt.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.navigation3)
    implementation(libs.androidx.navigation3.runtime)
    implementation(libs.androidx.navigation3.ui)
    ksp(libs.androidx.room3.compiler)
    implementation(libs.androidx.room3.runtime)
    implementation(libs.androidx.security.crypto)
    implementation(libs.androidx.splashscreen)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.bitwarden.sdk)
    implementation(libs.coil.coil)
    implementation(libs.coil.coil.network.okhttp)
    implementation(libs.google.hilt.android)
    ksp(libs.google.hilt.compiler)
    implementation(libs.kotlinx.collections.immutable)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization)
    implementation(platform(libs.square.okhttp.bom))
    implementation(libs.square.okhttp)
    implementation(libs.timber)

    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)

    testImplementation(testFixtures(project(":core")))
    testImplementation(testFixtures(project(":data")))
    testImplementation(testFixtures(project(":network")))
    testImplementation(testFixtures(project(":ui")))

    testImplementation(libs.androidx.compose.ui.test)
    testImplementation(libs.google.hilt.android.testing)
    testImplementation(platform(libs.junit.bom))
    testRuntimeOnly(libs.junit.platform.launcher)
    // The SDK brings JNA for Android only. The jar has the native part for the host.
    testRuntimeOnly(variantOf(libs.jna) { artifactType("jar") })
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit.vintage)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.mockk.mockk)
    testImplementation(libs.robolectric.robolectric)
    testImplementation(libs.square.turbine)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test)
    androidTestImplementation(libs.androidx.test.espresso.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.kotlinx.coroutines.test)
    androidTestUtil(libs.androidx.test.orchestrator)
    androidTestUtil(libs.androidx.test.services)
}
