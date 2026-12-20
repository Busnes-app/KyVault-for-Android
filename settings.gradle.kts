pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

@Suppress("UnstableApiUsage")
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Source-built GPL-3.0-only bitwarden-uniffi SDK (`scripts/build-sdk.sh`).
        // Never download prebuilt proprietary SDK binaries from GitHub Packages.
        maven {
            name = "KyLocalSdk"
            url = uri(layout.rootDirectory.dir("build/local-sdk-repo"))
        }
        mavenLocal()
        google()
        mavenCentral()
    }
}

rootProject.name = "KyVault"
include(
    ":annotation",
    ":app",
    ":authenticatorbridge",
    ":core",
    ":cxf",
    ":data",
    ":detekt-rules",
    ":network",
    ":ui",
)
