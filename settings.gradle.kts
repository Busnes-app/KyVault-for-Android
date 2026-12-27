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
        // Restrict KyLocalSdk and mavenLocal exclusively to this exact coordinate so neither
        // local repository can ever satisfy any other dependency, and remote repositories can
        // never satisfy the locally built SDK coordinate.
        exclusiveContent {
            forRepositories(
                maven {
                    name = "KyLocalSdk"
                    url = uri(layout.rootDirectory.dir("build/local-sdk-repo"))
                },
                mavenLocal(),
            )
            filter {
                includeVersion("com.bitwarden", "sdk-android", "4.0.0-10849-569e7756-ky.1")
            }
        }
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
