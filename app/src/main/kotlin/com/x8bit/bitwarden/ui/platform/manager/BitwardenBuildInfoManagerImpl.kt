package com.x8bit.bitwarden.ui.platform.manager

import com.bitwarden.annotation.OmitFromCoverage
import com.bitwarden.core.data.manager.BuildInfoManager
import com.x8bit.bitwarden.BuildConfig

/**
 * Implementation of [BuildInfoManager] for Krotri Vault / Ky Vault.
 *
 * Every flavor is Google-free (GPL-3.0-only, no proprietary Play/Firebase/ML Kit libraries),
 * so [isFdroid] is always true to keep proprietary Google flows disabled across all channels.
 */
@OmitFromCoverage
class BitwardenBuildInfoManagerImpl : BuildInfoManager {
    override val applicationId: String
        get() = BuildConfig.APPLICATION_ID

    override val applicationName: String get() = BuildConfig.APP_DISPLAY_NAME

    override val isFdroid: Boolean
        get() = true

    override val isDevBuild: Boolean
        get() = BuildConfig.BUILD_TYPE == "debug"

    override val isReleaseBuild: Boolean
        get() = BuildConfig.BUILD_TYPE == "release"

    override val versionData: String
        get() = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"

    override val sdkData: String
        get() = BuildConfig.SDK_VERSION

    override val ciBuildInfo: String?
        get() = BuildConfig.CI_INFO.takeUnless { it.isBlank() }

    override val buildFlavorName: String
        get() = "-${BuildConfig.FLAVOR}"

    override val buildTypeName: String
        get() = when (BuildConfig.BUILD_TYPE) {
            "debug" -> "dev"
            "release" -> "prod"
            else -> BuildConfig.BUILD_TYPE
        }

    override val buildAndFlavor: String get() = "${BuildConfig.BUILD_TYPE}/${BuildConfig.FLAVOR}"
}
