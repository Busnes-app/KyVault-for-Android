package com.x8bit.bitwarden.data.platform.repository

import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.toEnvironmentUrls
import com.bitwarden.data.repository.util.toEnvironmentUrlsOrDefault
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.EnvironmentDiskSource
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.stateIn
import timber.log.Timber

/**
 * Primary implementation of [EnvironmentRepository].
 */
class EnvironmentRepositoryImpl(
    private val environmentDiskSource: EnvironmentDiskSource,
    private val authDiskSource: AuthDiskSource,
    dispatcherManager: DispatcherManager,
) : EnvironmentRepository {

    private val scope = CoroutineScope(dispatcherManager.io)

    private fun resolveEnvironment(
        preAuthUrlData: EnvironmentUrlDataJson?,
    ): Environment = when {
        preAuthUrlData != null -> preAuthUrlData.toEnvironmentUrls()
        // Existing stored accounts with null environmentUrlData belong to the legacy US server;
        // only fresh/pre-auth flows without a stored account default to the flavor's hosted server.
        authDiskSource.userState?.activeAccount != null -> Environment.Prod.Us
        else -> KyBrandConfig.defaultEnvironment()
    }

    override var environment: Environment
        get() = resolveEnvironment(environmentDiskSource.preAuthEnvironmentUrlData)
        set(value) {
            environmentDiskSource.preAuthEnvironmentUrlData = value.environmentUrlData
        }

    override val activeAccountEnvironment: Environment
        get() = authDiskSource
            .userState
            ?.activeAccount
            ?.let { it.settings.environmentUrlData.toEnvironmentUrlsOrDefault() }
            ?: environment

    override val environmentStateFlow: StateFlow<Environment> = environmentDiskSource
        .preAuthEnvironmentUrlDataFlow
        .map(::resolveEnvironment)
        .onEach { Timber.d("Current environment: ${it.type}") }
        .stateIn(
            scope = scope,
            started = SharingStarted.Lazily,
            initialValue = environment,
        )

    override fun initialize() {
        var lastActiveUserId: String? = null
        var lastAccountEnv: EnvironmentUrlDataJson? = null
        var isAppStart = true
        authDiskSource
            .userStateFlow
            .onEach { userState ->
                val wasAppStart = isAppStart
                isAppStart = false
                val activeAccount = userState?.activeAccount ?: run {
                    if (lastActiveUserId != null &&
                        KyBrandConfig.isKrotriBrand &&
                        environmentDiskSource.preAuthEnvironmentUrlData ==
                        EnvironmentUrlDataJson.DEFAULT_US
                    ) {
                        // Reset the legacy US fallback when the last account is logged out in the
                        // Krotri flavor so subsequent sign-in returns to the hosted Krotri default
                        // without clearing custom self-hosted URLs or altering the Ky flavor.
                        environmentDiskSource.preAuthEnvironmentUrlData = null
                    }
                    lastActiveUserId = null
                    lastAccountEnv = null
                    return@onEach
                }
                val activeUserId = userState.activeUserId
                val accountEnv = activeAccount.settings.environmentUrlData
                when {
                    // A signed-out account opens the sign-in screens again after a restart, so the
                    // server selected there stays selected.
                    wasAppStart &&
                        environmentDiskSource.preAuthEnvironmentUrlData != null &&
                        authDiskSource.getAccountTokens(activeUserId)?.isLoggedIn != true -> Unit

                    accountEnv != null -> {
                        // If the active account has environment data, use it as the current value.
                        // Only when the account or its server changed: any other update (such as a
                        // background sync) must not replace the server selected for adding another
                        // account.
                        if (activeUserId != lastActiveUserId || accountEnv != lastAccountEnv) {
                            environmentDiskSource.preAuthEnvironmentUrlData = accountEnv
                        }
                    }

                    activeUserId != lastActiveUserId ||
                        environmentDiskSource.preAuthEnvironmentUrlData == null -> {
                        // Switching to or initializing a stored account with null environment data
                        // preserves its legacy US server instead of keeping another account's host
                        // or falling back to a flavor default.
                        environmentDiskSource.preAuthEnvironmentUrlData =
                            EnvironmentUrlDataJson.DEFAULT_US
                    }
                }
                lastActiveUserId = activeUserId
                lastAccountEnv = accountEnv
            }
            .launchIn(scope)
    }

    override fun loadEnvironmentForEmail(userEmail: String): Boolean {
        val urls = environmentDiskSource
            .getPreAuthEnvironmentUrlDataForEmail(userEmail)
            ?: return false
        environment = urls.toEnvironmentUrls()
        return true
    }

    override fun saveEnvironmentForEmail(userEmail: String, environment: Environment) =
        environmentDiskSource
            .storePreAuthEnvironmentUrlDataForEmail(
                userEmail = userEmail,
                urls = environment.environmentUrlData,
            )
}
