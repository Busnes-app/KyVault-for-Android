package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.os.SystemClock
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.toast.ToastManager
import com.bitwarden.data.manager.appstate.AppStateManager
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSource
import com.x8bit.bitwarden.data.auth.manager.UserStateManager
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import com.x8bit.bitwarden.data.platform.repository.EnvironmentRepository
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.flow.first
import java.time.Clock
import javax.inject.Singleton

/**
 * Hilt DI providers for the Android keyring subsystem.
 */
@Module
@InstallIn(SingletonComponent::class)
object VaultKeyringModule {

    @Provides
    @Singleton
    fun provideVaultUserKeyStore(
        @ApplicationContext context: Context,
    ): VaultUserKeyStore = VaultUserKeyStore(context)

    @Provides
    @Singleton
    fun provideVaultKeyringAccountStore(
        @ApplicationContext context: Context,
    ): VaultKeyringAccountStore = VaultKeyringAccountStore(context)

    @Provides
    @Singleton
    fun provideSignedInWriter(
        authDiskSource: AuthDiskSource,
        accountStore: VaultKeyringAccountStore,
    ): SignedInWriter = SignedInWriter(
        authDiskSource = authDiskSource,
        accountStore = accountStore,
    )

    @Provides
    @Singleton
    fun provideVaultKeyringLifecycleGate(): VaultKeyringLifecycleGate =
        VaultKeyringLifecycleGate()

    @Provides
    @Singleton
    fun provideVaultKeyringApiClient(): VaultKeyringApiClient = VaultKeyringApiClient()

    @Provides
    @Singleton
    @Suppress("LongParameterList")
    fun provideVaultKeyringFlowManager(
        apiClient: VaultKeyringApiClient,
        accountStore: VaultKeyringAccountStore,
        userKeyStore: VaultUserKeyStore,
        lifecycleGate: VaultKeyringLifecycleGate,
        authDiskSource: AuthDiskSource,
        settingsDiskSource: SettingsDiskSource,
        biometricsEncryptionManager: BiometricsEncryptionManager,
        vaultDiskSource: VaultDiskSource,
        passwordHistoryDiskSource: PasswordHistoryDiskSource,
    ): VaultKeyringFlowManager = VaultKeyringFlowManager(
        apiClient = apiClient,
        accountStore = accountStore,
        userKeyStore = userKeyStore,
        elapsedRealtimeMs = SystemClock::elapsedRealtime,
        authDiskSource = authDiskSource,
        settingsDiskSource = settingsDiskSource,
        biometricsEncryptionManager = biometricsEncryptionManager,
        purgeLocalVaultData = { userId ->
            passwordHistoryDiskSource.clearPasswordHistories(userId = userId)
            vaultDiskSource.deleteVaultData(userId = userId)
            vaultDiskSource.isVaultDataEmpty(userId = userId) &&
                passwordHistoryDiskSource.getPasswordHistoriesForUser(userId = userId)
                    .first()
                    .isEmpty()
        },
        lifecycleGate = lifecycleGate,
    )

    @Provides
    @Singleton
    @Suppress("LongParameterList")
    fun provideVaultAccessCheck(
        @ApplicationContext context: Context,
        authDiskSource: AuthDiskSource,
        authRepository: AuthRepository,
        accountStore: VaultKeyringAccountStore,
        appStateManager: AppStateManager,
        toastManager: ToastManager,
        dispatcherManager: DispatcherManager,
        apiClient: VaultKeyringApiClient,
    ): VaultAccessCheck = VaultAccessCheck(
        authDiskSource = authDiskSource,
        authRepository = authRepository,
        accountStore = accountStore,
        appStateManager = appStateManager,
        toastManager = toastManager,
        schedule = WorkManagerAccessCheckSchedule(context = context),
        dispatcherManager = dispatcherManager,
        requestStatus = { apiClient.hostedDeviceStatus(refreshToken = it) },
    )

    @Provides
    @Singleton
    fun provideVaultAppLinksPreflightClient(
        @ApplicationContext context: Context,
    ): VaultAppLinksPreflightClient = DefaultVaultAppLinksPreflightClient(appContext = context)

    @Provides
    @Singleton
    @Suppress("LongParameterList")
    fun provideVaultKeyringSignInCoordinator(
        flowManager: VaultKeyringFlowManager,
        apiClient: VaultKeyringApiClient,
        accountStore: VaultKeyringAccountStore,
        userKeyStore: VaultUserKeyStore,
        lifecycleGate: VaultKeyringLifecycleGate,
        authDiskSource: AuthDiskSource,
        authSdkSource: AuthSdkSource,
        vaultSdkSource: VaultSdkSource,
        environmentRepository: EnvironmentRepository,
        settingsRepository: SettingsRepository,
        userStateManager: UserStateManager,
        vaultRepository: VaultRepository,
        dispatcherManager: DispatcherManager,
        clock: Clock,
    ): VaultKeyringSignInCoordinator = VaultKeyringSignInCoordinator(
        flowManager = flowManager,
        apiClient = apiClient,
        accountStore = accountStore,
        userKeyStore = userKeyStore,
        authDiskSource = authDiskSource,
        authSdkSource = authSdkSource,
        vaultSdkSource = vaultSdkSource,
        accountKeysCheck = SdkAccountKeysCheck(dispatcherManager = dispatcherManager),
        environmentRepository = environmentRepository,
        settingsRepository = settingsRepository,
        userStateManager = userStateManager,
        vaultRepository = vaultRepository,
        dispatcherManager = dispatcherManager,
        clock = clock,
        lifecycleGate = lifecycleGate,
    )
}

/** [VaultKeyringApiClient.deviceStatus] of Krotri's server, the only one with keyring accounts. */
internal fun VaultKeyringApiClient.hostedDeviceStatus(
    refreshToken: String,
    limitMs: Long = VaultKeyringApiClient.DEVICE_STATUS_LIMIT_MS,
): VaultKeyringApiClient.DeviceStatus? = deviceStatus(
    origin = BuildConfig.HOSTED_VAULT_ORIGIN,
    refreshToken = refreshToken,
    limitMs = limitMs,
)
