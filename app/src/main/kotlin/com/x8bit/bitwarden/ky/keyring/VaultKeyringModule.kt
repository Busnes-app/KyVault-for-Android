package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.os.SystemClock
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import dagger.Lazy
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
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
    fun provideVaultKeyringApiClient(): VaultKeyringApiClient = VaultKeyringApiClient()

    @Provides
    @Singleton
    @Suppress("LongParameterList")
    fun provideVaultKeyringFlowManager(
        apiClient: VaultKeyringApiClient,
        accountStore: VaultKeyringAccountStore,
        userKeyStore: VaultUserKeyStore,
        authDiskSource: AuthDiskSource,
        settingsDiskSource: SettingsDiskSource,
        biometricsEncryptionManager: BiometricsEncryptionManager,
        userLogoutManager: Lazy<UserLogoutManager>,
    ): VaultKeyringFlowManager = VaultKeyringFlowManager(
        apiClient = apiClient,
        accountStore = accountStore,
        userKeyStore = userKeyStore,
        elapsedRealtimeMs = SystemClock::elapsedRealtime,
        authDiskSource = authDiskSource,
        settingsDiskSource = settingsDiskSource,
        biometricsEncryptionManager = biometricsEncryptionManager,
        awaitPendingLogoutCleanup = { userId ->
            userLogoutManager.get().awaitPendingCleanup(userId = userId)
        },
    )
}
