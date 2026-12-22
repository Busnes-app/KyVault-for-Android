package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.os.SystemClock
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.flow.first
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
    )
}
