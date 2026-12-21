package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.os.SystemClock
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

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
    fun provideKeyringLegacyUnlockRetirer(
        authDiskSource: AuthDiskSource,
        settingsDiskSource: SettingsDiskSource,
        biometricsEncryptionManager: BiometricsEncryptionManager,
    ): KeyringLegacyUnlockRetirer = KeyringLegacyUnlockRetirer(
        authDiskSource = authDiskSource,
        settingsDiskSource = settingsDiskSource,
        biometricsEncryptionManager = biometricsEncryptionManager,
    )

    @Provides
    @Singleton
    fun provideVaultKeyringAccountStore(
        @ApplicationContext context: Context,
        legacyUnlockRetirer: KeyringLegacyUnlockRetirer,
    ): VaultKeyringAccountStore = VaultKeyringAccountStore(
        context = context,
        legacyUnlockRetirer = legacyUnlockRetirer,
    )

    @Provides
    @Singleton
    fun provideVaultKeyringApiClient(): VaultKeyringApiClient = VaultKeyringApiClient()

    @Provides
    @Singleton
    fun provideVaultKeyringFlowManager(
        apiClient: VaultKeyringApiClient,
        accountStore: VaultKeyringAccountStore,
        userKeyStore: VaultUserKeyStore,
        authDiskSource: AuthDiskSource,
    ): VaultKeyringFlowManager = VaultKeyringFlowManager(
        apiClient = apiClient,
        accountStore = accountStore,
        userKeyStore = userKeyStore,
        elapsedRealtimeMs = SystemClock::elapsedRealtime,
        authDiskSource = authDiskSource,
    )
}
