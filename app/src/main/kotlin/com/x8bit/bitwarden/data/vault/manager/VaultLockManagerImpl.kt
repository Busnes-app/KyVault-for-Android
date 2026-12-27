package com.x8bit.bitwarden.data.vault.manager

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import com.bitwarden.core.InitOrgCryptoRequest
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.realtime.RealtimeManager
import com.bitwarden.core.data.repository.error.MissingPropertyException
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.core.data.util.concurrentMapOf
import com.bitwarden.core.data.util.flatMap
import com.bitwarden.crypto.HashPurpose
import com.bitwarden.crypto.Kdf
import com.bitwarden.data.manager.appstate.AppStateManager
import com.bitwarden.data.manager.appstate.model.AppCreationState
import com.bitwarden.data.manager.appstate.model.AppForegroundState
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.ForcePasswordResetReason
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSource
import com.x8bit.bitwarden.data.auth.manager.KdfManager
import com.x8bit.bitwarden.data.auth.manager.TrustedDeviceManager
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.repository.model.UpdateKdfMinimumsResult
import com.x8bit.bitwarden.data.auth.repository.util.activeUserIdChangesFlow
import com.x8bit.bitwarden.data.auth.repository.util.toSdkParams
import com.x8bit.bitwarden.data.auth.repository.util.updateForcePasswordReset
import com.x8bit.bitwarden.data.auth.repository.util.userSwitchingChangesFlow
import com.x8bit.bitwarden.data.platform.error.NoActiveUserException
import com.x8bit.bitwarden.data.platform.manager.keyrotation.KeyRotationManager
import com.x8bit.bitwarden.data.platform.manager.policy.PasswordPolicyManager
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import com.x8bit.bitwarden.data.vault.manager.model.VaultStateEvent
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockData
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.data.vault.repository.model.onVaultUnlockError
import com.x8bit.bitwarden.data.vault.repository.util.logTag
import com.x8bit.bitwarden.data.vault.repository.util.password
import com.x8bit.bitwarden.data.vault.repository.util.statusFor
import com.x8bit.bitwarden.data.vault.repository.util.toV2UpgradeToken
import com.x8bit.bitwarden.data.vault.repository.util.toVaultUnlockResult
import com.x8bit.bitwarden.data.vault.repository.util.update
import com.x8bit.bitwarden.ky.crypto.unsupportedOrNull
import com.x8bit.bitwarden.ky.keyring.KeyringVerifiedUserKey
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountPolicy
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.VaultKeyringUuid
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import com.x8bit.bitwarden.ky.keyring.isAccountOnPhone
import com.x8bit.bitwarden.ky.keyring.requiresV2AccountKeys
import com.x8bit.bitwarden.ky.keyring.writeIfOnPhone
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.onCompletion
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * The number of times a user may fail to unlock before they are automatically logged out.
 */
private const val MAXIMUM_INVALID_UNLOCK_ATTEMPTS = 5

/**
 * Primary implementation [VaultLockManager].
 */
@Suppress("TooManyFunctions", "LongParameterList")
internal class VaultLockManagerImpl(
    private val clock: Clock,
    private val realtimeManager: RealtimeManager,
    private val authDiskSource: AuthDiskSource,
    private val authSdkSource: AuthSdkSource,
    private val vaultSdkSource: VaultSdkSource,
    private val settingsRepository: SettingsRepository,
    private val appStateManager: AppStateManager,
    private val userLogoutManager: UserLogoutManager,
    private val trustedDeviceManager: TrustedDeviceManager,
    private val kdfManager: KdfManager,
    private val pinProtectedUserKeyManager: PinProtectedUserKeyManager,
    private val passwordPolicyManager: PasswordPolicyManager,
    private val keyRotationManager: KeyRotationManager,
    dispatcherManager: DispatcherManager,
    context: Context,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore? = null,
    private val vaultUserKeyStore: VaultUserKeyStore? = null,
    private val lifecycleGate: VaultKeyringLifecycleGate,
) : VaultLockManager {
    private val unconfinedScope = CoroutineScope(dispatcherManager.unconfined)
    private val ioScope = CoroutineScope(dispatcherManager.io)

    /**
     * This [Map] tracks all active timeout [Job]s that are running and their associated data using
     * the user ID as the key.
     */
    private val userIdTimerJobMap: MutableMap<String, TimeoutJobData> = concurrentMapOf()

    private val userState: UserStateJson? get() = authDiskSource.userState
    private val activeUserId: String? get() = userState?.activeUserId

    private val mutableVaultUnlockDataStateFlow =
        MutableStateFlow<List<VaultUnlockData>>(emptyList())
    private val mutableVaultStateEventSharedFlow = bufferedMutableSharedFlow<VaultStateEvent>()

    override val vaultUnlockDataStateFlow: StateFlow<List<VaultUnlockData>>
        get() = mutableVaultUnlockDataStateFlow.asStateFlow()

    @OptIn(ExperimentalCoroutinesApi::class)
    override val isActiveUserUnlockingFlow: StateFlow<Boolean>
        get() = authDiskSource
            .activeUserIdChangesFlow
            .flatMapLatest { activeUserId ->
                vaultUnlockDataStateFlow.map { vaultUnlockData ->
                    vaultUnlockData.any {
                        it.userId == activeUserId && it.status == VaultUnlockData.Status.UNLOCKING
                    }
                }
            }
            .distinctUntilChanged()
            .stateIn(
                scope = unconfinedScope,
                started = SharingStarted.Lazily,
                initialValue = mutableVaultUnlockDataStateFlow.value.any {
                    it.userId == activeUserId && it.status == VaultUnlockData.Status.UNLOCKING
                },
            )

    override val vaultStateEventFlow: Flow<VaultStateEvent>
        get() = mutableVaultStateEventSharedFlow.asSharedFlow()

    override var isFromLockFlow: Boolean = false

    init {
        observeAppCreationChanges()
        observeAppForegroundChanges()
        observeUserSwitchingChanges()
        observeVaultTimeoutChanges()
        observeUserLogoutResults()
        observeAccessTime()
        context.registerReceiver(
            ScreenStateBroadcastReceiver(),
            IntentFilter(Intent.ACTION_SCREEN_ON),
        )
    }

    override fun isVaultUnlocked(userId: String): Boolean =
        hasUnlockedStatus(userId = userId) && !lockVaultIfAccessPaused(userId = userId)

    private fun hasUnlockedStatus(userId: String): Boolean =
        mutableVaultUnlockDataStateFlow.value.statusFor(userId) == VaultUnlockData.Status.UNLOCKED

    override fun isVaultUnlocking(userId: String): Boolean =
        mutableVaultUnlockDataStateFlow.value.statusFor(userId) == VaultUnlockData.Status.UNLOCKING

    override fun lockVault(userId: String, isUserInitiated: Boolean) {
        isFromLockFlow = isUserInitiated
        setVaultToLocked(userId = userId)
    }

    override fun lockVaultForCurrentUser(isUserInitiated: Boolean) {
        activeUserId?.let {
            lockVault(
                userId = it,
                isUserInitiated = isUserInitiated,
            )
        }
    }

    override suspend fun unlockVault(
        accountCryptographicState: WrappedAccountCryptographicState,
        userId: String,
        email: String,
        kdf: Kdf,
        initUserCryptoMethod: InitUserCryptoMethod,
        organizationKeys: Map<String, String>?,
    ): VaultUnlockResult = withContext(context = NonCancellable) {
        if (isKeyringOrCorruptedAccount(userId = userId)) {
            return@withContext VaultUnlockResult.InvalidStateError(
                error = IllegalStateException(
                    "Keyring accounts must unlock with a verified keyring key.",
                ),
            )
        }
        if (authDiskSource.requiresV2AccountKeys(userId = userId) &&
            accountCryptographicState !is WrappedAccountCryptographicState.V2
        ) {
            return@withContext incompleteAccountKeysError()
        }
        initializeVaultCrypto(
            accountCryptographicState = accountCryptographicState,
            userId = userId,
            email = email,
            kdf = kdf,
            initUserCryptoMethod = initUserCryptoMethod,
            organizationKeys = organizationKeys,
            isKeyringUnlock = false,
        )
    }

    override suspend fun unlockVaultWithKeyringKey(
        accountCryptographicState: WrappedAccountCryptographicState,
        userId: String,
        email: String,
        kdf: Kdf,
        verifiedKey: KeyringVerifiedUserKey,
        organizationKeys: Map<String, String>?,
        isStillCurrent: () -> Boolean,
    ): VaultUnlockResult = withContext(context = NonCancellable) {
        if (!isStillCurrent()) {
            return@withContext VaultUnlockResult.InvalidStateError(
                error = IllegalStateException("Keyring unlock request is no longer current."),
            )
        }
        val kind = vaultKeyringAccountStore?.getAccountKind(userId)
        val validOwner = VaultKeyringUuid.equalsCanonical(verifiedKey.vaultUserUuid, userId) &&
            (kind == null || kind.issuer == verifiedKey.issuer) &&
            (vaultKeyringAccountStore == null || kind != null)
        if (!validOwner) {
            return@withContext VaultUnlockResult.InvalidStateError(
                error = IllegalStateException(
                    "Verified keyring key does not match a valid keyring account record.",
                ),
            )
        }
        if (accountCryptographicState !is WrappedAccountCryptographicState.V2) {
            return@withContext incompleteAccountKeysError()
        }
        initializeVaultCrypto(
            accountCryptographicState = accountCryptographicState,
            userId = userId,
            email = email,
            kdf = kdf,
            initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey(
                decryptedUserKey = verifiedKey.encodeForSdk(),
            ),
            organizationKeys = organizationKeys,
            isKeyringUnlock = true,
            isStillCurrent = isStillCurrent,
        )
    }

    private fun incompleteAccountKeysError() = VaultUnlockResult.InvalidStateError(
        error = IllegalStateException("This account only opens with complete V2 account keys."),
    )

    @Suppress("LongParameterList")
    private suspend fun initializeVaultCrypto(
        accountCryptographicState: WrappedAccountCryptographicState,
        userId: String,
        email: String,
        kdf: Kdf,
        initUserCryptoMethod: InitUserCryptoMethod,
        organizationKeys: Map<String, String>?,
        isKeyringUnlock: Boolean,
        isStillCurrent: () -> Boolean = { true },
    ): VaultUnlockResult =
        flow {
            // Not a wrong password, so it doesn't count as an attempt and never signs out.
            initUserCryptoMethod.unsupportedOrNull(accountKdf = kdf)?.let {
                emit(VaultUnlockResult.GenericError(error = it))
                return@flow
            }
            val unlockSnapshot = setVaultToUnlockingAndSnapshotEpoch(userId = userId)
            val wasLoggedInAtStart = !isUserLoggedOut(userId = userId)
            emit(
                vaultSdkSource
                    .initializeCrypto(
                        userId = userId,
                        request = InitUserCryptoRequest(
                            accountCryptographicState = accountCryptographicState,
                            kdfParams = kdf,
                            email = email,
                            method = initUserCryptoMethod,
                            userId = userId,
                            upgradeToken = authDiskSource
                                .getV2UpgradeToken(userId = userId)
                                ?.takeUnless {
                                    isKeyringUnlock ||
                                        authDiskSource.requiresV2AccountKeys(userId = userId)
                                }
                                ?.toV2UpgradeToken(),
                        ),
                    )
                    .flatMap { result ->
                        // Initialize the SDK for organizations if necessary
                        if (organizationKeys != null && result is InitializeCryptoResult.Success) {
                            vaultSdkSource.initializeOrganizationCrypto(
                                userId = userId,
                                request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                            )
                        } else {
                            result.asSuccess()
                        }
                    }
                    .fold(
                        onFailure = {
                            onUnlockError(
                                userId = userId,
                                initUserCryptoMethod = initUserCryptoMethod,
                            )
                            VaultUnlockResult.GenericError(error = it)
                        },
                        onSuccess = { initializeCryptoResult ->
                            completeInitializeVaultCrypto(
                                initializeCryptoResult = initializeCryptoResult,
                                userId = userId,
                                initUserCryptoMethod = initUserCryptoMethod,
                                isKeyringUnlock = isKeyringUnlock,
                                unlockSnapshot = unlockSnapshot,
                                wasLoggedInAtStart = wasLoggedInAtStart,
                                isStillCurrent = isStillCurrent,
                            )
                        },
                    ),
            )
        }
            .onCompletion { setVaultToNotUnlocking(userId = userId) }
            .first()

    @Suppress("LongParameterList")
    private suspend fun completeInitializeVaultCrypto(
        initializeCryptoResult: InitializeCryptoResult,
        userId: String,
        initUserCryptoMethod: InitUserCryptoMethod,
        isKeyringUnlock: Boolean,
        unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot,
        wasLoggedInAtStart: Boolean,
        isStillCurrent: () -> Boolean,
    ): VaultUnlockResult {
        val unlockResult = initializeCryptoResult.toVaultUnlockResult()
        if (unlockResult is VaultUnlockResult.Success) {
            val published = onUnlockSuccess(
                userId = userId,
                initUserCryptoMethod = initUserCryptoMethod,
                isKeyringUnlock = isKeyringUnlock,
                unlockSnapshot = unlockSnapshot,
                wasLoggedInAtStart = wasLoggedInAtStart,
                isStillCurrent = isStillCurrent,
            )
            return if (published) {
                unlockResult
            } else {
                VaultUnlockResult.InvalidStateError(
                    error = IllegalStateException("Vault unlock request is no longer current."),
                )
            }
        }
        return unlockResult.onVaultUnlockError {
            onUnlockError(
                userId = userId,
                initUserCryptoMethod = initUserCryptoMethod,
            )
        }
    }

    private fun onUnlockError(
        userId: String,
        initUserCryptoMethod: InitUserCryptoMethod,
    ) {
        Timber.d("[Auth] Vault unlock failed, method: %s", initUserCryptoMethod.logTag)
        incrementInvalidUnlockCount(userId = userId)
    }

    @Suppress("LongParameterList")
    private suspend fun onUnlockSuccess(
        userId: String,
        initUserCryptoMethod: InitUserCryptoMethod,
        isKeyringUnlock: Boolean,
        unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot,
        wasLoggedInAtStart: Boolean,
        isStillCurrent: () -> Boolean,
    ): Boolean {
        val validBeforeSideEffects = lifecycleGate.withGate {
            if (!isUnlockValidInsideGate(
                    userId = userId,
                    unlockSnapshot = unlockSnapshot,
                    isKeyringUnlock = isKeyringUnlock,
                    wasLoggedInAtStart = wasLoggedInAtStart,
                    isStillCurrent = isStillCurrent,
                )
            ) {
                vaultSdkSource.clearCrypto(userId = userId)
                mutableVaultUnlockDataStateFlow.update { it.update(userId, null) }
                false
            } else {
                true
            }
        }
        if (!validBeforeSideEffects) {
            return false
        }
        Timber.d("[Auth] Vault unlocked, method: %s", initUserCryptoMethod.logTag)
        val isKeyring = isKeyringUnlock || isKeyringOrCorruptedAccount(userId = userId)
        processMasterPassword(initUserCryptoMethod = initUserCryptoMethod, userId = userId)
        clearInvalidUnlockCount(userId = userId)
        if (!isKeyring) {
            trustedDeviceManager.trustThisDeviceIfNecessary(userId = userId)
        }
        updateKdfIfNeeded(userId = userId, initUserCryptoMethod = initUserCryptoMethod)
        if (!isKeyring) {
            pinProtectedUserKeyManager.migratePinProtectedUserKeyIfNeeded(userId = userId)
        }
        if (!setVaultToUnlocked(
                userId = userId,
                unlockSnapshot = unlockSnapshot,
                isKeyringUnlock = isKeyringUnlock,
                wasLoggedInAtStart = wasLoggedInAtStart,
                isStillCurrent = isStillCurrent,
            )
        ) {
            return false
        }
        if (!isKeyring) {
            keyRotationManager.rotateAutoUnlockKey(userId = userId)
        }
        keyRotationManager.rotateAuthenticatorSyncKey(userId = userId)
        return true
    }

    /**
     * Hashes a password and stores it as the master password hash for a given user.
     * The password is also validated against any stored Master Password policies.
     */
    private suspend fun processMasterPassword(
        initUserCryptoMethod: InitUserCryptoMethod,
        userId: String,
    ) {
        (initUserCryptoMethod as? InitUserCryptoMethod.MasterPasswordUnlock)?.let {
            // Save the master password hash.
            authSdkSource
                .hashPassword(
                    salt = it.masterPasswordUnlock.salt,
                    password = it.password,
                    kdf = it.masterPasswordUnlock.kdf,
                    purpose = HashPurpose.LOCAL_AUTHORIZATION,
                )
                .onSuccess { passwordHash ->
                    authDiskSource.storeMasterPasswordHash(
                        userId = userId,
                        passwordHash = passwordHash,
                    )
                }

            // If there is currently no forcePasswordResetReason, then we want to check to see if
            // the password is strong enough based on known policies.
            if (userState?.accounts[userId]?.profile?.forcePasswordResetReason == null &&
                !passwordPolicyManager.validatePasswordAgainstPolicies(it.password, false)
            ) {
                authDiskSource.userState = userState?.updateForcePasswordReset(
                    userId = userId,
                    reason = ForcePasswordResetReason.WEAK_MASTER_PASSWORD_ON_LOGIN,
                )
            }
        }
    }

    override suspend fun waitUntilUnlocked(userId: String) {
        vaultUnlockDataStateFlow
            .map { vaultUnlockDataList ->
                // Get the list of currently-unlocked vaults and map them to user IDs.
                vaultUnlockDataList
                    .filter { it.status == VaultUnlockData.Status.UNLOCKED }
                    .map { it.userId }
            }
            .first { unlockedUserIds -> userId in unlockedUserIds }
    }

    override suspend fun syncVaultState(userId: String) {
        // There is no proper way to query if the vault is actually unlocked or not but we can
        // attempt to retrieve the user encryption key. If it fails, then the vault is locked and
        // if it succeeds, then the vault is unlocked.
        vaultSdkSource
            .getUserEncryptionKey(userId = userId)
            .fold(
                onFailure = { setVaultToLocked(userId = userId) },
                onSuccess = { setVaultToUnlocked(userId = userId) },
            )
    }

    /**
     * Increments the stored invalid unlock count for the given [userId] and automatically logs out
     * if this new value is greater than [MAXIMUM_INVALID_UNLOCK_ATTEMPTS].
     */
    private fun incrementInvalidUnlockCount(userId: String) {
        var invalidUnlockAttempts = 0
        // An attempt that ends after a sign-out counts for nothing.
        lifecycleGate.writeIfOnPhone(authDiskSource, userId) {
            invalidUnlockAttempts =
                (authDiskSource.getInvalidUnlockAttempts(userId = userId) ?: 0) + 1
            authDiskSource.storeInvalidUnlockAttempts(
                userId = userId,
                invalidUnlockAttempts = invalidUnlockAttempts,
            )
        }

        if (invalidUnlockAttempts >= MAXIMUM_INVALID_UNLOCK_ATTEMPTS) {
            userLogoutManager.logout(userId = userId, reason = LogoutReason.TooManyUnlockAttempts)
        }
    }

    private fun clearInvalidUnlockCount(userId: String) {
        authDiskSource.storeInvalidUnlockAttempts(
            userId = userId,
            invalidUnlockAttempts = null,
        )
    }

    @Suppress("ReturnCount")
    private fun isUnlockValidInsideGate(
        userId: String,
        unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot?,
        isKeyringUnlock: Boolean,
        wasLoggedInAtStart: Boolean,
        isStillCurrent: () -> Boolean,
    ): Boolean {
        if (unlockSnapshot != null && !lifecycleGate.isUnlockCurrent(unlockSnapshot)) {
            return false
        }
        if (vaultKeyringAccountStore?.accessPause(userId) != null) {
            return false
        }
        if (isKeyringUnlock) {
            val currentUserState = authDiskSource.userState
            val accountPresent = currentUserState?.accounts?.keys?.any {
                VaultKeyringUuid.equalsCanonical(it, userId)
            } == true
            if (!accountPresent ||
                !VaultKeyringUuid.equalsCanonical(currentUserState.activeUserId, userId)
            ) {
                return false
            }
            if (wasLoggedInAtStart && isUserLoggedOut(userId = userId)) {
                return false
            }
            if (vaultKeyringAccountStore != null &&
                !vaultKeyringAccountStore.hasValidKindRecord(userId)
            ) {
                return false
            }
        }
        return isStillCurrent()
    }

    private fun setVaultToUnlocked(
        userId: String,
        unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot? = null,
        isKeyringUnlock: Boolean = false,
        wasLoggedInAtStart: Boolean = false,
        isStillCurrent: () -> Boolean = { true },
    ): Boolean {
        val wasVaultUnlocked = lifecycleGate.withGate {
            if (!isUnlockValidInsideGate(
                    userId = userId,
                    unlockSnapshot = unlockSnapshot,
                    isKeyringUnlock = isKeyringUnlock,
                    wasLoggedInAtStart = wasLoggedInAtStart,
                    isStillCurrent = isStillCurrent,
                )
            ) {
                vaultSdkSource.clearCrypto(userId = userId)
                mutableVaultUnlockDataStateFlow.update { it.update(userId, null) }
                return@withGate null
            }
            val alreadyUnlocked = hasUnlockedStatus(userId = userId)
            mutableVaultUnlockDataStateFlow.update {
                it.update(userId, VaultUnlockData.Status.UNLOCKED)
            }
            alreadyUnlocked
        } ?: return false
        // If we are unlocking an account with a timeout of Never, we should make sure to store the
        // auto-unlock key.
        storeUserAutoUnlockKeyIfNecessary(userId = userId)
        if (!wasVaultUnlocked) {
            mutableVaultStateEventSharedFlow.tryEmit(VaultStateEvent.Unlocked(userId = userId))
        }
        return true
    }

    private fun setVaultToLocked(userId: String) {
        val wasVaultLocked = lifecycleGate.withGate {
            lifecycleGate.bumpVaultLockedInsideGate(userId)
            val alreadyLocked = !hasUnlockedStatus(userId = userId) &&
                !isVaultUnlocking(userId = userId)
            vaultSdkSource.clearCrypto(userId = userId)
            mutableVaultUnlockDataStateFlow.update {
                it.update(userId, null)
            }
            // Also for an account that isn't on the phone: a sign-in that failed can leave one.
            authDiskSource.storeUserAutoUnlockKey(
                userId = userId,
                userAutoUnlockKey = null,
            )
            if (!alreadyLocked && authDiskSource.isAccountOnPhone(userId = userId)) {
                authDiskSource.storeLastLockTimestamp(
                    userId = userId,
                    lastLockTimestamp = clock.instant(),
                )
            }
            alreadyLocked
        }
        if (!wasVaultLocked) {
            mutableVaultStateEventSharedFlow.tryEmit(VaultStateEvent.Locked(userId = userId))
        }
    }

    private fun setVaultToUnlockingAndSnapshotEpoch(
        userId: String,
    ): VaultKeyringLifecycleGate.UnlockSnapshot = lifecycleGate.withGate {
        val snapshot = lifecycleGate.captureUnlockSnapshot(userId)
        mutableVaultUnlockDataStateFlow.update {
            it.update(userId, VaultUnlockData.Status.UNLOCKING)
        }
        snapshot
    }

    private fun setVaultToNotUnlocking(userId: String) {
        val status = mutableVaultUnlockDataStateFlow.value.statusFor(userId)
        if (status != VaultUnlockData.Status.UNLOCKING) return
        mutableVaultUnlockDataStateFlow.update {
            it.update(userId, null)
        }
    }

    private fun storeUserAutoUnlockKeyIfNecessary(userId: String) {
        if (isKeyringOrCorruptedAccount(userId = userId)) {
            authDiskSource.storeUserAutoUnlockKey(userId = userId, userAutoUnlockKey = null)
            return
        }
        val vaultTimeout = settingsRepository.getVaultTimeoutStateFlow(userId = userId).value
        if (vaultTimeout == VaultTimeout.Never &&
            authDiskSource.getUserAutoUnlockKey(userId = userId) == null
        ) {
            unconfinedScope.launch {
                vaultSdkSource
                    .getUserEncryptionKey(userId = userId)
                    .getOrNull()
                    ?.let {
                        authDiskSource.storeUserAutoUnlockKey(
                            userId = userId,
                            userAutoUnlockKey = it,
                        )
                    }
            }
        }
    }

    private fun observeAppCreationChanges() {
        var isFirstCreated = true
        appStateManager
            .appCreatedStateFlow
            .onEach { appCreationState ->
                when (appCreationState) {
                    is AppCreationState.Created -> {
                        handleOnCreated(
                            createdForAutofill = appCreationState.isAutoFill,
                            isFirstCreated = isFirstCreated,
                        )
                        isFirstCreated = false
                        rereadAccountTokens()
                    }

                    AppCreationState.Destroyed -> Unit
                }
            }
            .launchIn(unconfinedScope)
    }

    private fun handleOnCreated(
        createdForAutofill: Boolean,
        isFirstCreated: Boolean,
    ) {
        val userId = activeUserId ?: return
        checkForVaultTimeout(
            userId = userId,
            checkTimeoutReason = CheckTimeoutReason.AppCreated(
                firstTimeCreation = isFirstCreated,
                createdForAutofill = createdForAutofill,
            ),
        )
    }

    private fun observeAppForegroundChanges() {
        appStateManager
            .appForegroundStateFlow
            .onEach { appForegroundState ->
                when (appForegroundState) {
                    AppForegroundState.BACKGROUNDED -> {
                        handleOnBackground()
                    }

                    AppForegroundState.FOREGROUNDED -> handleOnForeground()
                }
            }
            .launchIn(unconfinedScope)
    }

    private fun handleOnBackground() {
        val userId = activeUserId ?: return
        checkForVaultTimeout(
            userId = userId,
            checkTimeoutReason = CheckTimeoutReason.AppBackgrounded,
        )
    }

    private fun rereadAccountTokens() {
        ioScope.launch { authDiskSource.rereadAccountTokens() }
    }

    private fun handleOnForeground() {
        rereadAccountTokens()
        lockVaultsWithPausedAccess()
        val userId = activeUserId ?: return
        userIdTimerJobMap.remove(key = userId)?.job?.cancel()
    }

    private fun observeUserSwitchingChanges() {
        authDiskSource
            .userSwitchingChangesFlow
            .onEach { userSwitchingData ->
                val previousActiveUserId = userSwitchingData.previousActiveUserId
                val currentActiveUserId = userSwitchingData.currentActiveUserId
                if (previousActiveUserId != null && currentActiveUserId != null) {
                    handleUserSwitch(
                        previousActiveUserId = previousActiveUserId,
                        currentActiveUserId = currentActiveUserId,
                    )
                }
            }
            .launchIn(unconfinedScope)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun observeVaultTimeoutChanges() {
        authDiskSource
            .userStateFlow
            .map { userState -> userState?.accounts?.keys.orEmpty() }
            .distinctUntilChanged()
            .flatMapLatest { userIds ->
                userIds
                    .map { userId -> vaultTimeoutChangesForUserFlow(userId = userId) }
                    .merge()
            }
            .launchIn(ioScope)
    }

    private fun observeUserLogoutResults() {
        userLogoutManager
            .logoutEventFlow
            .onEach {
                setVaultToLocked(it.loggedOutUserId)
            }
            .launchIn(unconfinedScope)
    }

    /**
     * Locks each open vault at the moment its time without the server is over. [delay] runs late
     * while the phone sleeps, so every way into the vault checks this as well.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    private fun observeAccessTime() {
        val store = vaultKeyringAccountStore ?: return
        mutableVaultUnlockDataStateFlow
            .map { data ->
                data.filter { it.status == VaultUnlockData.Status.UNLOCKED }.map { it.userId }
            }
            .distinctUntilChanged()
            .flatMapLatest { userIds ->
                userIds
                    .map { userId ->
                        flow<Unit> {
                            // A success in the meantime gives more time, so look again each time.
                            while (!lockVaultIfAccessPaused(userId = userId)) {
                                delay(timeMillis = store.accessTimeLeftMs(userId) ?: return@flow)
                            }
                        }
                    }
                    .merge()
            }
            .launchIn(unconfinedScope)
    }

    private fun lockVaultsWithPausedAccess() {
        mutableVaultUnlockDataStateFlow.value.forEach { lockVaultIfAccessPaused(it.userId) }
    }

    /** Locks the vault of [userId] and returns `true` if access to it is paused. */
    private fun lockVaultIfAccessPaused(userId: String): Boolean {
        if (vaultKeyringAccountStore?.accessPause(userId) == null) return false
        setVaultToLocked(userId = userId)
        return true
    }

    private fun vaultTimeoutChangesForUserFlow(userId: String) =
        settingsRepository
            .getVaultTimeoutStateFlow(userId = userId)
            .onEach { vaultTimeout ->
                handleUserAutoUnlockChanges(
                    userId = userId,
                    vaultTimeout = vaultTimeout,
                )
            }

    private suspend fun handleUserAutoUnlockChanges(
        userId: String,
        vaultTimeout: VaultTimeout,
    ) {
        if (isKeyringOrCorruptedAccount(userId = userId)) {
            authDiskSource.storeUserAutoUnlockKey(
                userId = userId,
                userAutoUnlockKey = null,
            )
            return
        }
        if (vaultTimeout != VaultTimeout.Never) {
            // Clear the user encryption keys
            authDiskSource.storeUserAutoUnlockKey(
                userId = userId,
                userAutoUnlockKey = null,
            )
            return
        }

        if (isVaultUnlocked(userId = userId)) {
            // Get and save the key if necessary
            val userAutoUnlockKey = vaultSdkSource
                .getUserEncryptionKey(userId = userId)
                .getOrNull()
            authDiskSource.storeUserAutoUnlockKey(
                userId = userId,
                userAutoUnlockKey = userAutoUnlockKey,
            )
        } else {
            // Retrieve the key. If non-null, unlock the user
            authDiskSource.getUserAutoUnlockKey(userId = userId)?.let {
                unlockVaultForUser(
                    userId = userId,
                    initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey(
                        decryptedUserKey = it,
                    ),
                )
            }
        }
    }

    /**
     * Handles any vault timeout actions that may need to be performed for the given
     * [previousActiveUserId] and [currentActiveUserId] during an account switch.
     */
    private fun handleUserSwitch(
        previousActiveUserId: String,
        currentActiveUserId: String,
    ) {
        // Synchronously compare observed active account against the gate's owned active account:
        // matching transitions were already recorded by the committing or direct path; unmatched
        // transitions matching disk state are external switches and raise switch epochs.
        lifecycleGate.withGate {
            lifecycleGate.onObservedUserSwitchInsideGate(
                previousUserId = previousActiveUserId,
                observedNewUserId = currentActiveUserId,
                actualDiskActiveUserId = authDiskSource.userState?.activeUserId,
            )
        }
        // Make sure to clear the now-active user's timeout job.
        userIdTimerJobMap.remove(key = currentActiveUserId)?.job?.cancel()
        // Check if the user's timeout action should be performed as we switch away.
        checkForVaultTimeout(
            userId = previousActiveUserId,
            checkTimeoutReason = CheckTimeoutReason.UserChanged,
        )
    }

    /**
     * Checks the current [VaultTimeout] for the given [userId]. If the given timeout value has
     * been exceeded, the [VaultTimeoutAction] for the given user will be performed.
     */
    private fun checkForVaultTimeout(
        userId: String,
        checkTimeoutReason: CheckTimeoutReason,
    ) {
        // Check if the user is already logged out. If this is the case no need to check timeout.
        // This is required in the case that an account has been "soft logged out" and has an
        // immediate time interval timeout. Without this check it would be automatically switch
        // the active user back to an authenticated user if one exists.
        if (isUserLoggedOut(userId = userId)) return
        val rawVaultTimeout = settingsRepository.getVaultTimeoutStateFlow(userId = userId).value
        val vaultTimeout = if (isKeyringOrCorruptedAccount(userId = userId) &&
            rawVaultTimeout == VaultTimeout.Never
        ) {
            VaultTimeout.FifteenMinutes
        } else {
            rawVaultTimeout
        }
        val vaultTimeoutAction = settingsRepository
            .getVaultTimeoutActionStateFlow(userId = userId)
            .value

        when (vaultTimeout) {
            VaultTimeout.Never -> {
                // No action to take for Never timeout.
                return
            }

            VaultTimeout.OnAppRestart -> {
                // If this is an app restart, trigger the timeout action; otherwise ignore.
                if (checkTimeoutReason is CheckTimeoutReason.AppCreated) {
                    // We need to check the timeout action on the first time creation no matter what
                    // for all subsequent creations we should check if this is for autofill and
                    // and if it is we skip checking the timeout action.
                    if (
                        checkTimeoutReason.firstTimeCreation ||
                        !checkTimeoutReason.createdForAutofill
                    ) {
                        handleTimeoutAction(
                            userId = userId,
                            vaultTimeoutAction = vaultTimeoutAction,
                        )
                    }
                }
            }

            else -> {
                when (checkTimeoutReason) {
                    // Always preform the timeout action on app restart to ensure the user is
                    // in the correct state.
                    is CheckTimeoutReason.AppCreated -> {
                        if (checkTimeoutReason.firstTimeCreation) {
                            handleTimeoutAction(
                                userId = userId,
                                vaultTimeoutAction = vaultTimeoutAction,
                            )
                        }
                    }

                    // User no longer active or engaging with the app.
                    CheckTimeoutReason.AppBackgrounded,
                    CheckTimeoutReason.UserChanged,
                        -> {
                        handleTimeoutActionWithDelay(
                            userId = userId,
                            vaultTimeoutAction = vaultTimeoutAction,
                            delayMs = vaultTimeout
                                .vaultTimeoutInMinutes
                                ?.minutes
                                ?.inWholeMilliseconds
                                ?: 0L,
                        )
                    }
                }
            }
        }
    }

    /**
     * Performs the [VaultTimeoutAction] for the given [userId] after the [delayMs] has passed.
     *
     * @see handleTimeoutAction
     */
    private fun handleTimeoutActionWithDelay(
        userId: String,
        vaultTimeoutAction: VaultTimeoutAction,
        delayMs: Long,
    ) {
        userIdTimerJobMap.remove(key = userId)?.job?.cancel()
        userIdTimerJobMap[userId] = TimeoutJobData(
            job = unconfinedScope.launch {
                delay(timeMillis = delayMs)
                userIdTimerJobMap.remove(key = userId)
                handleTimeoutAction(userId = userId, vaultTimeoutAction = vaultTimeoutAction)
            },
            vaultTimeoutAction = vaultTimeoutAction,
            startTimeMs = realtimeManager.elapsedRealtimeMs,
            durationMs = delayMs,
        )
    }

    /**
     * Performs a lock or soft-logout operation for the given [userId] based on the provided
     * [VaultTimeoutAction].
     */
    private fun handleTimeoutAction(
        userId: String,
        vaultTimeoutAction: VaultTimeoutAction,
    ) {
        when (vaultTimeoutAction) {
            VaultTimeoutAction.LOCK -> {
                setVaultToLocked(userId = userId)
            }

            VaultTimeoutAction.LOGOUT -> {
                userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)
            }
        }
    }

    private suspend fun unlockVaultForUser(
        userId: String,
        initUserCryptoMethod: InitUserCryptoMethod,
    ): VaultUnlockResult {
        val account = userState?.accounts?.get(userId)
            ?: return VaultUnlockResult.InvalidStateError(error = NoActiveUserException())
        val accountCryptographicState = authDiskSource
            .getAccountCryptographicState(userId = userId)
            ?: return VaultUnlockResult.InvalidStateError(
                error = MissingPropertyException("Account Cryptographic State"),
            )
        val organizationKeys = authDiskSource.getOrganizationKeys(userId = userId)
        return unlockVault(
            accountCryptographicState = accountCryptographicState,
            userId = userId,
            email = account.profile.email,
            kdf = account.profile.toSdkParams(),
            initUserCryptoMethod = initUserCryptoMethod,
            organizationKeys = organizationKeys,
        )
    }

    private fun isKeyringOrCorruptedAccount(userId: String): Boolean =
        VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
            userId = userId,
            authDiskSource = authDiskSource,
            vaultKeyringAccountStore = vaultKeyringAccountStore,
            vaultUserKeyStore = vaultUserKeyStore,
        )

    private fun isUserLoggedOut(userId: String): Boolean {
        if (authDiskSource.userState?.accounts?.containsKey(userId) != true) return false
        // Tokens that are stored but can't be opened now are no sign-out: the timeout still counts.
        val tokens = authDiskSource.getAccountTokens(userId = userId)
            ?: return !authDiskSource.hasStoredAccountTokens(userId = userId)
        return !tokens.isLoggedIn
    }

    private suspend fun updateKdfIfNeeded(
        userId: String,
        initUserCryptoMethod: InitUserCryptoMethod,
    ) {
        val password = initUserCryptoMethod.password ?: return
        kdfManager
            .updateKdfToMinimumsIfNeeded(
                userId = userId,
                password = password,
            )
            .also { result ->
                if (result is UpdateKdfMinimumsResult.Error) {
                    Timber.e(
                        t = result.error,
                        message = "Failed to silent update KDF settings on vault unlock.",
                    )
                }
            }
    }

    /**
     * A custom [BroadcastReceiver] that listens for when the screen is powered on and restarts the
     * vault timeout jobs to ensure they complete at the correct time.
     *
     * This is necessary because the [delay] function in a coroutine will not keep accurate time
     * when the screen is off. We do not cancel the job when the screen is off, this allows the
     * job to complete as-soon-as possible if the screen is powered off for an extended period.
     */
    private inner class ScreenStateBroadcastReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            lockVaultsWithPausedAccess()
            userIdTimerJobMap.map { (userId, data) ->
                val durationSoFarMs = (realtimeManager.elapsedRealtimeMs - data.startTimeMs)
                    .coerceAtLeast(minimumValue = 0L)
                handleTimeoutActionWithDelay(
                    userId = userId,
                    vaultTimeoutAction = data.vaultTimeoutAction,
                    delayMs = data.durationMs - durationSoFarMs,
                )
            }
        }
    }

    /**
     * A wrapper class containing all relevant data concerning a timeout action [Job].
     */
    private data class TimeoutJobData(
        val job: Job,
        val vaultTimeoutAction: VaultTimeoutAction,
        val startTimeMs: Long,
        val durationMs: Long,
    )

    /**
     * Helper sealed class which denotes the reason to check the vault timeout.
     */
    private sealed class CheckTimeoutReason {
        /**
         * Indicates the app has been backgrounded but is still running.
         */
        data object AppBackgrounded : CheckTimeoutReason()

        /**
         * Indicates the app has entered a Created state.
         *
         * @param firstTimeCreation if this is the first time the process is being created.
         * @param createdForAutofill if the creation event is due to an activity being launched
         * for autofill.
         */
        data class AppCreated(
            val firstTimeCreation: Boolean,
            val createdForAutofill: Boolean,
        ) : CheckTimeoutReason()

        /**
         * Indicates that the current user has changed.
         */
        data object UserChanged : CheckTimeoutReason()
    }
}
