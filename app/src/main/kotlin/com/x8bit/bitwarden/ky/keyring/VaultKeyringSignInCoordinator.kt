package com.x8bit.bitwarden.ky.keyring

import android.os.Build
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.crypto.Kdf
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSource
import com.x8bit.bitwarden.data.auth.manager.UserStateManager
import com.x8bit.bitwarden.data.auth.util.KdfParamsConstants.DEFAULT_PBKDF2_ITERATIONS
import com.x8bit.bitwarden.data.platform.repository.EnvironmentRepository
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.manager.model.VaultStateEvent
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Clock
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher

/**
 * End-to-end coordinator connecting Krotri keyring App Link callbacks to OAuth token exchange,
 * keyring envelope unwrap / first-open initialization, fresh keyring account persistence, SDK
 * unlock, initial vault sync, and optional Keystore biometric cache enrollment.
 */
@Suppress("LongParameterList", "TooManyFunctions")
class VaultKeyringSignInCoordinator(
    private val flowManager: VaultKeyringFlowManager,
    private val apiClient: VaultKeyringApiClient,
    private val accountStore: VaultKeyringAccountStore,
    private val userKeyStore: VaultUserKeyStore,
    private val authDiskSource: AuthDiskSource,
    private val authSdkSource: AuthSdkSource,
    private val vaultSdkSource: VaultSdkSource,
    private val environmentRepository: EnvironmentRepository,
    private val settingsRepository: SettingsRepository,
    private val userStateManager: UserStateManager,
    private val vaultRepository: VaultRepository,
    private val dispatcherManager: DispatcherManager,
    private val clock: Clock = Clock.systemUTC(),
    private val hostedVaultOrigin: String = BuildConfig.HOSTED_VAULT_ORIGIN,
    private val deviceNameProvider: () -> String = { Build.MODEL.orEmpty().ifBlank { "Android" } },
    private val biometricOfferTimeoutMs: Long = DEFAULT_BIOMETRIC_OFFER_TIMEOUT_MS,
) {
    /**
     * Observable sign-in status for UI consumers (`LandingViewModel`, `VaultUnlockViewModel`, and
     * the top-level biometric enrollment prompt host).
     */
    sealed class SignInState {
        /** No Krotri keyring sign-in or biometric cache offer is active. */
        data object Idle : SignInState()

        /** Native start, Custom Tab authentication, or token exchange/unlock is in progress. */
        data object InProgress : SignInState()

        /**
         * Vault is already unlocked in memory; offers optional biometric cache enrollment into
         * [VaultUserKeyStore]. Skipping or cancelling keeps the vault unlocked in memory.
         */
        data class OfferBiometricCacheSave(
            val userId: String,
            val cipher: Cipher,
            val sessionId: Long,
        ) : SignInState()

        /** Sign-in or unlock failed with typed [code] and user-facing [message]. */
        data class Error(
            val code: VaultKeyringErrorCode,
            val message: String,
        ) : SignInState()
    }

    /**
     * Outcome of initiating native Krotri sign-in via [startSignIn] or
     * [recoverAnomalyAndStartSignIn].
     */
    sealed class StartSignInResult {
        /** Validated authorize URL ready to open in a cert-pinned Custom Tab. */
        data class AuthorizeUrl(val url: String) : StartSignInResult()

        /** Native start failed; [stateFlow] is updated with [SignInState.Error]. */
        data class Failed(val code: VaultKeyringErrorCode, val message: String) :
            StartSignInResult()
    }

    private data class PendingBiometricSave(
        val sessionId: Long,
        val verifiedKey: KeyringVerifiedUserKey,
        val scope: VaultUserKeyRecordFormat.Scope,
        val timeoutJob: Job,
    ) {
        fun wipeAndCancel() {
            timeoutJob.cancel()
            verifiedKey.wipe()
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + dispatcherManager.io)
    private val stateLock = Any()
    private val sessionCounter = AtomicLong(0L)
    private val exchangeGeneration = AtomicLong(0L)
    private var activeExchangeUserId: String? = null
    private var pendingBiometricSave: PendingBiometricSave? = null
    private var activeExchangeJob: Job? = null
    private var lastExchangeJob: Job? = null

    private val _stateFlow = MutableStateFlow<SignInState>(SignInState.Idle)

    /** Current state of the Krotri keyring sign-in flow. */
    val stateFlow: StateFlow<SignInState> = _stateFlow.asStateFlow()

    init {
        flowManager
            .events
            .onEach { event ->
                when (event) {
                    VaultKeyringFlowManager.FlowEvent.Idle -> Unit
                    is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange -> {
                        launchTokenExchangeAndUnlock(event)
                    }

                    is VaultKeyringFlowManager.FlowEvent.Failed -> {
                        clearPendingBiometricSaveLocked(cancelStore = true)
                        _stateFlow.value = SignInState.Error(
                            code = event.code,
                            message = event.message,
                        )
                    }
                }
            }
            .launchIn(scope)

        vaultRepository
            .vaultStateEventFlow
            .onEach { vaultEvent ->
                if (vaultEvent is VaultStateEvent.Locked) {
                    invalidateExchangeGenerationIfUserMatches(vaultEvent.userId)
                    clearPendingBiometricSaveIfUserMatches(vaultEvent.userId)
                }
            }
            .launchIn(scope)
    }

    /**
     * Returns `true` when [userId] is classified as a keyring account on its own evidence
     * (provenance, keyring store metadata/wipe marker, or cached key owned by [userId]) yet lacks
     * a complete valid kind record, requiring recovery and fresh Krotri sign-in.
     *
     * Any unowned or corrupt cache file is quietly removed without flagging ordinary accounts.
     */
    fun isKeyringAnomaly(userId: String): Boolean {
        if (userId.isBlank()) return false
        val isKeyring = VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
            userId = userId,
            authDiskSource = authDiskSource,
            vaultKeyringAccountStore = accountStore,
            vaultUserKeyStore = userKeyStore,
        )
        return isKeyring && !accountStore.hasValidKindRecord(userId)
    }

    /**
     * Runs `POST /identity/connect/native/start` off the main thread and enters
     * [SignInState.InProgress].
     */
    @Suppress("TooGenericExceptionCaught")
    suspend fun startSignIn(
        fresh: Boolean = false,
        allowLoopbackHttp: Boolean = false,
    ): StartSignInResult {
        exchangeGeneration.incrementAndGet()
        clearPendingBiometricSaveLocked(cancelStore = true)
        _stateFlow.value = SignInState.InProgress
        return withContext(dispatcherManager.io) {
            try {
                val authorizeUrl = flowManager.startNativeFlow(
                    fresh = fresh,
                    allowLoopbackHttp = allowLoopbackHttp,
                )
                currentCoroutineContext().ensureActive()
                StartSignInResult.AuthorizeUrl(authorizeUrl)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VaultKeyringException) {
                currentCoroutineContext().ensureActive()
                val msg = e.message ?: "Could not start Krotri sign-in."
                _stateFlow.value = SignInState.Error(e.code, msg)
                StartSignInResult.Failed(e.code, msg)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                val msg = e.message ?: "Could not start Krotri sign-in."
                _stateFlow.value = SignInState.Error(VaultKeyringErrorCode.UNAVAILABLE, msg)
                StartSignInResult.Failed(VaultKeyringErrorCode.UNAVAILABLE, msg)
            }
        }
    }

    /**
     * Clears any corrupt/incomplete keyring metadata and cached key owned by [userId] (while
     * preserving durable provenance so the account cannot downgrade to ordinary unlock if the
     * subsequent flow is cancelled), then starts a fresh Krotri sign-in flow.
     */
    suspend fun recoverAnomalyAndStartSignIn(
        userId: String,
        allowLoopbackHttp: Boolean = false,
    ): StartSignInResult {
        withContext(dispatcherManager.io) {
            if (VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
                    userId = userId,
                    authDiskSource = authDiskSource,
                    vaultKeyringAccountStore = accountStore,
                    vaultUserKeyStore = userKeyStore,
                )
            ) {
                userKeyStore.wipeForAccount(
                    vaultUserUuid = userId,
                    issuer = accountStore.getAccountKind(userId)?.issuer,
                )
                accountStore.clearAccount(userId)
            }
        }
        return startSignIn(fresh = true, allowLoopbackHttp = allowLoopbackHttp)
    }

    /**
     * Cancels any active native sign-in flow, in-flight token exchange, or pending biometric
     * cache save, wiping all held sensitive key material immediately.
     */
    fun cancelSignIn() {
        exchangeGeneration.incrementAndGet()
        synchronized(stateLock) {
            activeExchangeUserId = null
            activeExchangeJob?.cancel()
            activeExchangeJob = null
        }
        clearPendingBiometricSaveLocked(cancelStore = true)
        flowManager.cancelPendingFlow()
        _stateFlow.value = SignInState.Idle
    }

    /**
     * Clears a displayed [SignInState.Error] back to [SignInState.Idle].
     */
    fun dismissError() {
        if (_stateFlow.value is SignInState.Error) {
            _stateFlow.value = SignInState.Idle
        }
    }

    /**
     * Commits the staged verified user key into [VaultUserKeyStore] after the user authenticates
     * with `BiometricPrompt.CryptoObject(cipher)`. Always wipes the staged key in `finally`.
     */
    fun commitBiometricCacheSave(cipher: Cipher): Boolean {
        val pending = synchronized(stateLock) {
            val current = pendingBiometricSave
            pendingBiometricSave = null
            current
        } ?: return false
        return try {
            val rawKey = pending.verifiedKey.copyRawKeyBytes()
            try {
                userKeyStore.commitSave(
                    authenticatedCipher = cipher,
                    userKey = rawKey,
                    scope = pending.scope,
                )
            } finally {
                rawKey.fill(0)
            }
        } finally {
            pending.wipeAndCancel()
            if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
                _stateFlow.value = SignInState.Idle
            }
        }
    }

    /**
     * Skips or cancels optional biometric cache enrollment, wiping the staged key immediately
     * while leaving the vault unlocked in memory.
     */
    fun skipBiometricCacheSave() {
        clearPendingBiometricSaveLocked(cancelStore = true)
        if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
            _stateFlow.value = SignInState.Idle
        }
    }

    internal suspend fun awaitActiveExchangeForTest() {
        val job = synchronized(stateLock) { lastExchangeJob }
        job?.join()
    }

    private fun launchTokenExchangeAndUnlock(
        event: VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange,
    ) {
        synchronized(stateLock) {
            val generation = exchangeGeneration.incrementAndGet()
            activeExchangeUserId = null
            activeExchangeJob?.cancel()
            val job = scope.launch {
                completeFromReadyEvent(event = event, generation = generation)
            }
            activeExchangeJob = job
            lastExchangeJob = job
        }
    }

    @Suppress("LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    private suspend fun completeFromReadyEvent(
        event: VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange,
        generation: Long,
    ) {
        clearPendingBiometricSaveLocked(cancelStore = true)
        _stateFlow.value = SignInState.InProgress
        try {
            val tokenResp = apiClient.exchangeVaultCode(
                origin = hostedVaultOrigin,
                request = VaultKeyringApiClient.VaultTokenExchangeRequest(
                    vaultCode = event.vaultCode,
                    vaultCodeVerifier = event.vaultCodeVerifier,
                    redirectUri = event.redirectUri,
                    deviceIdentifier = authDiskSource.uniqueAppId,
                    deviceName = deviceNameProvider(),
                ),
            )
            currentCoroutineContext().ensureActive()
            val jwtData = VaultKeyringJsonGuard.parseJwtAccountClaimsOrNull(tokenResp.accessToken)
                ?: throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Vault access token could not be decoded.",
                )
            val vaultUserUuid = VaultKeyringUuid.canonicalize(jwtData.userId)
            val email = jwtData.email
            var firstOpenEncryptedPrivateKey: String? = null
            val hostedEnvUrlData = EnvironmentUrlDataJson(base = hostedVaultOrigin)

            val outcome = flowManager.completeKeyringUnlock(
                accessToken = tokenResp.accessToken,
                vaultUserUuid = vaultUserUuid,
                expectedFlowEpoch = event.flowEpoch,
                generateFirstOpenKeys = {
                    val generated = generateSdkFirstOpenKeys(email = email)
                    firstOpenEncryptedPrivateKey = generated.encryptedPrivateKey
                    generated
                },
                onAccountKindCommitted = { _, _ ->
                    persistAccountAndTokens(
                        tokenResp = tokenResp,
                        userId = vaultUserUuid,
                        email = email,
                        isEmailVerified = jwtData.isEmailVerified,
                        name = jwtData.name,
                        hasPremium = jwtData.hasPremium,
                        hostedEnvUrlData = hostedEnvUrlData,
                    )
                },
            )
            currentCoroutineContext().ensureActive()

            when (outcome) {
                is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed -> {
                    _stateFlow.value = SignInState.Error(
                        code = outcome.code,
                        message = outcome.message,
                    )
                }

                is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked -> {
                    finishUnlockAndOfferBiometricCache(
                        outcome = outcome,
                        accessToken = tokenResp.accessToken,
                        firstOpenEncryptedPrivateKey = firstOpenEncryptedPrivateKey,
                        generation = generation,
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultKeyringException) {
            currentCoroutineContext().ensureActive()
            _stateFlow.value = SignInState.Error(
                code = e.code,
                message = e.message ?: "Krotri sign-in failed.",
            )
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            _stateFlow.value = SignInState.Error(
                code = VaultKeyringErrorCode.UNAVAILABLE,
                message = e.message ?: "Krotri sign-in failed.",
            )
        }
    }

    @Suppress("LongMethod", "ReturnCount")
    private suspend fun finishUnlockAndOfferBiometricCache(
        outcome: VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked,
        accessToken: String,
        firstOpenEncryptedPrivateKey: String?,
        generation: Long,
    ) {
        val verifiedKey = outcome.verifiedKey
        var transferredToBiometricOffer = false
        try {
            val userId = outcome.metadata.vaultUserUuid
            synchronized(stateLock) {
                activeExchangeUserId = userId
            }
            if (outcome.wasFirstOpenInitialized && !firstOpenEncryptedPrivateKey.isNullOrBlank()) {
                authDiskSource.storeAccountCryptographicState(
                    userId = userId,
                    accountCryptographicState = WrappedAccountCryptographicState.V1(
                        privateKey = firstOpenEncryptedPrivateKey,
                    ),
                )
            } else if (authDiskSource.getAccountCryptographicState(userId = userId) == null) {
                val profileCrypto = apiClient.fetchAccountProfileCryptographicState(
                    origin = hostedVaultOrigin,
                    accessToken = accessToken,
                )
                currentCoroutineContext().ensureActive()
                if (profileCrypto != null) {
                    authDiskSource.storeAccountCryptographicState(
                        userId = userId,
                        accountCryptographicState = profileCrypto,
                    )
                }
            }

            currentCoroutineContext().ensureActive()
            val unlockJob = currentCoroutineContext()[Job]
            val unlockResult = vaultRepository.unlockVaultWithKeyringKey(
                verifiedKey = verifiedKey,
                isStillCurrent = {
                    unlockJob?.isActive != false &&
                        exchangeGeneration.get() == generation &&
                        accountStore.hasValidKindRecord(userId) &&
                        VaultKeyringUuid.equalsCanonical(
                            authDiskSource.userState?.activeUserId,
                            userId,
                        )
                },
            )
            currentCoroutineContext().ensureActive()
            if (unlockResult !is VaultUnlockResult.Success) {
                if (exchangeGeneration.get() == generation) {
                    _stateFlow.value = SignInState.Error(
                        code = VaultKeyringErrorCode.DECRYPT_FAILED,
                        message = "Could not initialize vault encryption keys.",
                    )
                }
                return
            }

            vaultRepository.syncIfNecessary()

            val alreadyCached = userKeyStore.hasCachedKeyFor(
                vaultUserUuid = userId,
                issuer = outcome.metadata.issuer,
            )
            val recordScope = accountStore.getRecordScope(userId)
            if (!alreadyCached && recordScope != null) {
                when (val prepared = userKeyStore.prepareSave()) {
                    is VaultUserKeyStore.PrepareResult.Ready -> {
                        val sessionId = sessionCounter.incrementAndGet()
                        val timeoutJob = scope.launch {
                            delay(biometricOfferTimeoutMs)
                            expireBiometricOfferIfMatching(sessionId)
                        }
                        synchronized(stateLock) {
                            pendingBiometricSave?.wipeAndCancel()
                            pendingBiometricSave = PendingBiometricSave(
                                sessionId = sessionId,
                                verifiedKey = verifiedKey,
                                scope = recordScope,
                                timeoutJob = timeoutJob,
                            )
                        }
                        transferredToBiometricOffer = true
                        _stateFlow.value = SignInState.OfferBiometricCacheSave(
                            userId = userId,
                            cipher = prepared.cipher,
                            sessionId = sessionId,
                        )
                    }

                    VaultUserKeyStore.PrepareResult.NoDeviceLock,
                    VaultUserKeyStore.PrepareResult.DifferentAccount,
                    VaultUserKeyStore.PrepareResult.Invalidated,
                        -> {
                        _stateFlow.value = SignInState.Idle
                    }
                }
            } else {
                _stateFlow.value = SignInState.Idle
            }
        } finally {
            synchronized(stateLock) {
                if (VaultKeyringUuid.equalsCanonical(
                        activeExchangeUserId,
                        outcome.metadata.vaultUserUuid,
                    )
                ) {
                    activeExchangeUserId = null
                }
            }
            if (!transferredToBiometricOffer) {
                verifiedKey.wipe()
            }
        }
    }

    private fun invalidateExchangeGenerationIfUserMatches(userId: String) {
        synchronized(stateLock) {
            if (VaultKeyringUuid.equalsCanonical(activeExchangeUserId, userId)) {
                exchangeGeneration.incrementAndGet()
            }
        }
    }

    @Suppress("LongMethod", "LongParameterList")
    private fun persistAccountAndTokens(
        tokenResp: VaultKeyringApiClient.VaultTokenExchangeResponse,
        userId: String,
        email: String,
        isEmailVerified: Boolean?,
        name: String?,
        hasPremium: Boolean?,
        hostedEnvUrlData: EnvironmentUrlDataJson,
    ) {
        tokenResp
            .resolveCryptographicStateOrNull()
            ?.let { cryptoState ->
                authDiskSource.storeAccountCryptographicState(
                    userId = userId,
                    accountCryptographicState = cryptoState,
                )
            }

        authDiskSource.storeAccountTokens(
            userId = userId,
            accountTokens = AccountTokensJson(
                accessToken = tokenResp.accessToken,
                refreshToken = tokenResp.refreshToken,
                expiresAtSec = clock.instant().epochSecond + tokenResp.expiresInSeconds,
            ),
        )
        environmentRepository.environment = Environment.SelfHosted(
            environmentUrlData = hostedEnvUrlData,
        )
        settingsRepository.hasUserLoggedInOrCreatedAccount = true

        val account = AccountJson(
            profile = AccountJson.Profile(
                userId = userId,
                email = email,
                isEmailVerified = isEmailVerified,
                isTwoFactorEnabled = null,
                name = name,
                stamp = null,
                organizationId = null,
                avatarColorHex = null,
                hasPremiumPersonally = hasPremium,
                hasPremiumFromOrganization = null,
                forcePasswordResetReason = null,
                kdfType = tokenResp.kdfType,
                kdfIterations = tokenResp.kdfIterations,
                kdfMemory = tokenResp.kdfMemory,
                kdfParallelism = tokenResp.kdfParallelism,
                userDecryptionOptions = tokenResp.userDecryptionOptions,
                creationDate = null,
            ),
            settings = AccountJson.Settings(
                environmentUrlData = hostedEnvUrlData,
            ),
        )
        val previousUserState = authDiskSource.userState
        authDiskSource.userState = previousUserState
            ?.copy(
                activeUserId = userId,
                accounts = previousUserState.accounts.toMutableMap().apply {
                    keys.filter { VaultKeyringUuid.equalsCanonical(it, userId) }
                        .forEach(::remove)
                    put(userId, account)
                },
            )
            ?: UserStateJson(
                activeUserId = userId,
                accounts = mapOf(userId to account),
            )
        userStateManager.hasPendingAccountAddition = false
    }

    private suspend fun generateSdkFirstOpenKeys(
        email: String,
    ): VaultKeyringFlowManager.GeneratedAccountKeys {
        val kcKeys = authSdkSource.makeKeyConnectorKeys().getOrThrow()
        val tempUserId = "keyring-first-open-${UUID.randomUUID()}"
        try {
            vaultSdkSource
                .initializeCrypto(
                    userId = tempUserId,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = WrappedAccountCryptographicState.V1(
                            privateKey = kcKeys.keys.private,
                        ),
                        kdfParams = Kdf.Pbkdf2(iterations = DEFAULT_PBKDF2_ITERATIONS.toUInt()),
                        email = email,
                        method = InitUserCryptoMethod.KeyConnector(
                            masterKey = kcKeys.masterKey,
                            userKey = kcKeys.encryptedUserKey,
                        ),
                        userId = tempUserId,
                        upgradeToken = null,
                    ),
                )
                .getOrThrow()
            val encodedUserKey = vaultSdkSource
                .getUserEncryptionKey(userId = tempUserId)
                .getOrThrow()
            val rawUserKey = VaultKeyringProtocol.decodeSdkDecryptedUserKey(encodedUserKey)
            return VaultKeyringFlowManager.GeneratedAccountKeys(
                userKey = rawUserKey,
                publicKey = kcKeys.keys.public,
                encryptedPrivateKey = kcKeys.keys.private,
            )
        } finally {
            vaultSdkSource.clearCrypto(userId = tempUserId)
        }
    }

    private fun clearPendingBiometricSaveLocked(cancelStore: Boolean) {
        val existing = synchronized(stateLock) {
            val current = pendingBiometricSave
            pendingBiometricSave = null
            current
        }
        if (existing != null) {
            if (cancelStore) {
                userKeyStore.cancelSave()
            }
            existing.wipeAndCancel()
        }
    }

    private fun clearPendingBiometricSaveIfUserMatches(userId: String) {
        val removed = synchronized(stateLock) {
            val current = pendingBiometricSave
            if (current != null && current.verifiedKey.vaultUserUuid == userId) {
                pendingBiometricSave = null
                current
            } else {
                null
            }
        }
        if (removed != null) {
            userKeyStore.cancelSave()
            removed.wipeAndCancel()
            if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
                _stateFlow.value = SignInState.Idle
            }
        }
    }

    private fun expireBiometricOfferIfMatching(sessionId: Long) {
        val expired = synchronized(stateLock) {
            val current = pendingBiometricSave
            if (current != null && current.sessionId == sessionId) {
                pendingBiometricSave = null
                current
            } else {
                null
            }
        }
        if (expired != null) {
            userKeyStore.cancelSave()
            expired.wipeAndCancel()
            val currentState = _stateFlow.value
            if (currentState is SignInState.OfferBiometricCacheSave &&
                currentState.sessionId == sessionId
            ) {
                _stateFlow.value = SignInState.Idle
            }
        }
    }

    /** Constants for [VaultKeyringSignInCoordinator]. */
    companion object {
        private const val DEFAULT_BIOMETRIC_OFFER_TIMEOUT_MS: Long = 2L * 60L * 1000L
    }
}
