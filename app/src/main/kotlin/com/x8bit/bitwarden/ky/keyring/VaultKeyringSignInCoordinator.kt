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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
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
    private val lifecycleGate: VaultKeyringLifecycleGate,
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

        /**
         * Sign-in or unlock failed with typed [code] and user-facing [message]. [accountId] is
         * the account that was open for this sign-in, if there was one.
         */
        data class Error(
            val code: VaultKeyringErrorCode,
            val message: String,
            val accountId: String? = null,
        ) : SignInState() {
            /** Whether this may be shown while [activeUserId] is open; never to another account. */
            fun isFor(activeUserId: String?): Boolean =
                accountId == null ||
                    activeUserId == null ||
                    VaultKeyringUuid.equalsCanonical(accountId, activeUserId)
        }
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

    /** Result of [prepareDeviceUnlock]. */
    sealed class DeviceUnlockPreparation {
        /** The device prompt has to authenticate [cipher] before [enableDeviceUnlock]. */
        class Ready internal constructor(
            val cipher: Cipher,
            internal val unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot,
        ) : DeviceUnlockPreparation()

        /** The device has no screen lock, so nothing can protect the key. */
        data object NoScreenLock : DeviceUnlockPreparation()

        /** The Android Keystore can't be used now, or the account isn't open. */
        data object Unavailable : DeviceUnlockPreparation()
    }

    private data class PendingBiometricSave(
        val sessionId: Long,
        val cipher: Cipher,
        val verifiedKey: KeyringVerifiedUserKey,
        val scope: VaultUserKeyRecordFormat.Scope,
        val flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        val sessionSnapshot: VaultKeyringLifecycleGate.SessionSnapshot,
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
    private val activeUiFlowId = AtomicLong(0L)

    @Volatile
    private var lastFlowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot? = null
    private var pendingBiometricSave: PendingBiometricSave? = null
    private var activeExchangeJob: Job? = null
    private var lastExchangeJob: Job? = null
    private var exchangeLaunchedSignal: CompletableDeferred<Job> = CompletableDeferred()

    private val _stateFlow = MutableStateFlow<SignInState>(SignInState.Idle)

    /** Current state of the Krotri keyring sign-in flow. */
    val stateFlow: StateFlow<SignInState> = _stateFlow.asStateFlow()

    init {
        lifecycleGate.registerDisallowedOuterLock("VaultKeyringSignInCoordinator.stateLock", stateLock)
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
                            message = userFacingMessageFor(event.code),
                            accountId = lastFlowSnapshot?.initialActiveUserId,
                        )
                    }
                }
            }
            .launchIn(scope)

        // An offer belongs to one account and ends when another one is opened.
        authDiskSource
            .userStateFlow
            .onEach { userState ->
                clearPendingBiometricSaveIf {
                    !VaultKeyringUuid.equalsCanonical(it, userState?.activeUserId)
                }
            }
            .launchIn(scope)

        vaultRepository
            .vaultStateEventFlow
            .onEach { vaultEvent ->
                if (vaultEvent is VaultStateEvent.Locked) {
                    clearPendingBiometricSaveIf { it == vaultEvent.userId }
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
        allowLoopbackHttp: Boolean = false,
    ): StartSignInResult {
        val uiFlowId = activeUiFlowId.incrementAndGet()
        lifecycleGate.requestCancel()
        val flowSnapshot = lifecycleGate.withGate {
            lifecycleGate.bumpSignInCancelledInsideGate()
            lifecycleGate.captureFlowSnapshot(
                activeUserId = authDiskSource.userState?.activeUserId,
                syncActiveUser = true,
            )
        }
        lastFlowSnapshot = flowSnapshot
        clearPendingBiometricSaveLocked(cancelStore = true)
        _stateFlow.value = SignInState.InProgress
        return withContext(dispatcherManager.io) {
            try {
                val authorizeUrl = flowManager.startNativeFlow(
                    allowLoopbackHttp = allowLoopbackHttp,
                    flowSnapshot = flowSnapshot,
                )
                currentCoroutineContext().ensureActive()
                StartSignInResult.AuthorizeUrl(authorizeUrl)
            } catch (e: CancellationException) {
                throw e
            } catch (e: VaultKeyringException) {
                currentCoroutineContext().ensureActive()
                val msg = userFacingMessageFor(e.code)
                if (activeUiFlowId.get() == uiFlowId) {
                    _stateFlow.value =
                        SignInState.Error(e.code, msg, flowSnapshot.initialActiveUserId)
                }
                StartSignInResult.Failed(e.code, msg)
            } catch (_: Exception) {
                currentCoroutineContext().ensureActive()
                val msg = userFacingMessageFor(VaultKeyringErrorCode.UNAVAILABLE)
                if (activeUiFlowId.get() == uiFlowId) {
                    _stateFlow.value = SignInState.Error(
                        code = VaultKeyringErrorCode.UNAVAILABLE,
                        message = msg,
                        accountId = flowSnapshot.initialActiveUserId,
                    )
                }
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
        return startSignIn(allowLoopbackHttp = allowLoopbackHttp)
    }

    /**
     * Cancels any active native sign-in flow, in-flight token exchange, or pending biometric
     * cache save, wiping all held sensitive key material immediately.
     */
    fun cancelSignIn() {
        activeUiFlowId.incrementAndGet()
        lifecycleGate.requestCancel()
        lifecycleGate.withGate {
            lifecycleGate.bumpSignInCancelledInsideGate()
            synchronized(stateLock) {
                activeExchangeJob?.cancel()
                activeExchangeJob = null
            }
            flowManager.cancelPendingFlow()
        }
        clearPendingBiometricSaveLocked(cancelStore = true)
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
     * with `BiometricPrompt.CryptoObject(cipher)`.
     *
     * Biometric encryption (`Cipher.doFinal`), staging file write/fsync, directory fsync, and
     * superseded Keystore alias cleanup run OUTSIDE [lifecycleGate]; only the final eligibility
     * check and atomic pointer rename run inside [lifecycleGate] so a concurrent logout, account
     * removal, revocation, lock, switch, or cancel prevents persisting the key without blocking
     * the gate on Keystore IPC or disk I/O. Always wipes the staged key in `finally`.
     */
    @Suppress("ReturnCount")
    fun commitBiometricCacheSave(cipher: Cipher): Boolean {
        val pending = synchronized(stateLock) {
            val current = pendingBiometricSave
            pendingBiometricSave = null
            current
        } ?: return false
        return try {
            val userId = pending.verifiedKey.vaultUserUuid
            if (!isBiometricSaveStillEligible(pending, userId)) {
                userKeyStore.cancelSave()
                return false
            }
            val rawKey = pending.verifiedKey.copyRawKeyBytes()
            val staged = try {
                userKeyStore.stageSaveOutsideGate(
                    authenticatedCipher = cipher,
                    userKey = rawKey,
                    scope = pending.scope,
                )
            } finally {
                rawKey.fill(0)
            } ?: return false

            val published = lifecycleGate.withGate {
                if (!isBiometricSaveStillEligible(pending, userId)) {
                    false
                } else {
                    userKeyStore.publishStagedSaveInsideGate(staged)
                }
            }
            if (!published) {
                userKeyStore.abortStagedSaveOutsideGate(staged)
                return false
            }
            userKeyStore.finishPublishedSaveOutsideGate(staged)
        } finally {
            pending.wipeAndCancel()
            if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
                _stateFlow.value = SignInState.Idle
            }
        }
    }

    private fun isBiometricSaveStillEligible(
        pending: PendingBiometricSave,
        userId: String,
    ): Boolean {
        if (!lifecycleGate.isFlowCurrent(
                snapshot = pending.flowSnapshot,
                currentActiveUserId = authDiskSource.userState?.activeUserId,
                checkActiveUserUnchanged = true,
            )
        ) {
            return false
        }
        if (!lifecycleGate.isSessionCurrent(pending.sessionSnapshot)) return false
        if (!accountStore.hasValidKindRecord(userId)) return false
        val hasAccount = authDiskSource.userState?.accounts?.keys?.any {
            VaultKeyringUuid.equalsCanonical(it, userId)
        } == true
        if (!hasAccount) return false
        return !authDiskSource.getAccountTokens(userId = userId)?.accessToken.isNullOrBlank()
    }

    /**
     * Skips or cancels optional biometric cache enrollment, wiping the staged key immediately
     * while leaving the vault unlocked in memory. Its Keystore key is deleted in the background.
     */
    fun skipBiometricCacheSave() {
        endBiometricOffer(isMatch = { true })
        if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
            _stateFlow.value = SignInState.Idle
        }
    }

    /**
     * The person answered "Not now" to [offer]: as [skipBiometricCacheSave], and later sign-ins
     * to this account don't ask again. The answer counts only for the sign-in it was given in.
     */
    fun declineBiometricCacheSave(offer: SignInState.OfferBiometricCacheSave) {
        endBiometricOffer(isMatch = { it.sessionId == offer.sessionId }) { ended ->
            lifecycleGate.withGate {
                if (lifecycleGate.isSessionCurrent(ended.sessionSnapshot)) {
                    accountStore.setDeviceUnlockDeclined(offer.userId, isDeclined = true)
                }
            }
        }
    }

    private fun endBiometricOffer(
        isMatch: (PendingBiometricSave) -> Boolean,
        onEnded: (PendingBiometricSave) -> Unit = {},
    ) {
        val ended = synchronized(stateLock) {
            pendingBiometricSave?.takeIf(isMatch)?.also {
                pendingBiometricSave = null
                if (_stateFlow.value is SignInState.OfferBiometricCacheSave) {
                    _stateFlow.value = SignInState.Idle
                }
            }
        } ?: return
        ended.wipeAndCancel()
        scope.launch {
            onEnded(ended)
            userKeyStore.cancelSave(ended.cipher)
        }
    }

    /** Whether [userId] can be opened with the fingerprint or screen lock, now and on changes. */
    fun isDeviceUnlockEnabledFlow(userId: String): Flow<Boolean> =
        userKeyStore.changesFlow.map { isDeviceUnlockEnabled(userId = userId) }

    private fun isDeviceUnlockEnabled(userId: String): Boolean =
        accountStore.getAccountKind(userId)?.let {
            userKeyStore.hasCachedKeyFor(vaultUserUuid = userId, issuer = it.issuer)
        } == true

    /**
     * Prepares to switch device unlock on for [userId], which has to be open. Nothing is stored
     * until [enableDeviceUnlock]; [cancelDeviceUnlock] ends it.
     */
    suspend fun prepareDeviceUnlock(
        userId: String,
    ): DeviceUnlockPreparation = withContext(dispatcherManager.io) {
        val unlockSnapshot = lifecycleGate.captureUnlockSnapshot(userId)
        if (!canStoreKeyOfOpenAccount(unlockSnapshot)) {
            return@withContext DeviceUnlockPreparation.Unavailable
        }
        when (val prepared = userKeyStore.prepareSave()) {
            is VaultUserKeyStore.PrepareResult.Ready -> DeviceUnlockPreparation.Ready(
                cipher = prepared.cipher,
                unlockSnapshot = unlockSnapshot,
            )

            VaultUserKeyStore.PrepareResult.NoDeviceLock -> DeviceUnlockPreparation.NoScreenLock

            VaultUserKeyStore.PrepareResult.DifferentAccount,
            VaultUserKeyStore.PrepareResult.Invalidated,
            VaultUserKeyStore.PrepareResult.Unavailable,
                -> DeviceUnlockPreparation.Unavailable
        }
    }

    /** Ends [prepared], whose prompt did not succeed; its key is deleted in the background. */
    fun cancelDeviceUnlock(prepared: DeviceUnlockPreparation.Ready) {
        scope.launch { userKeyStore.cancelSave(prepared.cipher) }
    }

    /**
     * Stores the key of the open account with the [authenticatedCipher] of [prepared]. Returns
     * `false`, with nothing stored, if the account was locked, left or signed out since then.
     */
    @Suppress("ReturnCount")
    suspend fun enableDeviceUnlock(
        prepared: DeviceUnlockPreparation.Ready,
        authenticatedCipher: Cipher,
    ): Boolean = withContext(dispatcherManager.io) {
        val unlockSnapshot = prepared.unlockSnapshot
        val userId = unlockSnapshot.canonicalUserId
        val recordScope = accountStore.getRecordScope(userId)
        val rawKey = vaultSdkSource
            .getUserEncryptionKey(userId = userId)
            .mapCatching(VaultKeyringProtocol::decodeSdkDecryptedUserKey)
            .getOrNull()
        try {
            if (rawKey == null ||
                recordScope == null ||
                !canStoreKeyOfOpenAccount(unlockSnapshot)
            ) {
                userKeyStore.cancelSave()
                return@withContext false
            }
            val staged = userKeyStore.stageSaveOutsideGate(
                authenticatedCipher = authenticatedCipher,
                userKey = rawKey,
                scope = recordScope,
            ) ?: return@withContext false
            val published = lifecycleGate.withGate {
                canStoreKeyOfOpenAccount(unlockSnapshot) &&
                    userKeyStore.publishStagedSaveInsideGate(staged)
            }
            if (!published) {
                userKeyStore.abortStagedSaveOutsideGate(staged)
                return@withContext false
            }
            userKeyStore.finishPublishedSaveOutsideGate(staged).also { isStored ->
                if (isStored) accountStore.setDeviceUnlockDeclined(userId, isDeclined = false)
            }
        } finally {
            rawKey?.fill(0)
        }
    }

    /**
     * Deletes the stored key of [userId] and its Keystore key; later sign-ins don't offer it
     * again. Returns `false` if something of it is still there.
     */
    suspend fun disableDeviceUnlock(userId: String): Boolean =
        withContext(dispatcherManager.io) {
            accountStore.setDeviceUnlockDeclined(userId, isDeclined = true)
            userKeyStore.wipeAndVerifyForAccount(userId)
        }

    private fun canStoreKeyOfOpenAccount(
        unlockSnapshot: VaultKeyringLifecycleGate.UnlockSnapshot,
    ): Boolean {
        val userId = unlockSnapshot.canonicalUserId
        return lifecycleGate.isUnlockCurrent(unlockSnapshot) &&
            VaultKeyringUuid.equalsCanonical(authDiskSource.userState?.activeUserId, userId) &&
            vaultRepository.isVaultUnlocked(userId = userId) &&
            accountStore.hasValidKindRecord(userId) &&
            !authDiskSource.getAccountTokens(userId = userId)?.accessToken.isNullOrBlank()
    }

    internal var onInsideAccountCommitForTest: (() -> Unit)? = null

    internal suspend fun awaitActiveExchangeForTest() {
        val job = synchronized(stateLock) { lastExchangeJob }
        job?.join()
    }

    internal suspend fun awaitNextExchangeForTest() {
        val job = synchronized(stateLock) { lastExchangeJob }
            ?: withTimeout(5_000L) { exchangeLaunchedSignal.await() }
        job.join()
    }

    private fun launchTokenExchangeAndUnlock(
        event: VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange,
    ) {
        val uiFlowId = activeUiFlowId.incrementAndGet()
        synchronized(stateLock) {
            activeExchangeJob?.cancel()
            val job = scope.launch {
                completeFromReadyEvent(event = event, uiFlowId = uiFlowId)
            }
            activeExchangeJob = job
            lastExchangeJob = job
            exchangeLaunchedSignal.complete(job)
        }
    }

    @Suppress("LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    private suspend fun completeFromReadyEvent(
        event: VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange,
        uiFlowId: Long,
    ) {
        val flowSnapshot = event.flowSnapshot
        clearPendingBiometricSaveLocked(cancelStore = true)
        val initialStatus = lifecycleGate.flowStatus(
            snapshot = flowSnapshot,
            currentActiveUserId = authDiskSource.userState?.activeUserId,
            checkActiveUserUnchanged = true,
        )
        if (initialStatus != VaultKeyringLifecycleGate.FlowStatus.CURRENT) {
            handleFlowEnded(uiFlowId, flowSnapshot, initialStatus)
            return
        }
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
            val afterExchangeStatus = lifecycleGate.flowStatus(
                snapshot = flowSnapshot,
                currentActiveUserId = authDiskSource.userState?.activeUserId,
                checkActiveUserUnchanged = true,
            )
            if (afterExchangeStatus != VaultKeyringLifecycleGate.FlowStatus.CURRENT) {
                handleFlowEnded(uiFlowId, flowSnapshot, afterExchangeStatus)
                return
            }
            val jwtData = VaultKeyringJsonGuard.parseJwtAccountClaimsOrNull(tokenResp.accessToken)
                ?: throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Vault access token could not be decoded.",
                )
            val vaultUserUuid = VaultKeyringUuid.canonicalize(jwtData.userId)
            val email = jwtData.email
            val initialTargetSessionSnapshot = lifecycleGate.captureSessionSnapshot(vaultUserUuid)
            var firstOpenEncryptedPrivateKey: String? = null
            val hostedEnvUrlData = EnvironmentUrlDataJson(base = hostedVaultOrigin)

            val exchangeJob = currentCoroutineContext()[Job]
            val outcome = flowManager.completeKeyringUnlock(
                accessToken = tokenResp.accessToken,
                vaultUserUuid = vaultUserUuid,
                expectedFlowEpoch = event.flowEpoch,
                generateFirstOpenKeys = {
                    val generated = generateSdkFirstOpenKeys(email = email)
                    firstOpenEncryptedPrivateKey = generated.encryptedPrivateKey
                    generated
                },
                onAccountKindCommitted = { _, _, targetSessionSnapshot ->
                    commitAccountAndTokensInsideGateOrRollback(
                        tokenResp = tokenResp,
                        userId = vaultUserUuid,
                        email = email,
                        isEmailVerified = jwtData.isEmailVerified,
                        name = jwtData.name,
                        hasPremium = jwtData.hasPremium,
                        hostedEnvUrlData = hostedEnvUrlData,
                        flowSnapshot = flowSnapshot,
                        targetSessionSnapshot = targetSessionSnapshot,
                        exchangeJob = exchangeJob,
                    )
                },
                initialTargetSessionSnapshot = initialTargetSessionSnapshot,
            )
            currentCoroutineContext().ensureActive()

            when (outcome) {
                is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed -> {
                    showErrorOrEnd(uiFlowId, flowSnapshot, outcome.code)
                }

                is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked -> {
                    finishUnlockAndOfferBiometricCache(
                        outcome = outcome,
                        accessToken = tokenResp.accessToken,
                        firstOpenEncryptedPrivateKey = firstOpenEncryptedPrivateKey,
                        flowSnapshot = outcome.postCommitFlowSnapshot,
                        uiFlowId = uiFlowId,
                    )
                }
            }
        } catch (e: CancellationException) {
            val status = lifecycleGate.flowStatus(flowSnapshot)
            if (status == VaultKeyringLifecycleGate.FlowStatus.INTERRUPTED) {
                setInterruptedErrorIfCurrent(uiFlowId, flowSnapshot)
            } else {
                clearInProgressToIdleIfCurrent(uiFlowId)
            }
            throw e
        } catch (e: VaultKeyringException) {
            currentCoroutineContext().ensureActive()
            showErrorOrEnd(uiFlowId, flowSnapshot, e.code)
        } catch (_: Exception) {
            currentCoroutineContext().ensureActive()
            showErrorOrEnd(uiFlowId, flowSnapshot, VaultKeyringErrorCode.UNAVAILABLE)
        }
    }

    /** Shows [code] for the account that is open, but only while this sign-in is current. */
    private fun showErrorOrEnd(
        uiFlowId: Long,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        code: VaultKeyringErrorCode,
    ) {
        // Read before the status: a switch after this point can't change whose error it is.
        val activeUserId = authDiskSource.userState?.activeUserId
        val status = lifecycleGate.flowStatus(flowSnapshot)
        if (status != VaultKeyringLifecycleGate.FlowStatus.CURRENT) {
            handleFlowEnded(uiFlowId, flowSnapshot, status)
        } else if (activeUiFlowId.get() == uiFlowId) {
            _stateFlow.value = SignInState.Error(
                code = code,
                message = userFacingMessageFor(code),
                accountId = activeUserId,
            )
        }
    }

    private fun handleFlowEnded(
        uiFlowId: Long,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        status: VaultKeyringLifecycleGate.FlowStatus,
    ) {
        when (status) {
            VaultKeyringLifecycleGate.FlowStatus.CANCELLED -> clearInProgressToIdleIfCurrent(uiFlowId)
            VaultKeyringLifecycleGate.FlowStatus.INTERRUPTED -> {
                setInterruptedErrorIfCurrent(uiFlowId, flowSnapshot)
            }

            VaultKeyringLifecycleGate.FlowStatus.CURRENT -> Unit
        }
    }

    private fun setInterruptedErrorIfCurrent(
        uiFlowId: Long,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
    ) {
        if (activeUiFlowId.get() == uiFlowId && _stateFlow.value is SignInState.InProgress) {
            _stateFlow.value = SignInState.Error(
                code = VaultKeyringErrorCode.SEED_MISSING,
                message = userFacingMessageFor(VaultKeyringErrorCode.SEED_MISSING),
                accountId = flowSnapshot.committedUserId ?: flowSnapshot.initialActiveUserId,
            )
        }
    }

    private fun clearInProgressToIdleIfCurrent(uiFlowId: Long) {
        if (activeUiFlowId.get() == uiFlowId && _stateFlow.value is SignInState.InProgress) {
            _stateFlow.value = SignInState.Idle
        }
    }

    @Suppress("LongMethod", "ReturnCount")
    private suspend fun finishUnlockAndOfferBiometricCache(
        outcome: VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked,
        accessToken: String,
        firstOpenEncryptedPrivateKey: String?,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        uiFlowId: Long,
    ) {
        val verifiedKey = outcome.verifiedKey
        val sessionSnapshot = outcome.sessionSnapshot
        var transferredToBiometricOffer = false
        try {
            val userId = outcome.metadata.vaultUserUuid
            val preUnlockStatus = lifecycleGate.flowStatus(flowSnapshot)
            if (preUnlockStatus != VaultKeyringLifecycleGate.FlowStatus.CURRENT ||
                !lifecycleGate.isSessionCurrent(sessionSnapshot)
            ) {
                handleFlowEnded(
                    uiFlowId = uiFlowId,
                    flowSnapshot = flowSnapshot,
                    status = if (preUnlockStatus == VaultKeyringLifecycleGate.FlowStatus.CANCELLED) {
                        VaultKeyringLifecycleGate.FlowStatus.CANCELLED
                    } else {
                        VaultKeyringLifecycleGate.FlowStatus.INTERRUPTED
                    },
                )
                return
            }
            if (outcome.wasFirstOpenInitialized && !firstOpenEncryptedPrivateKey.isNullOrBlank()) {
                lifecycleGate.withGate {
                    if (lifecycleGate.isFlowCurrent(flowSnapshot) &&
                        lifecycleGate.isSessionCurrent(sessionSnapshot)
                    ) {
                        authDiskSource.storeAccountCryptographicState(
                            userId = userId,
                            accountCryptographicState = WrappedAccountCryptographicState.V1(
                                privateKey = firstOpenEncryptedPrivateKey,
                            ),
                        )
                    }
                }
            } else if (authDiskSource.getAccountCryptographicState(userId = userId) == null) {
                val profileCrypto = apiClient.fetchAccountProfileCryptographicState(
                    origin = hostedVaultOrigin,
                    accessToken = accessToken,
                )
                currentCoroutineContext().ensureActive()
                if (profileCrypto != null) {
                    lifecycleGate.withGate {
                        if (lifecycleGate.isFlowCurrent(flowSnapshot) &&
                            lifecycleGate.isSessionCurrent(sessionSnapshot)
                        ) {
                            authDiskSource.storeAccountCryptographicState(
                                userId = userId,
                                accountCryptographicState = profileCrypto,
                            )
                        }
                    }
                }
            }

            currentCoroutineContext().ensureActive()
            val unlockJob = currentCoroutineContext()[Job]
            val unlockResult = vaultRepository.unlockVaultWithKeyringKey(
                verifiedKey = verifiedKey,
                isStillCurrent = {
                    unlockJob?.isActive != false &&
                        lifecycleGate.isFlowCurrent(flowSnapshot) &&
                        lifecycleGate.isSessionCurrent(sessionSnapshot) &&
                        accountStore.hasValidKindRecord(userId) &&
                        VaultKeyringUuid.equalsCanonical(
                            authDiskSource.userState?.activeUserId,
                            userId,
                        )
                },
            )
            currentCoroutineContext().ensureActive()
            if (unlockResult !is VaultUnlockResult.Success) {
                val postUnlockStatus = lifecycleGate.flowStatus(flowSnapshot)
                if (postUnlockStatus != VaultKeyringLifecycleGate.FlowStatus.CURRENT ||
                    !lifecycleGate.isSessionCurrent(sessionSnapshot)
                ) {
                    handleFlowEnded(
                        uiFlowId = uiFlowId,
                        flowSnapshot = flowSnapshot,
                        status = if (postUnlockStatus == VaultKeyringLifecycleGate.FlowStatus.CANCELLED) {
                            VaultKeyringLifecycleGate.FlowStatus.CANCELLED
                        } else {
                            VaultKeyringLifecycleGate.FlowStatus.INTERRUPTED
                        },
                    )
                } else {
                    showErrorOrEnd(uiFlowId, flowSnapshot, VaultKeyringErrorCode.DECRYPT_FAILED)
                }
                return
            }

            vaultRepository.syncIfNecessary()

            val postSyncStatus = lifecycleGate.flowStatus(flowSnapshot)
            if (postSyncStatus != VaultKeyringLifecycleGate.FlowStatus.CURRENT ||
                !lifecycleGate.isSessionCurrent(sessionSnapshot)
            ) {
                handleFlowEnded(
                    uiFlowId = uiFlowId,
                    flowSnapshot = flowSnapshot,
                    status = if (postSyncStatus == VaultKeyringLifecycleGate.FlowStatus.CANCELLED) {
                        VaultKeyringLifecycleGate.FlowStatus.CANCELLED
                    } else {
                        VaultKeyringLifecycleGate.FlowStatus.INTERRUPTED
                    },
                )
                return
            }

            // A cached key the Keystore cannot use is offered again, so signing in replaces it.
            val alreadyCached = userKeyStore.hasCachedKeyFor(
                vaultUserUuid = userId,
                issuer = outcome.metadata.issuer,
            ) && userKeyStore.prepareUnlock(
                expectedVaultUserUuid = userId,
                expectedIssuer = outcome.metadata.issuer,
            ) is VaultUserKeyStore.PrepareResult.Ready
            val recordScope = accountStore.getRecordScope(userId)
            if (!alreadyCached &&
                recordScope != null &&
                !accountStore.isDeviceUnlockDeclined(userId)
            ) {
                when (val prepared = userKeyStore.prepareSave()) {
                    is VaultUserKeyStore.PrepareResult.Ready -> {
                        val sessionId = sessionCounter.incrementAndGet()
                        val offered = lifecycleGate.withGate {
                            val eligible = lifecycleGate.isFlowCurrent(
                                snapshot = flowSnapshot,
                                currentActiveUserId = authDiskSource.userState?.activeUserId,
                                checkActiveUserUnchanged = true,
                            ) &&
                                lifecycleGate.isSessionCurrent(sessionSnapshot) &&
                                accountStore.hasValidKindRecord(userId) &&
                                authDiskSource.userState?.accounts?.keys?.any {
                                    VaultKeyringUuid.equalsCanonical(it, userId)
                                } == true &&
                                !authDiskSource
                                    .getAccountTokens(userId = userId)
                                    ?.accessToken
                                    .isNullOrBlank()
                            if (!eligible) {
                                userKeyStore.cancelSave()
                                false
                            } else {
                                val timeoutJob = scope.launch {
                                    delay(biometricOfferTimeoutMs)
                                    expireBiometricOfferIfMatching(sessionId)
                                }
                                synchronized(stateLock) {
                                    pendingBiometricSave?.wipeAndCancel()
                                    pendingBiometricSave = PendingBiometricSave(
                                        sessionId = sessionId,
                                        cipher = prepared.cipher,
                                        verifiedKey = verifiedKey,
                                        scope = recordScope,
                                        flowSnapshot = flowSnapshot,
                                        sessionSnapshot = sessionSnapshot,
                                        timeoutJob = timeoutJob,
                                    )
                                    // Together, so whatever ends the offer finds both.
                                    _stateFlow.value = SignInState.OfferBiometricCacheSave(
                                        userId = userId,
                                        cipher = prepared.cipher,
                                        sessionId = sessionId,
                                    )
                                }
                                true
                            }
                        }
                        if (offered) {
                            transferredToBiometricOffer = true
                        } else {
                            clearInProgressToIdleIfCurrent(uiFlowId)
                        }
                    }

                    VaultUserKeyStore.PrepareResult.NoDeviceLock,
                    VaultUserKeyStore.PrepareResult.DifferentAccount,
                    VaultUserKeyStore.PrepareResult.Invalidated,
                    VaultUserKeyStore.PrepareResult.Unavailable,
                        -> {
                        clearInProgressToIdleIfCurrent(uiFlowId)
                    }
                }
            } else {
                clearInProgressToIdleIfCurrent(uiFlowId)
            }
        } finally {
            if (!transferredToBiometricOffer) {
                verifiedKey.wipe()
            }
        }
    }

    /**
     * Must run inside [lifecycleGate.withGate] (invoked from
     * `VaultKeyringFlowManager.commitUnlockAtomically`). Checks the captured [flowSnapshot] and
     * [targetAccountSnapshot] before writing, updates the gate's owned active account atomically
     * with the commit, and rolls back every written disk/repository field (including the gate's
     * active account) if invalidated or if any persistence write throws mid-commit.
     */
    @Suppress("LongMethod", "LongParameterList")
    private fun commitAccountAndTokensInsideGateOrRollback(
        tokenResp: VaultKeyringApiClient.VaultTokenExchangeResponse,
        userId: String,
        email: String,
        isEmailVerified: Boolean?,
        name: String?,
        hasPremium: Boolean?,
        hostedEnvUrlData: EnvironmentUrlDataJson,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        targetSessionSnapshot: VaultKeyringLifecycleGate.SessionSnapshot,
        exchangeJob: Job?,
    ): VaultKeyringLifecycleGate.FlowSnapshot {
        if (!lifecycleGate.isFlowCurrent(
                snapshot = flowSnapshot,
                currentActiveUserId = authDiskSource.userState?.activeUserId,
                checkActiveUserUnchanged = true,
            ) ||
            !lifecycleGate.isSessionCurrent(targetSessionSnapshot) ||
            exchangeJob?.isActive == false
        ) {
            throw CancellationException("Krotri sign-in invalidated before account commit.")
        }
        val previousUserState = authDiskSource.userState
        val previousTokens = authDiskSource.getAccountTokens(userId = userId)
        val previousCryptoState = authDiskSource.getAccountCryptographicState(userId = userId)
        val previousEnvironment = environmentRepository.environment
        val previousHasLoggedIn = settingsRepository.hasUserLoggedInOrCreatedAccount
        val previousPendingAddition = userStateManager.hasPendingAccountAddition
        val previousGateActiveUserId = lifecycleGate.currentActiveUserIdInsideGate()

        val postCommitFlowSnapshot = lifecycleGate.commitActiveUserForFlowInsideGate(
            fromUserId = previousUserState?.activeUserId,
            toUserId = userId,
            originalFlowSnapshot = flowSnapshot,
            targetSessionSnapshot = targetSessionSnapshot,
        )

        var commitSucceeded = false
        try {
            persistAccountAndTokens(
                tokenResp = tokenResp,
                userId = userId,
                email = email,
                isEmailVerified = isEmailVerified,
                name = name,
                hasPremium = hasPremium,
                hostedEnvUrlData = hostedEnvUrlData,
            )

            if (!lifecycleGate.isFlowCurrent(
                    snapshot = postCommitFlowSnapshot,
                    currentActiveUserId = authDiskSource.userState?.activeUserId,
                    checkActiveUserUnchanged = true,
                ) ||
                !lifecycleGate.isSessionCurrent(targetSessionSnapshot) ||
                exchangeJob?.isActive == false
            ) {
                throw CancellationException("Krotri sign-in invalidated during account commit.")
            }
            accountStore.commitSignIn(userId)
            commitSucceeded = true
            return postCommitFlowSnapshot
        } finally {
            if (!commitSucceeded) {
                lifecycleGate.restoreActiveUserOnRollbackInsideGate(previousGateActiveUserId)
                runCatching { authDiskSource.userState = previousUserState }
                runCatching {
                    authDiskSource.storeAccountTokens(
                        userId = userId,
                        accountTokens = previousTokens,
                    )
                }
                runCatching {
                    authDiskSource.storeAccountCryptographicState(
                        userId = userId,
                        accountCryptographicState = previousCryptoState,
                    )
                }
                runCatching { environmentRepository.environment = previousEnvironment }
                runCatching {
                    settingsRepository.hasUserLoggedInOrCreatedAccount = previousHasLoggedIn
                }
                runCatching {
                    userStateManager.hasPendingAccountAddition = previousPendingAddition
                }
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
        onInsideAccountCommitForTest?.invoke()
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

    private fun clearPendingBiometricSaveIf(isMatch: (vaultUserUuid: String) -> Boolean) {
        val removed = synchronized(stateLock) {
            val current = pendingBiometricSave
            if (current != null && isMatch(current.verifiedKey.vaultUserUuid)) {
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

    /** Constants and fixed user-facing error messages for [VaultKeyringSignInCoordinator]. */
    companion object {
        private const val DEFAULT_BIOMETRIC_OFFER_TIMEOUT_MS: Long = 2L * 60L * 1000L

        /**
         * Maps a typed [VaultKeyringErrorCode] to a fixed user-facing message so raw exception
         * text or internal transport details are never displayed in the UI.
         */
        fun userFacingMessageFor(code: VaultKeyringErrorCode): String = when (code) {
            VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT ->
                VaultKeyringFlowManager.EXISTING_ORDINARY_ACCOUNT_MESSAGE

            VaultKeyringErrorCode.INVALID_TRANSCRIPT ->
                "Krotri sign-in could not be verified. Please try signing in again."

            VaultKeyringErrorCode.INVALID_AUTHORIZE_URL ->
                "Could not verify the Krotri sign-in address. Please try again."

            VaultKeyringErrorCode.INVALID_FRAGMENT ->
                "Krotri sign-in returned an invalid key handoff. Please try signing in again."

            VaultKeyringErrorCode.DOWNGRADE_REFUSED ->
                "This vault requires a newer encryption key version. Please sign in with Krotri again."

            VaultKeyringErrorCode.DECRYPT_FAILED ->
                "Could not unlock your vault encryption keys. Please sign in with Krotri again."

            VaultKeyringErrorCode.BINDING_EXPIRED ->
                "Krotri sign-in expired before completion. Please try signing in again."

            VaultKeyringErrorCode.CODE_EXPIRED ->
                "Krotri sign-in code expired. Please try signing in again."

            VaultKeyringErrorCode.SEED_MISSING ->
                "Krotri sign-in timed out or was interrupted. Please try signing in again."

            VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY ->
                "Krotri sign-in completed without your vault encryption key. Please try again."

            VaultKeyringErrorCode.ACCOUNT_IDENTITY_MISMATCH ->
                "This Krotri sign-in does not match the vault account on this phone."

            VaultKeyringErrorCode.UNAVAILABLE ->
                "Krotri sign-in is temporarily unavailable. Please try again."
        }
    }
}
