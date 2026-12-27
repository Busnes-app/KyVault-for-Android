package com.x8bit.bitwarden.ky.keyring

import android.os.SystemClock
import com.bitwarden.core.WrappedAccountCryptographicState
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/**
 * In-memory coordinator for Krotri Vault's native Android keyring sign-in and first-open
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1–§7.3, Tests A1, A5, A6, A8).
 *
 * Security invariants:
 * - Holds the ephemeral X-Wing seed ONLY in memory and wipes it in `finally` or on timeout/cancel.
 * - Never writes `#kh=`, the seed, or the 32-byte subkey to disk, SavedStateHandle, or logs (A5).
 * - Enforces the 18-minute TTL against a monotonic elapsed-realtime clock rather than wall time.
 * - Never converts an existing ordinary account in place: refuses Krotri sign-in if an ordinary
 *   local account already exists for the target `vaultUserUuid`.
 * - Non-hosted (`ky`) builds refuse native keyring start so `keyring_pk` is never sent (A8).
 */
@Suppress("LongParameterList", "TooManyFunctions")
class VaultKeyringFlowManager(
    private val apiClient: VaultKeyringApiClient,
    private val accountStore: VaultKeyringAccountStore,
    private val userKeyStore: VaultUserKeyStore,
    private val elapsedRealtimeMs: () -> Long = ::defaultElapsedRealtimeMs,
    private val isHostedBrand: Boolean = BuildConfig.IS_HOSTED_BRAND,
    private val hostedVaultOrigin: String = BuildConfig.HOSTED_VAULT_ORIGIN,
    private val hostedVaultHost: String = BuildConfig.HOSTED_VAULT_HOST,
    private val hostedIssuerOrigin: String = BuildConfig.HOSTED_ISSUER_ORIGIN,
    private val expectedClientId: String = "kyvault",
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val seedTtlMs: Long = VaultKeyringProtocol.SEED_TTL_MS,
    private val authDiskSource: AuthDiskSource? = null,
    private val settingsDiskSource: SettingsDiskSource? = null,
    private val biometricsEncryptionManager: BiometricsEncryptionManager? = null,
    private val purgeLocalVaultData: (suspend (vaultUserUuid: String) -> Boolean)? = null,
    private val lifecycleGate: VaultKeyringLifecycleGate,
) {
    /**
     * Lifecycle events emitted by the native keyring sign-in flow.
     */
    sealed class FlowEvent {
        /** No active sign-in handoff ready for token exchange. */
        data object Idle : FlowEvent()

        /** Native exchange succeeded; caller may now exchange [vaultCode] for a Vault token. */
        data class ReadyForTokenExchange(
            val vaultCode: String,
            val vaultCodeVerifier: String,
            val redirectUri: String,
            val flowEpoch: Long,
            val flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        ) : FlowEvent()

        /** Native sign-in flow failed with typed [code] and human-readable [message]. */
        data class Failed(val code: VaultKeyringErrorCode, val message: String) : FlowEvent()
    }

    /**
     * Result of [completeKeyringUnlock].
     */
    sealed class UnlockWithKeyringOutcome {
        /**
         * Verified 69-byte user key ready for `VaultLockManager.unlockVaultWithKeyringKey`.
         * Caller MUST wipe [verifiedKey] after passing it to unlock and optional cache commit.
         */
        data class Unlocked(
            val verifiedKey: KeyringVerifiedUserKey,
            val metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
            val wasFirstOpenInitialized: Boolean,
            val sessionSnapshot: VaultKeyringLifecycleGate.SessionSnapshot,
            val postCommitFlowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        ) : UnlockWithKeyringOutcome() {
            /** Convenience defensive copy of the 69-byte user key bytes. */
            val userKey: ByteArray get() = verifiedKey.copyRawKeyBytes()
        }

        /** Keyring unlock failed cleanly without persisting invalid state. */
        data class Failed(
            val code: VaultKeyringErrorCode,
            val message: String,
        ) : UnlockWithKeyringOutcome()
    }

    /** Callback supplying freshly generated Bitwarden registration keys on first open (§7.3). */
    data class GeneratedAccountKeys(
        val userKey: ByteArray,
        val userKeyId: String,
        val accountKeys: JsonElement,
        val cryptographicState: WrappedAccountCryptographicState.V2,
    ) {
        /** Zeroes [userKey] in memory. */
        fun wipe() {
            userKey.fill(0)
        }
    }

    /** Where the account keys come from that must fit the opened user key. */
    sealed class AccountKeysSource {
        /** Made on this phone for a new vault and not sent yet. */
        data class Made(val state: WrappedAccountCryptographicState.V2) : AccountKeysSource()

        /** Those of the existing vault this sign-in opens. */
        data object SignIn : AccountKeysSource()

        /** Those of another device that set the vault up during this sign-in. */
        data object Winner : AccountKeysSource()
    }

    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val lock = Any()

    init {
        lifecycleGate.registerDisallowedOuterLock("VaultKeyringFlowManager.lock", lock)
    }

    internal var onInsideCompletionCheckFlowLockForTest: (() -> Unit)? = null

    internal fun runWithFlowLockForTest(block: () -> Unit) {
        synchronized(lock) { block() }
    }

    internal fun clearPendingFlowSnapshotForTest() {
        synchronized(lock) { pendingFlowSnapshot = null }
    }
    private var pendingFlow: PendingVaultNativeFlow? = null
    private var pendingFlowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot? = null
    private var acceptedCallback: AcceptedCallback? = null
    private var activeCompletion: ActiveCompletion? = null
    private var expiryJob: Job? = null
    private var flowEpoch: Long = 0L
    private val accountWipeGenerations = mutableMapOf<String, Long>()

    private data class AcceptedCallback(
        val flow: PendingVaultNativeFlow,
        val flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        val fragment: VaultHandoffFragment?,
        val epoch: Long,
    ) {
        fun wipe() {
            flow.wipe()
            fragment?.wipe()
        }
    }

    private class ActiveCompletion(
        val accepted: AcceptedCallback,
        val epoch: Long,
        var subkey: ByteArray? = null,
    ) {
        fun wipe() {
            accepted.wipe()
            subkey?.fill(0)
        }
    }

    private data class CompletionContext(
        val completionEpoch: Long,
        val flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        val expiresAtMonotonicMs: Long,
        val vaultUserUuid: String,
        val initialWipeGen: Long,
        val expectedIssuer: String,
        val verifyAccountKeys: suspend (ByteArray, AccountKeysSource) -> Boolean,
        val onAccountKindCommitted: (
            (
                KeyringVerifiedUserKey,
                VaultKeyringAccountStore.KeyringAccountMetadata,
                VaultKeyringLifecycleGate.SessionSnapshot,
            ) -> VaultKeyringLifecycleGate.FlowSnapshot?
        )?,
        val targetSessionSnapshot: VaultKeyringLifecycleGate.SessionSnapshot,
    )

    private val _events = MutableStateFlow<FlowEvent>(FlowEvent.Idle)

    /** Observable stream of native keyring sign-in flow events. */
    val events: StateFlow<FlowEvent> = _events.asStateFlow()

    /** Current monotonic flow epoch. */
    val currentFlowEpoch: Long
        get() = synchronized(lock) { flowEpoch }

    /**
     * Step 1 (§7.2): Reserves a new flow epoch under [lock] BEFORE executing network I/O, generates
     * ephemeral X-Wing + dual PKCE credentials, calls `POST /identity/connect/native/start` (always
     * for a fresh sign-in: `prompt=login` and `max_age=0`),
     * validates the returned `authorize_url` against the pinned issuer and parameters, and stores
     * the pending flow only if the reserved epoch was not cancelled or superseded meanwhile.
     */
    @Suppress("LongMethod")
    fun startNativeFlow(
        allowLoopbackHttp: Boolean = false,
        flowSnapshot: VaultKeyringLifecycleGate.FlowSnapshot? = null,
    ): String {
        if (!isHostedBrand || hostedVaultOrigin.isBlank() || hostedIssuerOrigin.isBlank()) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Hosted Krotri Vault keyring sign-in is disabled in this build.",
            )
        }
        val capturedSnapshot = flowSnapshot
            ?: lifecycleGate.captureFlowSnapshot(
                activeUserId = authDiskSource?.userState?.activeUserId,
            )
        val reservedEpoch = synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            pendingFlow?.wipe()
            pendingFlow = null
            pendingFlowSnapshot = null
            acceptedCallback?.wipe()
            acceptedCallback = null
            activeCompletion?.wipe()
            flowEpoch++
            _events.value = FlowEvent.Idle
            flowEpoch
        }
        val creds = VaultKeyringProtocol.generateEphemeralCredentials()
        val expectedRedirectUri =
            "${hostedVaultOrigin.trimEnd('/')}${VaultKeyringProtocol.CALLBACK_PATH}"
        try {
            val startResp = apiClient.nativeStart(
                origin = hostedVaultOrigin,
                request = VaultKeyringApiClient.NativeStartRequest(
                    keyringPk = creds.keyringPk,
                    codeChallenge = creds.idpCodeChallenge,
                    vaultCodeChallenge = creds.vaultCodeChallenge,
                    state = creds.state,
                    fresh = true,
                ),
            )
            if (startResp.redirectUri != expectedRedirectUri) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_AUTHORIZE_URL,
                    "Unexpected native redirect_uri from server.",
                )
            }
            val verifiedUrl = VaultKeyringProtocol.assertNativeAuthorizeUrl(
                rawUrl = startResp.authorizeUrl,
                expectedIssuerOrigin = hostedIssuerOrigin,
                expectedRedirectUri = expectedRedirectUri,
                expectedKeyringPk = creds.keyringPk,
                expectedCodeChallenge = creds.idpCodeChallenge,
                expectedState = creds.state,
                allowLoopbackHttp = allowLoopbackHttp,
            )
            synchronized(lock) {
                if (flowEpoch != reservedEpoch) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.SEED_MISSING,
                        "Keyring sign-in flow was cancelled or superseded.",
                    )
                }
                val newFlow = PendingVaultNativeFlow(
                    vaultOrigin = hostedVaultOrigin,
                    expectedVaultHost = hostedVaultHost,
                    expectedIssuer = hostedIssuerOrigin,
                    expectedClientId = expectedClientId,
                    redirectUri = expectedRedirectUri,
                    state = creds.state,
                    keyringPk = creds.keyringPk,
                    seed = creds.seed.clone(),
                    idpCodeVerifier = creds.idpCodeVerifier,
                    idpCodeChallenge = creds.idpCodeChallenge,
                    vaultCodeVerifier = creds.vaultCodeVerifier,
                    vaultCodeChallenge = creds.vaultCodeChallenge,
                    expiresAtMonotonicMs = elapsedRealtimeMs() + seedTtlMs,
                )
                pendingFlow = newFlow
                pendingFlowSnapshot = capturedSnapshot
                scheduleExpiryLocked(reservedEpoch, newFlow.expiresAtMonotonicMs)
            }
            return verifiedUrl
        } finally {
            creds.wipe()
        }
    }

    /**
     * Step 2–3 (§7.2): Invoked by [VaultKeyringCallbackActivity] with the raw App Link URI.
     * Returns `true` ONLY when `state`, host, path, and scheme match the live pending flow;
     * forged or stale callbacks return `false` without touching the live seed.
     */
    @Suppress("LongMethod", "ReturnCount")
    fun deliverCallback(
        rawUri: String,
        allowLoopbackHttp: Boolean = false,
    ): Deferred<Boolean> {
        val result = CompletableDeferred<Boolean>()
        val flowSnapshot: PendingVaultNativeFlow
        val lifecycleSnapshot: VaultKeyringLifecycleGate.FlowSnapshot
        val currentEpoch: Long
        val parsed: VaultCallbackParseResult
        synchronized(lock) {
            val active = pendingFlow
            if (active == null) {
                // Keep expiryJob intact if an acceptedCallback or activeCompletion owns it.
                result.complete(false)
                return result
            }
            if (isExpired(active.expiresAtMonotonicMs)) {
                expiryJob?.cancel()
                expiryJob = null
                active.wipe()
                pendingFlow = null
                pendingFlowSnapshot = null
                result.complete(false)
                return result
            }
            parsed = VaultKeyringProtocol.parseCallbackUri(
                rawUri = rawUri,
                expectedHost = active.expectedVaultHost,
                expectedState = active.state,
                allowLoopbackHttp = allowLoopbackHttp,
            )
            if (parsed is VaultCallbackParseResult.Ignored) {
                result.complete(false)
                return result
            }
            pendingFlow = null
            val capturedSnapshot = pendingFlowSnapshot
            pendingFlowSnapshot = null
            if (capturedSnapshot == null) {
                expiryJob?.cancel()
                expiryJob = null
                active.wipe()
                result.complete(false)
                return result
            }
            lifecycleSnapshot = capturedSnapshot
            flowSnapshot = active
            currentEpoch = flowEpoch
        }

        when (parsed) {
            is VaultCallbackParseResult.Ignored -> result.complete(false)
            is VaultCallbackParseResult.OAuthError -> {
                failCallbackOnEpoch(
                    currentEpoch = currentEpoch,
                    code = VaultKeyringErrorCode.UNAVAILABLE,
                    message = parsed.errorDescription.ifBlank { parsed.error },
                )
                flowSnapshot.wipe()
                result.complete(true)
            }
            is VaultCallbackParseResult.FragmentRejected -> {
                failCallbackOnEpoch(
                    currentEpoch = currentEpoch,
                    code = parsed.code,
                    message = parsed.message,
                )
                flowSnapshot.wipe()
                result.complete(true)
            }
            is VaultCallbackParseResult.Success -> {
                launchNativeExchange(
                    parsed = parsed,
                    flowSnapshot = flowSnapshot,
                    lifecycleSnapshot = lifecycleSnapshot,
                    currentEpoch = currentEpoch,
                    result = result,
                )
            }
        }
        return result
    }

    private fun failCallbackOnEpoch(
        currentEpoch: Long,
        code: VaultKeyringErrorCode,
        message: String,
    ) {
        synchronized(lock) {
            if (flowEpoch == currentEpoch) {
                expiryJob?.cancel()
                expiryJob = null
                _events.value = FlowEvent.Failed(code, message)
            }
        }
    }

    @Suppress("LongMethod", "TooGenericExceptionCaught")
    private fun launchNativeExchange(
        parsed: VaultCallbackParseResult.Success,
        flowSnapshot: PendingVaultNativeFlow,
        lifecycleSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        currentEpoch: Long,
        result: CompletableDeferred<Boolean>,
    ) {
        scope.launch {
            var verdict = false
            var retainedFlow = false
            try {
                val exchangeResp = apiClient.nativeExchange(
                    origin = flowSnapshot.vaultOrigin,
                    request = VaultKeyringApiClient.NativeExchangeRequest(
                        code = parsed.code,
                        state = parsed.state,
                        codeVerifier = flowSnapshot.idpCodeVerifier,
                        keyringPk = flowSnapshot.keyringPk,
                    ),
                )
                verifyExchangeResponseState(exchangeResp, flowSnapshot.state)
                retainedFlow = acceptExchangeLocked(
                    currentEpoch = currentEpoch,
                    flowSnapshot = flowSnapshot,
                    lifecycleSnapshot = lifecycleSnapshot,
                    fragment = parsed.fragment,
                    vaultCode = exchangeResp.code,
                )
                verdict = retainedFlow || synchronized(lock) {
                    flowEpoch == currentEpoch && _events.value is FlowEvent.Failed
                }
            } catch (e: VaultKeyringException) {
                verdict = failExchangeLocked(
                    currentEpoch = currentEpoch,
                    code = e.code,
                    message = e.message ?: "Native exchange failed.",
                )
            } catch (e: Exception) {
                verdict = failExchangeLocked(
                    currentEpoch = currentEpoch,
                    code = VaultKeyringErrorCode.UNAVAILABLE,
                    message = e.message ?: "Native exchange failed.",
                )
            } finally {
                if (!retainedFlow) {
                    flowSnapshot.wipe()
                    parsed.fragment?.wipe()
                }
                result.complete(verdict)
            }
        }
    }

    private fun verifyExchangeResponseState(
        exchangeResp: VaultKeyringApiClient.NativeExchangeResponse,
        expectedState: String,
    ) {
        val returnedState = exchangeResp.state
        val stateMatches = !returnedState.isNullOrBlank() &&
            MessageDigest.isEqual(
                returnedState.toByteArray(StandardCharsets.UTF_8),
                expectedState.toByteArray(StandardCharsets.UTF_8),
            )
        if (exchangeResp.code.isBlank() || !stateMatches) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Native exchange response state mismatch.",
            )
        }
    }

    private fun acceptExchangeLocked(
        currentEpoch: Long,
        flowSnapshot: PendingVaultNativeFlow,
        lifecycleSnapshot: VaultKeyringLifecycleGate.FlowSnapshot,
        fragment: VaultHandoffFragment?,
        vaultCode: String,
    ): Boolean = synchronized(lock) {
        if (flowEpoch != currentEpoch) {
            false
        } else if (isExpired(flowSnapshot.expiresAtMonotonicMs)) {
            expiryJob?.cancel()
            expiryJob = null
            acceptedCallback?.wipe()
            acceptedCallback = null
            _events.value = FlowEvent.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in timed out. Please sign in again.",
            )
            false
        } else {
            acceptedCallback?.wipe()
            acceptedCallback = AcceptedCallback(
                flow = flowSnapshot,
                flowSnapshot = lifecycleSnapshot,
                fragment = fragment,
                epoch = currentEpoch,
            )
            scheduleExpiryLocked(currentEpoch, flowSnapshot.expiresAtMonotonicMs)
            _events.value = FlowEvent.ReadyForTokenExchange(
                vaultCode = vaultCode,
                vaultCodeVerifier = flowSnapshot.vaultCodeVerifier,
                redirectUri = flowSnapshot.redirectUri,
                flowEpoch = currentEpoch,
                flowSnapshot = lifecycleSnapshot,
            )
            true
        }
    }

    private fun failExchangeLocked(
        currentEpoch: Long,
        code: VaultKeyringErrorCode,
        message: String,
    ): Boolean = synchronized(lock) {
        if (flowEpoch == currentEpoch) {
            expiryJob?.cancel()
            expiryJob = null
            acceptedCallback?.wipe()
            acceptedCallback = null
            _events.value = FlowEvent.Failed(code, message)
            true
        } else {
            false
        }
    }

    /**
     * Step 4–6 (§7.2–§7.3, Test A6): Verifies JWT subject and required [expectedFlowEpoch], keeps
     * an active monotonic expiry timer during completion, unwraps `#kh=` and `keyring/1`, refuses
     * sign-in if an ordinary local account already exists for [vaultUserUuid], awaits any pending
     * logout cleanup and scrubs leftover ordinary credentials before persisting immutable kind +
     * monotonic `keyVersion` with synchronous `commit()`, and returns a [KeyringVerifiedUserKey].
     *
     * [verifyAccountKeys] says whether the user key opens the complete V2 account keys. It must
     * neither keep nor change the key. Nothing is sent or stored before it has said yes.
     */
    @Suppress("CyclomaticComplexMethod", "LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    suspend fun completeKeyringUnlock(
        accessToken: String,
        vaultUserUuid: String,
        expectedFlowEpoch: Long,
        generateFirstOpenKeys: suspend () -> GeneratedAccountKeys,
        verifyAccountKeys: suspend (userKey: ByteArray, source: AccountKeysSource) -> Boolean,
        onAccountKindCommitted: (
            (
                KeyringVerifiedUserKey,
                VaultKeyringAccountStore.KeyringAccountMetadata,
                VaultKeyringLifecycleGate.SessionSnapshot,
            ) -> VaultKeyringLifecycleGate.FlowSnapshot?
        )? = null,
        initialTargetSessionSnapshot: VaultKeyringLifecycleGate.SessionSnapshot? = null,
    ): UnlockWithKeyringOutcome {
        val canonicalUserId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        val tokenSubject = VaultKeyringJsonGuard.extractJwtSubjectOrNull(accessToken)
        if (tokenSubject == null || !VaultKeyringUuid.equalsCanonical(tokenSubject, canonicalUserId)) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Access token subject does not match target account.",
            )
        }

        val (completion, initialWipeGen) = acquireActiveCompletion(
            expectedFlowEpoch = expectedFlowEpoch,
            vaultUserUuid = canonicalUserId,
        ) ?: return UnlockWithKeyringOutcome.Failed(
            VaultKeyringErrorCode.SEED_MISSING,
            "No matching active keyring handoff to complete.",
        )

        val accepted = completion.accepted
        val targetSessionSnapshot = initialTargetSessionSnapshot
            ?: lifecycleGate.captureSessionSnapshot(canonicalUserId)
        val ctx = CompletionContext(
            completionEpoch = completion.epoch,
            flowSnapshot = accepted.flowSnapshot,
            expiresAtMonotonicMs = accepted.flow.expiresAtMonotonicMs,
            vaultUserUuid = canonicalUserId,
            initialWipeGen = initialWipeGen,
            expectedIssuer = accepted.flow.expectedIssuer,
            onAccountKindCommitted = onAccountKindCommitted,
            verifyAccountKeys = verifyAccountKeys,
            targetSessionSnapshot = targetSessionSnapshot,
        )

        try {
            checkCompletionState(ctx)?.let { return it }
            val binding = apiClient.claimBinding(
                origin = accepted.flow.vaultOrigin,
                accessToken = accessToken,
            )
            checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
            if (!binding.handoffExpected) {
                return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY,
                    "Keyring handoff not expected for this account.",
                )
            }
            val fragment = accepted.fragment
                ?: return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY,
                    "Sign-in completed without encryption key handoff.",
                )

            val subkey = unwrapHandoffSubkey(completion, binding, fragment, ctx)
                ?: return checkCompletionState(ctx, bindingIssuer = binding.issuer)
                    ?: UnlockWithKeyringOutcome.Failed(
                        VaultKeyringErrorCode.SEED_MISSING,
                        "Keyring sign-in flow was cancelled or expired.",
                    )

            val getOutcome = apiClient.getKeyring(accepted.flow.vaultOrigin, accessToken)
            checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }

            return handleKeyringGetOutcome(
                getOutcome = getOutcome,
                origin = accepted.flow.vaultOrigin,
                accessToken = accessToken,
                subkey = subkey,
                binding = binding,
                keyVersion = fragment.keyVersion,
                generateFirstOpenKeys = generateFirstOpenKeys,
                ctx = ctx,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultKeyringException) {
            return UnlockWithKeyringOutcome.Failed(e.code, e.message ?: "Keyring unlock failed.")
        } catch (e: Exception) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                e.message ?: "Keyring unlock failed.",
            )
        } finally {
            releaseActiveCompletion(completion)
        }
    }

    private fun acquireActiveCompletion(
        expectedFlowEpoch: Long,
        vaultUserUuid: String,
    ): Pair<ActiveCompletion, Long>? = synchronized(lock) {
        val current = acceptedCallback ?: return@synchronized null
        if (current.epoch != expectedFlowEpoch || flowEpoch != expectedFlowEpoch) {
            return@synchronized null
        }
        acceptedCallback = null
        val active = ActiveCompletion(accepted = current, epoch = current.epoch)
        activeCompletion = active
        scheduleExpiryLocked(current.epoch, current.flow.expiresAtMonotonicMs)
        active to (accountWipeGenerations[vaultUserUuid] ?: 0L)
    }

    private fun releaseActiveCompletion(completion: ActiveCompletion) {
        synchronized(lock) {
            completion.wipe()
            if (activeCompletion === completion) {
                activeCompletion = null
                if (pendingFlow == null && acceptedCallback == null) {
                    expiryJob?.cancel()
                    expiryJob = null
                }
            }
        }
    }

    private fun unwrapHandoffSubkey(
        completion: ActiveCompletion,
        binding: VaultKeyringBinding,
        fragment: VaultHandoffFragment,
        ctx: CompletionContext,
    ): ByteArray? {
        val accepted = completion.accepted
        if (checkGateStateOutsideFlowLock(ctx, bindingIssuer = binding.issuer) != null) {
            return null
        }
        val (seedSnapshot, fragmentSnapshot) = synchronized(lock) {
            if (checkFlowLockStateOnlyLocked(ctx, bindingIssuer = binding.issuer) != null) {
                return null
            }
            accepted.flow.seed.clone() to VaultHandoffFragment(
                kh = fragment.kh.clone(),
                khPk = fragment.khPk,
                keyVersion = fragment.keyVersion,
                keyringVersion = fragment.keyringVersion,
            )
        }
        val subkey = try {
            VaultKeyringProtocol.openHandoffPacket(
                seed = seedSnapshot,
                binding = binding,
                fragment = fragmentSnapshot,
                expectedIssuer = ctx.expectedIssuer,
                expectedClientId = accepted.flow.expectedClientId,
                expectedRedirectUri = accepted.flow.redirectUri,
                expectedKeyringPk = accepted.flow.keyringPk,
            )
        } finally {
            seedSnapshot.fill(0)
            fragmentSnapshot.wipe()
        }
        val flowOk = synchronized(lock) {
            accepted.wipe()
            completion.subkey = subkey
            checkFlowLockStateOnlyLocked(ctx, bindingIssuer = binding.issuer) == null
        }
        if (!flowOk || checkGateStateOutsideFlowLock(ctx, bindingIssuer = binding.issuer) != null) {
            return null
        }
        return subkey
    }

    @Suppress("LongParameterList")
    private suspend fun handleKeyringGetOutcome(
        getOutcome: VaultKeyringApiClient.GetKeyringOutcome,
        origin: String,
        accessToken: String,
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        keyVersion: Int,
        generateFirstOpenKeys: suspend () -> GeneratedAccountKeys,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome = when (getOutcome) {
        is VaultKeyringApiClient.GetKeyringOutcome.Found -> openEnvelopeAndCommit(
            subkey = subkey,
            binding = binding,
            envelopeResp = getOutcome.envelope,
            accountKeysSource = AccountKeysSource.SignIn,
            ctx = ctx,
        )
        VaultKeyringApiClient.GetKeyringOutcome.NotInitialized -> {
            if (!binding.allowance) {
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY,
                    "Vault is not initialized and no first-open allowance was granted.",
                )
            } else {
                initializeOrRecoverRace(
                    origin = origin,
                    accessToken = accessToken,
                    subkey = subkey,
                    binding = binding,
                    keyVersion = keyVersion,
                    generateFirstOpenKeys = generateFirstOpenKeys,
                    ctx = ctx,
                )
            }
        }
        is VaultKeyringApiClient.GetKeyringOutcome.Failed -> UnlockWithKeyringOutcome.Failed(
            VaultKeyringErrorCode.UNAVAILABLE,
            "Could not fetch keyring envelope (${getOutcome.message}).",
        )
    }

    @Suppress("LongMethod", "LongParameterList", "ReturnCount")
    private suspend fun initializeOrRecoverRace(
        origin: String,
        accessToken: String,
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        keyVersion: Int,
        generateFirstOpenKeys: suspend () -> GeneratedAccountKeys,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome {
        checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
        val generated = try {
            generateFirstOpenKeys()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            return setupFailed("The account keys could not be made.")
        }
        return try {
            val areKeysUsable = ctx.verifyAccountKeys(
                generated.userKey,
                AccountKeysSource.Made(state = generated.cryptographicState),
            )
            if (!areKeysUsable) return setupFailed("The new account keys could not be opened.")
            checkGateStateOutsideFlowLock(ctx, bindingIssuer = binding.issuer)?.let { return it }
            val subkeyCopy = synchronized(lock) {
                checkFlowLockStateOnlyLocked(ctx, bindingIssuer = binding.issuer)?.let { return it }
                subkey.clone()
            }
            val sealedEnvelope = try {
                KeyringUserKeyEnvelope.seal(
                    subkey = subkeyCopy,
                    userKey = generated.userKey,
                    orgId = binding.orgId,
                    userId = binding.userId,
                    keyVersion = keyVersion,
                )
            } finally {
                subkeyCopy.fill(0)
            }
            val initOutcome = apiClient.initialize(
                origin = origin,
                accessToken = accessToken,
                request = VaultKeyringApiClient.InitializeRequest(
                    keyringUserKey = Base64.getEncoder().encodeToString(sealedEnvelope),
                    keyVersion = keyVersion,
                    userKeyId = generated.userKeyId,
                    accountKeys = generated.accountKeys,
                ),
            )
            checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
            when (initOutcome) {
                VaultKeyringApiClient.InitializeOutcome.Initialized -> {
                    val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = ctx.vaultUserUuid,
                        issuer = binding.issuer,
                        orgId = binding.orgId,
                        kyUserId = binding.userId,
                        keyVersion = keyVersion,
                        hasMasterPassword = false,
                    )
                    commitUnlockAtomically(
                        rawUserKey = generated.userKey.clone(),
                        metadata = metadata,
                        wasFirstOpenInitialized = true,
                        ctx = ctx,
                    )
                }
                VaultKeyringApiClient.InitializeOutcome.AlreadyInitialized -> {
                    val retryGet = apiClient.getKeyring(origin, accessToken)
                    checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
                    when (retryGet) {
                        is VaultKeyringApiClient.GetKeyringOutcome.Found -> openEnvelopeAndCommit(
                            subkey = subkey,
                            binding = binding,
                            envelopeResp = retryGet.envelope,
                            accountKeysSource = AccountKeysSource.Winner,
                            ctx = ctx,
                        )
                        else -> UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Vault initialized concurrently but envelope could not be fetched.",
                        )
                    }
                }
                is VaultKeyringApiClient.InitializeOutcome.Failed ->
                    if (initOutcome.statusCode in CLIENT_ERROR_CODES) {
                        setupFailed("Vault initialization was refused (${initOutcome.message}).")
                    } else {
                        // Without an answer nobody knows whether the server saved the keys.
                        UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Vault initialization failed (${initOutcome.message}).",
                        )
                    }
            }
        } finally {
            generated.wipe()
        }
    }

    private fun setupFailed(message: String): UnlockWithKeyringOutcome.Failed =
        UnlockWithKeyringOutcome.Failed(VaultKeyringErrorCode.SETUP_FAILED, message)

    @Suppress("ReturnCount")
    private suspend fun openEnvelopeAndCommit(
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        envelopeResp: VaultKeyringApiClient.KeyringEnvelopeResponse,
        accountKeysSource: AccountKeysSource,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome {
        checkGateStateOutsideFlowLock(ctx, bindingIssuer = binding.issuer)?.let { return it }
        val subkeyCopy = synchronized(lock) {
            checkFlowLockStateOnlyLocked(ctx, bindingIssuer = binding.issuer)?.let { return it }
            subkey.clone()
        }
        val rawEnvelope = envelopeResp.decodeEnvelopeBytes()
        val rawUserKey = try {
            KeyringUserKeyEnvelope.open(
                subkey = subkeyCopy,
                envelope = rawEnvelope,
                orgId = binding.orgId,
                userId = binding.userId,
                keyVersion = envelopeResp.keyVersion,
            )
        } finally {
            subkeyCopy.fill(0)
        }
        val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = ctx.vaultUserUuid,
            issuer = binding.issuer,
            orgId = binding.orgId,
            kyUserId = binding.userId,
            keyVersion = envelopeResp.keyVersion,
            hasMasterPassword = envelopeResp.hasMasterPassword,
        )
        var isHandedOver = false
        try {
            if (!ctx.verifyAccountKeys(rawUserKey, accountKeysSource)) {
                return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.DECRYPT_FAILED,
                    "The user key does not open complete V2 account keys.",
                )
            }
            checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
            isHandedOver = true
            return commitUnlockAtomically(
                rawUserKey = rawUserKey,
                metadata = metadata,
                wasFirstOpenInitialized = false,
                ctx = ctx,
            )
        } finally {
            if (!isHandedOver) rawUserKey.fill(0)
        }
    }

    @Suppress("LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    private suspend fun commitUnlockAtomically(
        rawUserKey: ByteArray,
        metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
        wasFirstOpenInitialized: Boolean,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome {
        val verifiedKey = KeyringVerifiedUserKey.Verified(
            vaultUserUuid = ctx.vaultUserUuid,
            issuer = metadata.issuer,
            rawKey = rawUserKey,
        )
        var committed = false
        try {
            return accountStore.withAccountCreationLock {
                val userId = ctx.vaultUserUuid
                if (isExistingOrdinaryLocalAccount(userId)) {
                    return@withAccountCreationLock UnlockWithKeyringOutcome.Failed(
                        VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT,
                        EXISTING_ORDINARY_ACCOUNT_MESSAGE,
                    )
                }

                if (accountStore.isWipePending(userId) || accountStore.isSignOutPending(userId)) {
                    // Finish what an earlier wipe or sign-out left, so this starts afresh.
                    accountStore.clearAccount(userId)
                }
                val isFreshRegistration = !accountStore.hasValidKindRecord(userId)
                if (isFreshRegistration) {
                    val purged = try {
                        purgeLocalVaultData?.invoke(userId) ?: true
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        return@withAccountCreationLock UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Could not clear leftover local vault data for account.",
                        )
                    }
                    if (!purged) {
                        return@withAccountCreationLock UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Local vault data for account was not empty after cleanup.",
                        )
                    }
                    if (isExistingOrdinaryLocalAccount(userId)) {
                        return@withAccountCreationLock UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT,
                            EXISTING_ORDINARY_ACCOUNT_MESSAGE,
                        )
                    }
                    checkCompletionState(ctx, bindingIssuer = metadata.issuer)?.let {
                        return@withAccountCreationLock it
                    }
                    if (!purgeAndVerifyLeftoverOrdinaryCredentials(userId)) {
                        return@withAccountCreationLock UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Could not clear leftover ordinary credentials for account.",
                        )
                    }
                }

                accountStore.prepareAccess(userId).use { access ->
                    accountStore.withAccountRegistrationLock(userId) {
                        lifecycleGate.withGate {
                            if (isExistingOrdinaryLocalAccount(userId)) {
                                return@withGate UnlockWithKeyringOutcome.Failed(
                                    VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT,
                                    EXISTING_ORDINARY_ACCOUNT_MESSAGE,
                                )
                            }
                            if (!lifecycleGate.isFlowCurrent(
                                    snapshot = ctx.flowSnapshot,
                                    currentActiveUserId = authDiskSource?.userState?.activeUserId,
                                    checkActiveUserUnchanged = true,
                                ) ||
                                !lifecycleGate.isSessionCurrent(ctx.targetSessionSnapshot)
                            ) {
                                return@withGate UnlockWithKeyringOutcome.Failed(
                                    VaultKeyringErrorCode.SEED_MISSING,
                                    "Keyring sign-in flow was cancelled or superseded.",
                                )
                            }
                            val targetSessionSnapshot = ctx.targetSessionSnapshot
                            val hadProvenanceBefore =
                                authDiskSource?.hasKeyringAccountProvenance(userId) == true
                            val previousMetadata = accountStore.getMetadata(userId)
                            val createdKindRecord = previousMetadata == null
                            val failure = persistKindAndProvenanceLocked(
                                metadata = metadata,
                                ctx = ctx,
                                createdKindRecord = createdKindRecord,
                                previousMetadata = previousMetadata,
                            )
                            if (failure != null) {
                                return@withGate failure
                            }
                            val postCommitSnapshot = try {
                                val callback = ctx.onAccountKindCommitted
                                if (callback != null) {
                                    callback.invoke(
                                        verifiedKey,
                                        metadata,
                                        targetSessionSnapshot,
                                    ) ?: lifecycleGate.postCommitFlowSnapshot(
                                        original = ctx.flowSnapshot,
                                        committedTarget = targetSessionSnapshot,
                                    )
                                } else {
                                    if (!lifecycleGate.isFlowCurrent(ctx.flowSnapshot) ||
                                        !lifecycleGate.isSessionCurrent(targetSessionSnapshot)
                                    ) {
                                        throw CancellationException(
                                            "Keyring sign-in invalidated during account commit.",
                                        )
                                    }
                                    accountStore.commitSignIn(userId)
                                    lifecycleGate.postCommitFlowSnapshot(
                                        original = ctx.flowSnapshot,
                                        committedTarget = targetSessionSnapshot,
                                    )
                                }
                            } catch (e: Throwable) {
                                // Restore exact pre-commit kind and provenance state: never delete
                                // durable provenance or a kind record that this flow did not
                                // create.
                                if (previousMetadata == null) {
                                    accountStore.clearAccount(userId)
                                } else {
                                    accountStore.restoreMetadataOnRollback(previousMetadata)
                                }
                                if (!hadProvenanceBefore) {
                                    authDiskSource?.storeKeyringAccountProvenance(
                                        userId = userId,
                                        isKeyring = false,
                                    )
                                }
                                throw e
                            }
                            accountStore.confirmAccess(userId, access)
                            // Advance the per-UUID registration epoch only at the atomic commit
                            // point (after kind, provenance, tokens, and userState have all committed)
                            // so a failed or cancelled sign-in never skips a queued logout vault
                            // deletion.
                            accountStore.advanceRegistrationEpoch(userId)
                            committed = true
                            UnlockWithKeyringOutcome.Unlocked(
                                verifiedKey = verifiedKey,
                                metadata = metadata,
                                wasFirstOpenInitialized = wasFirstOpenInitialized,
                                sessionSnapshot = targetSessionSnapshot,
                                postCommitFlowSnapshot = postCommitSnapshot,
                            )
                        }
                    }
                }
            }
        } finally {
            if (!committed) {
                verifiedKey.wipe()
            }
        }
    }

    private fun isExistingOrdinaryLocalAccount(userId: String): Boolean {
        val hasUserStateAccount =
            authDiskSource?.userState?.accounts?.keys?.any {
                VaultKeyringUuid.equalsCanonical(it, userId)
            } == true
        val hasInFlightOrdinaryLogin = accountStore.isOrdinaryLoginInProgress(userId)
        val hasLocalAccount = hasUserStateAccount || hasInFlightOrdinaryLogin
        val isKnownKeyring = accountStore.isKeyringAccount(userId) ||
            authDiskSource?.hasKeyringAccountProvenance(userId) == true
        return hasLocalAccount && !isKnownKeyring
    }

    @Suppress("TooGenericExceptionCaught")
    private fun persistKindAndProvenanceLocked(
        metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
        ctx: CompletionContext,
        createdKindRecord: Boolean,
        previousMetadata: VaultKeyringAccountStore.KeyringAccountMetadata?,
    ): UnlockWithKeyringOutcome.Failed? = synchronized(lock) {
        // Gate state (isFlowCurrent + isSessionCurrent) was already verified inside
        // lifecycleGate.withGate immediately above; check only FlowManager.lock state here so
        // FlowManager.lock never calls back into lifecycleGate.
        val checkFailure = checkFlowLockStateOnlyLocked(
            ctx = ctx,
            bindingIssuer = metadata.issuer,
        )
        if (checkFailure != null) {
            checkFailure
        } else {
            try {
                accountStore.registerOrVerifyAccount(metadata)
                val provenanceCommitted = authDiskSource?.storeKeyringAccountProvenance(
                    userId = metadata.vaultUserUuid,
                    isKeyring = true,
                ) ?: true
                if (!provenanceCommitted) {
                    if (previousMetadata == null) {
                        accountStore.clearAccount(metadata.vaultUserUuid)
                    } else {
                        accountStore.restoreMetadataOnRollback(previousMetadata)
                    }
                    UnlockWithKeyringOutcome.Failed(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Failed to persist keyring account provenance.",
                    )
                } else {
                    flowEpoch++
                    null
                }
            } catch (e: VaultKeyringException) {
                UnlockWithKeyringOutcome.Failed(
                    e.code,
                    e.message ?: "Failed to persist keyring account record.",
                )
            } catch (e: Exception) {
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    e.message ?: "Failed to persist keyring account record.",
                )
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun purgeAndVerifyLeftoverOrdinaryCredentials(userId: String): Boolean {
        val authDisk = authDiskSource
        if (authDisk != null) {
            if (!authDisk.scrubOrdinaryCredentialsSynchronously(userId = userId)) {
                return false
            }
            val hasActiveAccount = authDisk.userState?.accounts?.keys?.any {
                VaultKeyringUuid.equalsCanonical(it, userId)
            } == true
            if (!hasActiveAccount) {
                // Scrub any orphaned tokens left behind by a prior failed/crashed ordinary login.
                authDisk.storeAccountTokens(userId = userId, accountTokens = null)
            }
        }
        biometricsEncryptionManager?.clearBiometrics(userId = userId)
        val settingsDisk = settingsDiskSource
        if (settingsDisk != null &&
            !settingsDisk.ensureDefaultKeyringTimeoutSynchronously(
                userId = userId,
                defaultMinutes = DEFAULT_KEYRING_TIMEOUT_MINUTES,
            )
        ) {
            return false
        }
        val authClean = authDisk == null || areOrdinaryAuthCredentialsAbsent(authDisk, userId)
        val timeoutClean = settingsDisk == null ||
            settingsDisk.getVaultTimeoutInMinutes(userId) != null
        return authClean && timeoutClean
    }

    @Suppress("DEPRECATION")
    private fun areOrdinaryAuthCredentialsAbsent(
        authDisk: AuthDiskSource,
        userId: String,
    ): Boolean {
        val pinValues = listOf<Any?>(
            authDisk.getEncryptedPin(userId),
            authDisk.getPinLength(userId),
            authDisk.getPinProtectedUserKey(userId),
            authDisk.getEphemeralPinProtectedUserKeyEnvelope(userId),
            authDisk.getPersistentPinProtectedUserKeyEnvelope(userId),
        )
        val keyValues = listOf<Any?>(
            authDisk.getDeviceKey(userId),
            authDisk.getUserAutoUnlockKey(userId),
            authDisk.getUserBiometricUnlockKey(userId),
            authDisk.getUserBiometricInitVector(userId),
        )
        return pinValues.all { it == null } &&
            keyValues.all { it == null } &&
            authDisk.getShouldTrustDevice(userId) != true
    }

    /**
     * Checks gate epochs OUTSIDE [lock] first, then checks [lock]-owned state without re-entering
     * [lifecycleGate], maintaining the strict acyclic lock order (`gateLock -> FlowManager.lock`).
     */
    private fun checkCompletionState(
        ctx: CompletionContext,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? {
        checkGateStateOutsideFlowLock(ctx = ctx, bindingIssuer = bindingIssuer)?.let { return it }
        return synchronized(lock) {
            onInsideCompletionCheckFlowLockForTest?.invoke()
            checkFlowLockStateOnlyLocked(ctx = ctx, bindingIssuer = bindingIssuer)
        }
    }

    /** Checks lifecycle-gate epochs strictly OUTSIDE [lock]. */
    @Suppress("ReturnCount")
    private fun checkGateStateOutsideFlowLock(
        ctx: CompletionContext,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? {
        if (bindingIssuer != null && bindingIssuer != ctx.expectedIssuer) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Keyring binding coordinates do not match.",
            )
        }
        if (!lifecycleGate.isFlowCurrent(
                snapshot = ctx.flowSnapshot,
                currentActiveUserId = authDiskSource?.userState?.activeUserId,
                checkActiveUserUnchanged = true,
            ) ||
            !lifecycleGate.isSessionCurrent(ctx.targetSessionSnapshot)
        ) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in flow was cancelled or superseded.",
            )
        }
        if (isExpired(ctx.expiresAtMonotonicMs)) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in timed out. Please sign in again.",
            )
        }
        return null
    }

    /** Checks only [lock]-owned fields and monotonic clock; NEVER touches [lifecycleGate]. */
    @Suppress("ReturnCount")
    private fun checkFlowLockStateOnlyLocked(
        ctx: CompletionContext,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? {
        if (bindingIssuer != null && bindingIssuer != ctx.expectedIssuer) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Keyring binding coordinates do not match.",
            )
        }
        if (flowEpoch != ctx.completionEpoch) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in flow was cancelled or superseded.",
            )
        }
        if ((accountWipeGenerations[ctx.vaultUserUuid] ?: 0L) != ctx.initialWipeGen) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring account state was wiped during unlock.",
            )
        }
        if (isExpired(ctx.expiresAtMonotonicMs)) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in timed out. Please sign in again.",
            )
        }
        return null
    }

    /**
     * Cancels any active pending flow, accepted callback, or in-flight completion and zeroes all
     * held seed, `#kh=`, and subkey buffers immediately.
     */
    fun cancelPendingFlow() {
        lifecycleGate.requestCancel()
        lifecycleGate.withGate {
            lifecycleGate.bumpSignInCancelledInsideGate()
            synchronized(lock) {
                expiryJob?.cancel()
                expiryJob = null
                pendingFlow?.wipe()
                pendingFlow = null
                pendingFlowSnapshot = null
                acceptedCallback?.wipe()
                acceptedCallback = null
                activeCompletion?.wipe()
                flowEpoch++
                _events.value = FlowEvent.Idle
            }
        }
    }

    private fun isExpired(expiresAtMonotonicMs: Long): Boolean =
        elapsedRealtimeMs() >= expiresAtMonotonicMs

    private fun scheduleExpiryLocked(epoch: Long, expiresAtMonotonicMs: Long) {
        expiryJob?.cancel()
        expiryJob = scope.launch {
            while (true) {
                val remainingMs = synchronized(lock) {
                    if (flowEpoch != epoch) return@launch
                    val remaining = expiresAtMonotonicMs - elapsedRealtimeMs()
                    if (remaining <= 0L) {
                        expireFlowLocked(epoch)
                        return@launch
                    }
                    remaining
                }
                delay(remainingMs)
            }
        }
    }

    private fun expireFlowLocked(epoch: Long) {
        expiryJob = null
        pendingFlow?.wipe()
        pendingFlow = null
        pendingFlowSnapshot = null
        acceptedCallback?.wipe()
        acceptedCallback = null
        activeCompletion?.takeIf { it.epoch == epoch }?.wipe()
        flowEpoch++
        if (_events.value is FlowEvent.ReadyForTokenExchange) {
            _events.value = FlowEvent.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in timed out. Please sign in again.",
            )
        }
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) and removes the account kind record on
     * Tier 1 revocation/logout, leaving any other account and any in-flight native flow untouched.
     *
     * Returns `true` if the kind record commit succeeded; `false` if cleanup is pending retry.
     */
    fun wipeForTier1(vaultUserUuid: String): Boolean {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        lifecycleGate.requestAccountInvalidation(canonicalId)
        return lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(canonicalId)
            synchronized(lock) {
                accountWipeGenerations[canonicalId] =
                    (accountWipeGenerations[canonicalId] ?: 0L) + 1L
                val issuer = accountStore.getAccountKind(canonicalId)?.issuer
                userKeyStore.wipeForAccount(
                    vaultUserUuid = canonicalId,
                    issuer = issuer,
                )
                val cleared = accountStore.clearAccount(canonicalId)
                if (cleared) {
                    authDiskSource?.storeKeyringAccountProvenance(
                        userId = canonicalId,
                        isKeyring = false,
                    )
                }
                cleared
            }
        }
    }

    /**
     * Retries everything a sign-out of [vaultUserUuid] has to delete. Returns `true` only once
     * its cached key, account record, time of the last success, vault database and password
     * history are verified gone.
     */
    suspend fun wipeRemainingAccountData(vaultUserUuid: String): Boolean {
        val isKeyWiped = userKeyStore.wipeAndVerifyForAccount(vaultUserUuid)
        val isRecordWiped = accountStore.clearAccount(vaultUserUuid)
        if (isRecordWiped) {
            authDiskSource?.storeKeyringAccountProvenance(userId = vaultUserUuid, isKeyring = false)
        }
        val isAccessTimeWiped = accountStore.deleteAccessTime(vaultUserUuid)
        val isVaultWiped = purgeLocalVaultData?.invoke(vaultUserUuid) ?: true
        return isKeyWiped && isRecordWiped && isAccessTimeWiped && isVaultWiped
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) when the user's own timeout action
     * signs the account out, while preserving local DB and kind record, leaving other accounts
     * and in-flight flows intact.
     */
    fun wipeForTier2(vaultUserUuid: String) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        lifecycleGate.requestAccountInvalidation(canonicalId)
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(canonicalId)
            synchronized(lock) {
                accountWipeGenerations[canonicalId] =
                    (accountWipeGenerations[canonicalId] ?: 0L) + 1L
                val issuer = accountStore.getAccountKind(canonicalId)?.issuer
                userKeyStore.wipeForAccount(
                    vaultUserUuid = canonicalId,
                    issuer = issuer,
                )
            }
        }
    }

    internal fun activeSensitiveBuffersForTest(): Pair<ByteArray?, ByteArray?> =
        synchronized(lock) {
        val seed = pendingFlow?.seed
            ?: acceptedCallback?.flow?.seed
            ?: activeCompletion?.accepted?.flow?.seed
        val kh = acceptedCallback?.fragment?.kh
            ?: activeCompletion?.accepted?.fragment?.kh
        seed to kh
    }

    /**
     * Companion utilities for monotonic elapsed-realtime timestamps.
     */
    companion object {
        private const val NANOS_PER_MS = 1_000_000L
        private const val DEFAULT_KEYRING_TIMEOUT_MINUTES = 15
        private val CLIENT_ERROR_CODES = 400..499

        /** Exact refusal message when an ordinary local account already exists for the UUID. */
        const val EXISTING_ORDINARY_ACCOUNT_MESSAGE: String =
            "This vault is already on this phone. Log out of it first, then sign in with Krotri."

        /**
         * Returns monotonic elapsed milliseconds via `SystemClock.elapsedRealtime()` on Android,
         * falling back to `System.nanoTime()` in pure-JVM unit tests where Android stubs return 0.
         */
        fun defaultElapsedRealtimeMs(): Long {
            val androidElapsed = runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)
            return if (androidElapsed > 0L) androidElapsed else System.nanoTime() / NANOS_PER_MS
        }
    }
}
