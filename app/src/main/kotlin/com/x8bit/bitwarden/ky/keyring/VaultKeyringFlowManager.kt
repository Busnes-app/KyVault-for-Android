package com.x8bit.bitwarden.ky.keyring

import android.os.SystemClock
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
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
 * - Never converts an existing non-keyring account in place: requires key proof against the
 *   existing vault, online check, explicit confirmation, full logout, and fresh kind registration.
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
        ) : FlowEvent()

        /** Native sign-in flow failed with typed [code] and human-readable [message]. */
        data class Failed(val code: VaultKeyringErrorCode, val message: String) : FlowEvent()
    }

    /**
     * Result of [completeKeyringUnlock].
     */
    sealed class UnlockWithKeyringOutcome {
        /**
         * Verified 64-byte user key ready for `VaultLockManager.unlockVaultWithKeyringKey`.
         * Caller MUST wipe [verifiedKey] after passing it to unlock and optional cache commit.
         */
        data class Unlocked(
            val verifiedKey: KeyringVerifiedUserKey,
            val metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
            val wasFirstOpenInitialized: Boolean,
        ) : UnlockWithKeyringOutcome() {
            /** Convenience defensive copy of the 64-byte user key bytes. */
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
        val publicKey: String,
        val encryptedPrivateKey: String,
    ) {
        /** Zeroes [userKey] in memory. */
        fun wipe() {
            userKey.fill(0)
        }
    }

    /**
     * Explicit replacement hooks required when Krotri sign-in targets a `vaultUserUuid` that
     * already exists on the device as a non-keyring account.
     */
    data class ExistingAccountReplacementHooks(
        val isExistingNonKeyringAccount: (vaultUserUuid: String) -> Boolean,
        val proveKeyOpensExistingVault: (verifiedKey: KeyringVerifiedUserKey) -> Boolean,
        val isOnlineForReplacement: () -> Boolean,
        val confirmReplaceLocalAccount: () -> Boolean,
        val logoutExistingLocalAccount: (vaultUserUuid: String) -> Unit,
    )

    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val lock = Any()
    private var pendingFlow: PendingVaultNativeFlow? = null
    private var acceptedCallback: AcceptedCallback? = null
    private var activeCompletion: ActiveCompletion? = null
    private var expiryJob: Job? = null
    private var flowEpoch: Long = 0L
    private val accountWipeGenerations = mutableMapOf<String, Long>()

    private data class AcceptedCallback(
        val flow: PendingVaultNativeFlow,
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
        val expiresAtMonotonicMs: Long,
        val vaultUserUuid: String,
        val initialWipeGen: Long,
        val expectedIssuer: String,
        val existingAccountReplacement: ExistingAccountReplacementHooks?,
        val onAccountKindCommitted: (
            (KeyringVerifiedUserKey, VaultKeyringAccountStore.KeyringAccountMetadata) -> Unit
        )?,
    )

    private val _events = MutableStateFlow<FlowEvent>(FlowEvent.Idle)

    /** Observable stream of native keyring sign-in flow events. */
    val events: StateFlow<FlowEvent> = _events.asStateFlow()

    /** Current monotonic flow epoch. */
    val currentFlowEpoch: Long
        get() = synchronized(lock) { flowEpoch }

    /**
     * Step 1 (§7.2): Reserves a new flow epoch under [lock] BEFORE executing network I/O, generates
     * ephemeral X-Wing + dual PKCE credentials, calls `POST /identity/connect/native/start`,
     * validates the returned `authorize_url` against the pinned issuer and parameters, and stores
     * the pending flow only if the reserved epoch was not cancelled or superseded meanwhile.
     */
    @Suppress("LongMethod")
    fun startNativeFlow(
        fresh: Boolean = false,
        allowLoopbackHttp: Boolean = false,
    ): String {
        if (!isHostedBrand || hostedVaultOrigin.isBlank() || hostedIssuerOrigin.isBlank()) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Hosted Krotri Vault keyring sign-in is disabled in this build.",
            )
        }
        val reservedEpoch = synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            pendingFlow?.wipe()
            pendingFlow = null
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
                    fresh = fresh,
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
                    fresh = fresh,
                )
                pendingFlow = newFlow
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
        val currentEpoch: Long
        val parsed: VaultCallbackParseResult
        synchronized(lock) {
            val active = pendingFlow
            if (active == null || isExpired(active.expiresAtMonotonicMs)) {
                expiryJob?.cancel()
                expiryJob = null
                active?.wipe()
                pendingFlow = null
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
                fragment = fragment,
                epoch = currentEpoch,
            )
            scheduleExpiryLocked(currentEpoch, flowSnapshot.expiresAtMonotonicMs)
            _events.value = FlowEvent.ReadyForTokenExchange(
                vaultCode = vaultCode,
                vaultCodeVerifier = flowSnapshot.vaultCodeVerifier,
                redirectUri = flowSnapshot.redirectUri,
                flowEpoch = currentEpoch,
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
     * an active monotonic expiry timer during completion, unwraps `#kh=` and `keyring/1`, proves
     * the key before any existing non-keyring account replacement, persists immutable kind +
     * monotonic `keyVersion` with synchronous `commit()`, and returns a [KeyringVerifiedUserKey].
     */
    @Suppress("LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    fun completeKeyringUnlock(
        accessToken: String,
        vaultUserUuid: String,
        expectedFlowEpoch: Long,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
        existingAccountReplacement: ExistingAccountReplacementHooks? = null,
        onAccountKindCommitted: (
            (KeyringVerifiedUserKey, VaultKeyringAccountStore.KeyringAccountMetadata) -> Unit
        )? = null,
    ): UnlockWithKeyringOutcome {
        val tokenSubject = VaultKeyringJsonGuard.extractJwtSubjectOrNull(accessToken)
        if (tokenSubject == null || tokenSubject != vaultUserUuid) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Access token subject does not match target account.",
            )
        }

        val (completion, initialWipeGen) = acquireActiveCompletion(
            expectedFlowEpoch = expectedFlowEpoch,
            vaultUserUuid = vaultUserUuid,
        ) ?: return UnlockWithKeyringOutcome.Failed(
            VaultKeyringErrorCode.SEED_MISSING,
            "No matching active keyring handoff to complete.",
        )

        val accepted = completion.accepted
        val ctx = CompletionContext(
            completionEpoch = completion.epoch,
            expiresAtMonotonicMs = accepted.flow.expiresAtMonotonicMs,
            vaultUserUuid = vaultUserUuid,
            initialWipeGen = initialWipeGen,
            expectedIssuer = accepted.flow.expectedIssuer,
            existingAccountReplacement = existingAccountReplacement,
            onAccountKindCommitted = onAccountKindCommitted,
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
        val (seedSnapshot, fragmentSnapshot) = synchronized(lock) {
            if (checkCompletionStateLocked(ctx, bindingIssuer = binding.issuer) != null) {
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
        synchronized(lock) {
            accepted.wipe()
            completion.subkey = subkey
            if (checkCompletionStateLocked(ctx, bindingIssuer = binding.issuer) != null) {
                return null
            }
        }
        return subkey
    }

    @Suppress("LongParameterList")
    private fun handleKeyringGetOutcome(
        getOutcome: VaultKeyringApiClient.GetKeyringOutcome,
        origin: String,
        accessToken: String,
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        keyVersion: Int,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome = when (getOutcome) {
        is VaultKeyringApiClient.GetKeyringOutcome.Found -> openEnvelopeAndCommit(
            subkey = subkey,
            binding = binding,
            envelopeResp = getOutcome.envelope,
            wasInitialized = false,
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
    private fun initializeOrRecoverRace(
        origin: String,
        accessToken: String,
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        keyVersion: Int,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome {
        checkCompletionState(ctx, bindingIssuer = binding.issuer)?.let { return it }
        val generated = generateFirstOpenKeys()
        return try {
            val subkeyCopy = synchronized(lock) {
                checkCompletionStateLocked(ctx, bindingIssuer = binding.issuer)?.let { return it }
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
                    publicKey = generated.publicKey,
                    encryptedPrivateKey = generated.encryptedPrivateKey,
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
                            wasInitialized = false,
                            ctx = ctx,
                        )
                        else -> UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Vault initialized concurrently but envelope could not be fetched.",
                        )
                    }
                }
                is VaultKeyringApiClient.InitializeOutcome.Failed ->
                    UnlockWithKeyringOutcome.Failed(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Vault initialization failed (${initOutcome.message}).",
                    )
            }
        } finally {
            generated.wipe()
        }
    }

    private fun openEnvelopeAndCommit(
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        envelopeResp: VaultKeyringApiClient.KeyringEnvelopeResponse,
        wasInitialized: Boolean,
        ctx: CompletionContext,
    ): UnlockWithKeyringOutcome {
        val subkeyCopy = synchronized(lock) {
            checkCompletionStateLocked(ctx, bindingIssuer = binding.issuer)?.let { return it }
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
        return commitUnlockAtomically(
            rawUserKey = rawUserKey,
            metadata = metadata,
            wasFirstOpenInitialized = wasInitialized,
            ctx = ctx,
        )
    }

    @Suppress("LongMethod", "ReturnCount", "TooGenericExceptionCaught")
    private fun commitUnlockAtomically(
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
            val replacementCtx = prepareExistingAccountReplacement(verifiedKey, metadata, ctx)
                ?: return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.KEY_VERIFICATION_FAILED,
                    "Existing account replacement failed.",
                )
            if (replacementCtx is ReplacementPreparation.Aborted) {
                return replacementCtx.failure
            }
            val effectiveCtx = (replacementCtx as ReplacementPreparation.Proceed).updatedContext

            return accountStore.withAccountRegistrationLock(ctx.vaultUserUuid) {
                val failure = synchronized(lock) {
                    val checkFailure = checkCompletionStateLocked(
                        ctx = effectiveCtx,
                        bindingIssuer = metadata.issuer,
                    )
                    if (checkFailure != null) {
                        checkFailure
                    } else {
                        try {
                            accountStore.registerOrVerifyAccount(metadata)
                            flowEpoch++
                            null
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
                if (failure != null) {
                    return@withAccountRegistrationLock failure
                }
                effectiveCtx.onAccountKindCommitted?.invoke(verifiedKey, metadata)
                committed = true
                UnlockWithKeyringOutcome.Unlocked(
                    verifiedKey = verifiedKey,
                    metadata = metadata,
                    wasFirstOpenInitialized = wasFirstOpenInitialized,
                )
            }
        } finally {
            if (!committed) {
                verifiedKey.wipe()
            }
        }
    }

    private sealed class ReplacementPreparation {
        data class Proceed(val updatedContext: CompletionContext) : ReplacementPreparation()
        data class Aborted(val failure: UnlockWithKeyringOutcome.Failed) : ReplacementPreparation()
    }

    @Suppress("ReturnCount")
    private fun prepareExistingAccountReplacement(
        verifiedKey: KeyringVerifiedUserKey,
        metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
        ctx: CompletionContext,
    ): ReplacementPreparation? {
        val hooks = ctx.existingAccountReplacement
        val isExistingNonKeyring = if (hooks != null) {
            hooks.isExistingNonKeyringAccount(ctx.vaultUserUuid) &&
                !accountStore.isKeyringAccount(ctx.vaultUserUuid)
        } else {
            authDiskSource?.userState?.accounts?.containsKey(ctx.vaultUserUuid) == true &&
                !accountStore.isKeyringAccount(ctx.vaultUserUuid)
        }
        if (!isExistingNonKeyring) {
            return ReplacementPreparation.Proceed(ctx)
        }
        if (hooks == null) {
            return ReplacementPreparation.Aborted(
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.KEY_VERIFICATION_FAILED,
                    "Existing non-keyring account requires key verification and confirmation.",
                ),
            )
        }
        // 1. Prove the unwrapped key actually opens this existing account's vault BEFORE wiping.
        if (!hooks.proveKeyOpensExistingVault(verifiedKey)) {
            return ReplacementPreparation.Aborted(
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.KEY_VERIFICATION_FAILED,
                    "Keyring key could not open the existing local account vault.",
                ),
            )
        }
        // 2. Verify online before removing local copy.
        if (!hooks.isOnlineForReplacement()) {
            return ReplacementPreparation.Aborted(
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.OFFLINE_REPLACEMENT_REFUSED,
                    "Device must be online to replace the existing local account copy.",
                ),
            )
        }
        // 3. Obtain explicit user confirmation.
        if (!hooks.confirmReplaceLocalAccount()) {
            return ReplacementPreparation.Aborted(
                UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.REPLACEMENT_CANCELLED,
                    "Replacing the existing local account was cancelled.",
                ),
            )
        }
        // 4. Re-check deadline/epoch before performing full logout of the old local copy.
        checkCompletionState(ctx, bindingIssuer = metadata.issuer)?.let {
            return ReplacementPreparation.Aborted(it)
        }
        hooks.logoutExistingLocalAccount(ctx.vaultUserUuid)
        val postLogoutWipeGen = synchronized(lock) {
            accountWipeGenerations[ctx.vaultUserUuid] ?: 0L
        }
        return ReplacementPreparation.Proceed(ctx.copy(initialWipeGen = postLogoutWipeGen))
    }

    private fun checkCompletionState(
        ctx: CompletionContext,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? = synchronized(lock) {
        checkCompletionStateLocked(ctx = ctx, bindingIssuer = bindingIssuer)
    }

    @Suppress("ReturnCount")
    private fun checkCompletionStateLocked(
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
        synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            pendingFlow?.wipe()
            pendingFlow = null
            acceptedCallback?.wipe()
            acceptedCallback = null
            activeCompletion?.wipe()
            flowEpoch++
            _events.value = FlowEvent.Idle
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
     */
    fun wipeForTier1(vaultUserUuid: String) {
        synchronized(lock) {
            accountWipeGenerations[vaultUserUuid] =
                (accountWipeGenerations[vaultUserUuid] ?: 0L) + 1L
            val issuer = accountStore.getAccountKind(vaultUserUuid)?.issuer
            userKeyStore.wipeForAccount(
                vaultUserUuid = vaultUserUuid,
                issuer = issuer,
            )
            accountStore.clearAccount(vaultUserUuid)
        }
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) on Tier 2 unknown/refused refresh
     * while preserving local DB and kind record, leaving other accounts and in-flight flows intact.
     */
    fun wipeForTier2(vaultUserUuid: String) {
        synchronized(lock) {
            accountWipeGenerations[vaultUserUuid] =
                (accountWipeGenerations[vaultUserUuid] ?: 0L) + 1L
            val issuer = accountStore.getAccountKind(vaultUserUuid)?.issuer
            userKeyStore.wipeForAccount(
                vaultUserUuid = vaultUserUuid,
                issuer = issuer,
            )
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
