package com.x8bit.bitwarden.ky.keyring

import android.os.SystemClock
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.clearPinMaterial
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
 * - Wrong-state or foreign-host callbacks return `false` without touching the live pending flow.
 * - Non-hosted (`ky`) builds refuse native keyring start so `keyring_pk` is never sent (A8).
 */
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
    sealed class FlowEvent {
        data object Idle : FlowEvent()
        data class ReadyForTokenExchange(
            val vaultCode: String,
            val vaultCodeVerifier: String,
            val redirectUri: String,
            val flowEpoch: Long,
        ) : FlowEvent()
        data class Failed(val code: VaultKeyringErrorCode, val message: String) : FlowEvent()
    }

    sealed class UnlockWithKeyringOutcome {
        /**
         * Unwrapped 64-byte Bitwarden user key ready for `InitUserCryptoMethod.DecryptedKey`.
         * Caller MUST zero [userKey] after passing it to the SDK and (when device-secure)
         * committing it to [VaultUserKeyStore].
         */
        data class Unlocked(
            val userKey: ByteArray,
            val metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
            val wasFirstOpenInitialized: Boolean,
        ) : UnlockWithKeyringOutcome()

        data class Failed(val code: VaultKeyringErrorCode, val message: String) : UnlockWithKeyringOutcome()
    }

    /** Callback supplying freshly generated Bitwarden registration keys on first open (§7.3). */
    data class GeneratedAccountKeys(
        val userKey: ByteArray,
        val publicKey: String,
        val encryptedPrivateKey: String,
    ) {
        fun wipe() {
            userKey.fill(0)
        }
    }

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

    private val _events = MutableStateFlow<FlowEvent>(FlowEvent.Idle)
    val events: StateFlow<FlowEvent> = _events.asStateFlow()

    val currentFlowEpoch: Long
        get() = synchronized(lock) { flowEpoch }

    /**
     * Step 1 (§7.2): Reserves a new flow epoch under [lock] BEFORE executing network I/O, generates
     * ephemeral X-Wing + dual PKCE credentials, calls `POST /identity/connect/native/start`,
     * validates the returned `authorize_url` against the pinned issuer and parameters, and stores
     * the pending flow only if the reserved epoch was not cancelled or superseded meanwhile.
     */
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
        val expectedRedirectUri = "${hostedVaultOrigin.trimEnd('/')}${VaultKeyringProtocol.CALLBACK_PATH}"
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
                // Wrong state/host/path: DO NOT wipe or mutate active pendingFlow.
                result.complete(false)
                return result
            }
            // State matched in constant time: consume pendingFlow.
            pendingFlow = null
            flowSnapshot = active
            currentEpoch = flowEpoch
        }

        when (parsed) {
            is VaultCallbackParseResult.Ignored -> {
                result.complete(false)
                return result
            }
            is VaultCallbackParseResult.OAuthError -> {
                synchronized(lock) {
                    if (flowEpoch == currentEpoch) {
                        expiryJob?.cancel()
                        expiryJob = null
                        _events.value = FlowEvent.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            parsed.errorDescription.ifBlank { parsed.error },
                        )
                    }
                }
                flowSnapshot.wipe()
                result.complete(true)
                return result
            }
            is VaultCallbackParseResult.FragmentRejected -> {
                synchronized(lock) {
                    if (flowEpoch == currentEpoch) {
                        expiryJob?.cancel()
                        expiryJob = null
                        _events.value = FlowEvent.Failed(parsed.code, parsed.message)
                    }
                }
                flowSnapshot.wipe()
                result.complete(true)
                return result
            }
            is VaultCallbackParseResult.Success -> {
                // Execute blocking OkHttp nativeExchange off the caller/main thread.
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
                        val returnedState = exchangeResp.state
                        val stateMatches = !returnedState.isNullOrBlank() &&
                            MessageDigest.isEqual(
                                returnedState.toByteArray(StandardCharsets.UTF_8),
                                flowSnapshot.state.toByteArray(StandardCharsets.UTF_8),
                            )
                        if (exchangeResp.code.isBlank() || !stateMatches) {
                            throw VaultKeyringException(
                                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                                "Native exchange response state mismatch.",
                            )
                        }
                        retainedFlow = synchronized(lock) {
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
                                    fragment = parsed.fragment,
                                    epoch = currentEpoch,
                                )
                                scheduleExpiryLocked(currentEpoch, flowSnapshot.expiresAtMonotonicMs)
                                _events.value = FlowEvent.ReadyForTokenExchange(
                                    vaultCode = exchangeResp.code,
                                    vaultCodeVerifier = flowSnapshot.vaultCodeVerifier,
                                    redirectUri = flowSnapshot.redirectUri,
                                    flowEpoch = currentEpoch,
                                )
                                true
                            }
                        }
                        verdict = retainedFlow || synchronized(lock) {
                            flowEpoch == currentEpoch && _events.value is FlowEvent.Failed
                        }
                    } catch (e: VaultKeyringException) {
                        verdict = synchronized(lock) {
                            if (flowEpoch == currentEpoch) {
                                expiryJob?.cancel()
                                expiryJob = null
                                acceptedCallback?.wipe()
                                acceptedCallback = null
                                _events.value = FlowEvent.Failed(
                                    e.code,
                                    e.message ?: "Native exchange failed.",
                                )
                                true
                            } else {
                                false
                            }
                        }
                    } catch (e: Exception) {
                        verdict = synchronized(lock) {
                            if (flowEpoch == currentEpoch) {
                                expiryJob?.cancel()
                                expiryJob = null
                                acceptedCallback?.wipe()
                                acceptedCallback = null
                                _events.value = FlowEvent.Failed(
                                    VaultKeyringErrorCode.UNAVAILABLE,
                                    e.message ?: "Native exchange failed.",
                                )
                                true
                            } else {
                                false
                            }
                        }
                    } finally {
                        if (!retainedFlow) {
                            flowSnapshot.wipe()
                            parsed.fragment?.wipe()
                        }
                        result.complete(verdict)
                    }
                }
                return result
            }
        }
    }

    /**
     * Step 4–6 (§7.2–§7.3, Test A6): After Bitwarden's `POST /identity/connect/token` produces
     * a bearer `accessToken` and `vaultUserUuid`, verifies the token subject and required
     * [expectedFlowEpoch], keeps a monotonic expiry timer active for the entire completion,
     * claims the binding, unwraps `#kh=` into the 32-byte Vault subkey, opens the stored 97-byte
     * `keyring/1` envelope (or initializes a new account if `allowance == true`, falling back to
     * `GET /api/tenancy/keyring` on `409` race), commits metadata atomically at a single point
     * before retiring legacy unlock material, and zeroes all ephemeral key material in `finally`.
     */
    fun completeKeyringUnlock(
        accessToken: String,
        vaultUserUuid: String,
        expectedFlowEpoch: Long,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
    ): UnlockWithKeyringOutcome {
        val tokenSubject = VaultKeyringProtocol.extractJwtSubjectOrNull(accessToken)
        if (tokenSubject == null || tokenSubject != vaultUserUuid) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Access token subject does not match target account.",
            )
        }

        val (completion, initialWipeGen) = synchronized(lock) {
            val current = acceptedCallback ?: return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "No active keyring handoff to complete.",
            )
            if (current.epoch != expectedFlowEpoch || flowEpoch != expectedFlowEpoch) {
                return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.SEED_MISSING,
                    "Keyring sign-in flow was superseded.",
                )
            }
            acceptedCallback = null
            val active = ActiveCompletion(accepted = current, epoch = current.epoch)
            activeCompletion = active
            // Keep a monotonic deadline timer active while completion runs so stalled I/O
            // still wipes seed/fragment/subkey immediately on expiry.
            scheduleExpiryLocked(current.epoch, current.flow.expiresAtMonotonicMs)
            active to (accountWipeGenerations[vaultUserUuid] ?: 0L)
        }

        val accepted = completion.accepted
        val completionEpoch = completion.epoch
        val expiresAtMonotonicMs = accepted.flow.expiresAtMonotonicMs
        val expectedIssuer = accepted.flow.expectedIssuer

        try {
            checkCompletionState(
                completionEpoch = completionEpoch,
                expiresAtMonotonicMs = expiresAtMonotonicMs,
                vaultUserUuid = vaultUserUuid,
                initialWipeGen = initialWipeGen,
                expectedIssuer = expectedIssuer,
            )?.let { return it }

            val binding = apiClient.claimBinding(
                origin = accepted.flow.vaultOrigin,
                accessToken = accessToken,
            )

            checkCompletionState(
                completionEpoch = completionEpoch,
                expiresAtMonotonicMs = expiresAtMonotonicMs,
                vaultUserUuid = vaultUserUuid,
                initialWipeGen = initialWipeGen,
                expectedIssuer = expectedIssuer,
                bindingIssuer = binding.issuer,
            )?.let { return it }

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

            // Snapshot seed and #kh under lock so we never race with timer/cancel zeroing.
            val (seedSnapshot, fragmentSnapshot) = synchronized(lock) {
                checkCompletionStateLocked(
                    completionEpoch = completionEpoch,
                    expiresAtMonotonicMs = expiresAtMonotonicMs,
                    vaultUserUuid = vaultUserUuid,
                    initialWipeGen = initialWipeGen,
                    expectedIssuer = expectedIssuer,
                    bindingIssuer = binding.issuer,
                )?.let { return it }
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
                    expectedIssuer = expectedIssuer,
                    expectedClientId = accepted.flow.expectedClientId,
                    expectedRedirectUri = accepted.flow.redirectUri,
                    expectedKeyringPk = accepted.flow.keyringPk,
                )
            } finally {
                seedSnapshot.fill(0)
                fragmentSnapshot.wipe()
            }

            synchronized(lock) {
                // Seed and fragment are no longer needed once the subkey is unwrapped.
                accepted.wipe()
                completion.subkey = subkey
                checkCompletionStateLocked(
                    completionEpoch = completionEpoch,
                    expiresAtMonotonicMs = expiresAtMonotonicMs,
                    vaultUserUuid = vaultUserUuid,
                    initialWipeGen = initialWipeGen,
                    expectedIssuer = expectedIssuer,
                    bindingIssuer = binding.issuer,
                )?.let { return it }
            }

            val getOutcome = apiClient.getKeyring(accepted.flow.vaultOrigin, accessToken)

            checkCompletionState(
                completionEpoch = completionEpoch,
                expiresAtMonotonicMs = expiresAtMonotonicMs,
                vaultUserUuid = vaultUserUuid,
                initialWipeGen = initialWipeGen,
                expectedIssuer = expectedIssuer,
                bindingIssuer = binding.issuer,
            )?.let { return it }

            return when (getOutcome) {
                is VaultKeyringApiClient.GetKeyringOutcome.Found -> {
                    openEnvelopeAndCommit(
                        subkey = subkey,
                        binding = binding,
                        vaultUserUuid = vaultUserUuid,
                        envelopeResp = getOutcome.envelope,
                        wasInitialized = false,
                        completionEpoch = completionEpoch,
                        expiresAtMonotonicMs = expiresAtMonotonicMs,
                        initialWipeGen = initialWipeGen,
                        expectedIssuer = expectedIssuer,
                    )
                }

                VaultKeyringApiClient.GetKeyringOutcome.NotInitialized -> {
                    if (!binding.allowance) {
                        UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY,
                            "Vault is not initialized and no first-open allowance was granted.",
                        )
                    } else {
                        initializeOrRecoverRace(
                            origin = accepted.flow.vaultOrigin,
                            accessToken = accessToken,
                            subkey = subkey,
                            binding = binding,
                            vaultUserUuid = vaultUserUuid,
                            keyVersion = fragment.keyVersion,
                            generateFirstOpenKeys = generateFirstOpenKeys,
                            completionEpoch = completionEpoch,
                            expiresAtMonotonicMs = expiresAtMonotonicMs,
                            initialWipeGen = initialWipeGen,
                            expectedIssuer = expectedIssuer,
                        )
                    }
                }

                is VaultKeyringApiClient.GetKeyringOutcome.Failed -> {
                    UnlockWithKeyringOutcome.Failed(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Could not fetch keyring envelope (${getOutcome.message}).",
                    )
                }
            }
        } catch (e: VaultKeyringException) {
            return UnlockWithKeyringOutcome.Failed(e.code, e.message ?: "Keyring unlock failed.")
        } catch (e: Exception) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                e.message ?: "Keyring unlock failed.",
            )
        } finally {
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
    }

    private fun initializeOrRecoverRace(
        origin: String,
        accessToken: String,
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        vaultUserUuid: String,
        keyVersion: Int,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
        completionEpoch: Long,
        expiresAtMonotonicMs: Long,
        initialWipeGen: Long,
        expectedIssuer: String,
    ): UnlockWithKeyringOutcome {
        checkCompletionState(
            completionEpoch = completionEpoch,
            expiresAtMonotonicMs = expiresAtMonotonicMs,
            vaultUserUuid = vaultUserUuid,
            initialWipeGen = initialWipeGen,
            expectedIssuer = expectedIssuer,
            bindingIssuer = binding.issuer,
        )?.let { return it }

        val generated = generateFirstOpenKeys()
        return try {
            val subkeyCopy = synchronized(lock) {
                checkCompletionStateLocked(
                    completionEpoch = completionEpoch,
                    expiresAtMonotonicMs = expiresAtMonotonicMs,
                    vaultUserUuid = vaultUserUuid,
                    initialWipeGen = initialWipeGen,
                    expectedIssuer = expectedIssuer,
                    bindingIssuer = binding.issuer,
                )?.let { return it }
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

            checkCompletionState(
                completionEpoch = completionEpoch,
                expiresAtMonotonicMs = expiresAtMonotonicMs,
                vaultUserUuid = vaultUserUuid,
                initialWipeGen = initialWipeGen,
                expectedIssuer = expectedIssuer,
                bindingIssuer = binding.issuer,
            )?.let { return it }

            when (initOutcome) {
                VaultKeyringApiClient.InitializeOutcome.Initialized -> {
                    val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = vaultUserUuid,
                        issuer = binding.issuer,
                        orgId = binding.orgId,
                        kyUserId = binding.userId,
                        keyVersion = keyVersion,
                        hasMasterPassword = false,
                    )
                    commitUnlockAtomically(
                        userKey = generated.userKey.clone(),
                        metadata = metadata,
                        wasFirstOpenInitialized = true,
                        completionEpoch = completionEpoch,
                        expiresAtMonotonicMs = expiresAtMonotonicMs,
                        vaultUserUuid = vaultUserUuid,
                        initialWipeGen = initialWipeGen,
                        expectedIssuer = expectedIssuer,
                        bindingIssuer = binding.issuer,
                    )
                }

                VaultKeyringApiClient.InitializeOutcome.AlreadyInitialized -> {
                    // Spec §7.3 & Test A6: another client won the first-open race (409).
                    // Fetch the winner's stored envelope and unlock with it.
                    val retryGet = apiClient.getKeyring(origin, accessToken)
                    checkCompletionState(
                        completionEpoch = completionEpoch,
                        expiresAtMonotonicMs = expiresAtMonotonicMs,
                        vaultUserUuid = vaultUserUuid,
                        initialWipeGen = initialWipeGen,
                        expectedIssuer = expectedIssuer,
                        bindingIssuer = binding.issuer,
                    )?.let { return it }
                    when (retryGet) {
                        is VaultKeyringApiClient.GetKeyringOutcome.Found -> {
                            openEnvelopeAndCommit(
                                subkey = subkey,
                                binding = binding,
                                vaultUserUuid = vaultUserUuid,
                                envelopeResp = retryGet.envelope,
                                wasInitialized = false,
                                completionEpoch = completionEpoch,
                                expiresAtMonotonicMs = expiresAtMonotonicMs,
                                initialWipeGen = initialWipeGen,
                                expectedIssuer = expectedIssuer,
                            )
                        }
                        else -> UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            "Vault initialized concurrently but envelope could not be fetched.",
                        )
                    }
                }

                is VaultKeyringApiClient.InitializeOutcome.Failed -> {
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

    private fun openEnvelopeAndCommit(
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        vaultUserUuid: String,
        envelopeResp: VaultKeyringApiClient.KeyringEnvelopeResponse,
        wasInitialized: Boolean,
        completionEpoch: Long,
        expiresAtMonotonicMs: Long,
        initialWipeGen: Long,
        expectedIssuer: String,
    ): UnlockWithKeyringOutcome {
        val subkeyCopy = synchronized(lock) {
            checkCompletionStateLocked(
                completionEpoch = completionEpoch,
                expiresAtMonotonicMs = expiresAtMonotonicMs,
                vaultUserUuid = vaultUserUuid,
                initialWipeGen = initialWipeGen,
                expectedIssuer = expectedIssuer,
                bindingIssuer = binding.issuer,
            )?.let { return it }
            subkey.clone()
        }

        val rawEnvelope = envelopeResp.decodeEnvelopeBytes()
        val userKey = try {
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
            vaultUserUuid = vaultUserUuid,
            issuer = binding.issuer,
            orgId = binding.orgId,
            kyUserId = binding.userId,
            keyVersion = envelopeResp.keyVersion,
            hasMasterPassword = envelopeResp.hasMasterPassword,
        )
        return commitUnlockAtomically(
            userKey = userKey,
            metadata = metadata,
            wasFirstOpenInitialized = wasInitialized,
            completionEpoch = completionEpoch,
            expiresAtMonotonicMs = expiresAtMonotonicMs,
            vaultUserUuid = vaultUserUuid,
            initialWipeGen = initialWipeGen,
            expectedIssuer = expectedIssuer,
            bindingIssuer = binding.issuer,
        )
    }

    /**
     * Single atomic commit point for keyring unlock: verifies flow epoch, wipe generation,
     * monotonic deadline, and issuer under [lock], then persists metadata (which retires legacy
     * unlock material only after persistence succeeds and rolls back on failure). Never performs
     * any failure check after committing.
     */
    private fun commitUnlockAtomically(
        userKey: ByteArray,
        metadata: VaultKeyringAccountStore.KeyringAccountMetadata,
        wasFirstOpenInitialized: Boolean,
        completionEpoch: Long,
        expiresAtMonotonicMs: Long,
        vaultUserUuid: String,
        initialWipeGen: Long,
        expectedIssuer: String,
        bindingIssuer: String,
    ): UnlockWithKeyringOutcome {
        var committed = false
        try {
            val failure = synchronized(lock) {
                val checkFailure = checkCompletionStateLocked(
                    completionEpoch = completionEpoch,
                    expiresAtMonotonicMs = expiresAtMonotonicMs,
                    vaultUserUuid = vaultUserUuid,
                    initialWipeGen = initialWipeGen,
                    expectedIssuer = expectedIssuer,
                    bindingIssuer = bindingIssuer,
                )
                if (checkFailure != null) {
                    checkFailure
                } else {
                    try {
                        accountStore.saveMetadata(metadata)
                        flowEpoch++
                        null
                    } catch (e: Exception) {
                        UnlockWithKeyringOutcome.Failed(
                            VaultKeyringErrorCode.UNAVAILABLE,
                            e.message ?: "Failed to persist keyring account metadata.",
                        )
                    }
                }
            }
            if (failure != null) {
                return failure
            }
            committed = true
            return UnlockWithKeyringOutcome.Unlocked(
                userKey = userKey,
                metadata = metadata,
                wasFirstOpenInitialized = wasFirstOpenInitialized,
            )
        } finally {
            if (!committed) {
                userKey.fill(0)
            }
        }
    }

    private fun checkCompletionState(
        completionEpoch: Long,
        expiresAtMonotonicMs: Long,
        vaultUserUuid: String,
        initialWipeGen: Long,
        expectedIssuer: String,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? = synchronized(lock) {
        checkCompletionStateLocked(
            completionEpoch = completionEpoch,
            expiresAtMonotonicMs = expiresAtMonotonicMs,
            vaultUserUuid = vaultUserUuid,
            initialWipeGen = initialWipeGen,
            expectedIssuer = expectedIssuer,
            bindingIssuer = bindingIssuer,
        )
    }

    private fun checkCompletionStateLocked(
        completionEpoch: Long,
        expiresAtMonotonicMs: Long,
        vaultUserUuid: String,
        initialWipeGen: Long,
        expectedIssuer: String,
        bindingIssuer: String? = null,
    ): UnlockWithKeyringOutcome.Failed? {
        if (bindingIssuer != null && bindingIssuer != expectedIssuer) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Keyring binding coordinates do not match.",
            )
        }
        if (flowEpoch != completionEpoch) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in flow was cancelled or superseded.",
            )
        }
        if ((accountWipeGenerations[vaultUserUuid] ?: 0L) != initialWipeGen) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring account state was wiped during unlock.",
            )
        }
        if (isExpired(expiresAtMonotonicMs)) {
            return UnlockWithKeyringOutcome.Failed(
                VaultKeyringErrorCode.SEED_MISSING,
                "Keyring sign-in timed out. Please sign in again.",
            )
        }
        return null
    }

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
                        return@launch
                    }
                    remaining
                }
                delay(remainingMs)
            }
        }
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) and clears account metadata on Tier 1
     * revocation/logout. Never returns early when metadata is missing or incomplete: falls back
     * to UUID-only owner matching so a revoked account cannot retain its cached biometric key,
     * while leaving any other account's cached record and any in-flight native sign-in flow untouched.
     */
    fun wipeForTier1(vaultUserUuid: String) {
        synchronized(lock) {
            accountWipeGenerations[vaultUserUuid] =
                (accountWipeGenerations[vaultUserUuid] ?: 0L) + 1L
            val issuer = accountStore.getMetadata(vaultUserUuid)?.issuer
            userKeyStore.wipeForAccount(
                vaultUserUuid = vaultUserUuid,
                issuer = issuer,
            )
            if (accountStore.hasKeyringWrap(vaultUserUuid)) {
                accountStore.retireLegacyUnlockMaterial(vaultUserUuid)
                authDiskSource?.clearPinMaterial(userId = vaultUserUuid)
            }
            accountStore.clearAccount(vaultUserUuid)
        }
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) and clears any PIN material for that
     * keyring account on Tier 2 unknown/refused refresh (keeps local DB). Never returns early when
     * metadata is missing or incomplete: falls back to UUID-only owner matching so a refused
     * account cannot retain its cached biometric key, while leaving any other account's cached
     * record and any in-flight native sign-in flow untouched.
     */
    fun wipeForTier2(vaultUserUuid: String) {
        synchronized(lock) {
            accountWipeGenerations[vaultUserUuid] =
                (accountWipeGenerations[vaultUserUuid] ?: 0L) + 1L
            val issuer = accountStore.getMetadata(vaultUserUuid)?.issuer
            userKeyStore.wipeForAccount(
                vaultUserUuid = vaultUserUuid,
                issuer = issuer,
            )
            if (accountStore.hasKeyringWrap(vaultUserUuid)) {
                accountStore.retireLegacyUnlockMaterial(vaultUserUuid)
                authDiskSource?.clearPinMaterial(userId = vaultUserUuid)
            }
        }
    }

    internal fun activeSensitiveBuffersForTest(): Pair<ByteArray?, ByteArray?> = synchronized(lock) {
        val seed = pendingFlow?.seed
            ?: acceptedCallback?.flow?.seed
            ?: activeCompletion?.accepted?.flow?.seed
        val kh = acceptedCallback?.fragment?.kh
            ?: activeCompletion?.accepted?.fragment?.kh
        seed to kh
    }

    companion object {
        private const val NANOS_PER_MS = 1_000_000L

        fun defaultElapsedRealtimeMs(): Long {
            val androidElapsed = runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)
            return if (androidElapsed > 0L) androidElapsed else System.nanoTime() / NANOS_PER_MS
        }
    }
}
