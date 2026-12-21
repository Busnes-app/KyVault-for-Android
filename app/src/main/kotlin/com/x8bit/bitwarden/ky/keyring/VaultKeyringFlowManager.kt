package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.BuildConfig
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
import java.util.Base64

/**
 * In-memory coordinator for Krotri Vault's native Android keyring sign-in and first-open
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1–§7.3, Tests A1, A5, A6, A8).
 *
 * Security invariants:
 * - Holds the ephemeral X-Wing seed ONLY in memory and wipes it in `finally` or on timeout/cancel.
 * - Never writes `#kh=`, the seed, or the 32-byte subkey to disk, SavedStateHandle, or logs (A5).
 * - Wrong-state or foreign-host callbacks return `false` without touching the live pending flow
 *   (export-DoS guard).
 * - Non-hosted (`ky`) builds refuse native keyring start so `keyring_pk` is never sent (A8).
 */
class VaultKeyringFlowManager(
    private val apiClient: VaultKeyringApiClient,
    private val accountStore: VaultKeyringAccountStore,
    private val userKeyStore: VaultUserKeyStore,
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val isHostedBrand: Boolean = BuildConfig.IS_HOSTED_BRAND,
    private val hostedVaultOrigin: String = BuildConfig.HOSTED_VAULT_ORIGIN,
    private val hostedVaultHost: String = BuildConfig.HOSTED_VAULT_HOST,
    private val hostedIssuerOrigin: String = BuildConfig.HOSTED_ISSUER_ORIGIN,
    private val expectedClientId: String = "kyvault",
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val seedTtlMs: Long = VaultKeyringProtocol.SEED_TTL_MS,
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
    private var expiryJob: Job? = null
    private var flowEpoch: Long = 0L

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

    private val _events = MutableStateFlow<FlowEvent>(FlowEvent.Idle)
    val events: StateFlow<FlowEvent> = _events.asStateFlow()

    /**
     * Step 1 (§7.2): Generates ephemeral X-Wing + dual PKCE credentials, calls
     * `POST /identity/connect/native/start`, validates the returned `authorize_url` against
     * the pinned issuer and parameters, and stores the pending flow in memory.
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
                expiresAtMs = nowMs() + seedTtlMs,
                fresh = fresh,
            )
            synchronized(lock) {
                expiryJob?.cancel()
                pendingFlow?.wipe()
                acceptedCallback?.wipe()
                acceptedCallback = null
                pendingFlow = newFlow
                flowEpoch++
                _events.value = FlowEvent.Idle
                scheduleExpiryLocked(flowEpoch, newFlow.expiresAtMs)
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
            if (active == null || nowMs() > active.expiresAtMs) {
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
                        retainedFlow = synchronized(lock) {
                            if (flowEpoch != currentEpoch) {
                                false
                            } else if (nowMs() > flowSnapshot.expiresAtMs) {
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
                                scheduleExpiryLocked(currentEpoch, flowSnapshot.expiresAtMs)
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
     * a bearer `accessToken` and `vaultUserUuid`, claims the binding, unwraps `#kh=` into the
     * 32-byte Vault subkey, opens the stored 97-byte `keyring/1` envelope (or initializes a new
     * account if `allowance == true`, falling back to `GET /api/tenancy/keyring` on `409` race),
     * saves non-secret metadata, and zeroes the seed and subkey in `finally`.
     */
    fun completeKeyringUnlock(
        accessToken: String,
        vaultUserUuid: String,
        generateFirstOpenKeys: () -> GeneratedAccountKeys,
    ): UnlockWithKeyringOutcome {
        val accepted = synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            val current = acceptedCallback
            acceptedCallback = null
            current
        } ?: return UnlockWithKeyringOutcome.Failed(
            VaultKeyringErrorCode.SEED_MISSING,
            "No active keyring handoff to complete.",
        )

        var subkey: ByteArray? = null
        try {
            if (nowMs() > accepted.flow.expiresAtMs) {
                return UnlockWithKeyringOutcome.Failed(
                    VaultKeyringErrorCode.SEED_MISSING,
                    "Keyring sign-in timed out. Please sign in again.",
                )
            }
            val binding = apiClient.claimBinding(
                origin = accepted.flow.vaultOrigin,
                accessToken = accessToken,
            )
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

            subkey = VaultKeyringProtocol.openHandoffPacket(
                seed = accepted.flow.seed,
                binding = binding,
                fragment = fragment,
                expectedIssuer = accepted.flow.expectedIssuer,
                expectedClientId = accepted.flow.expectedClientId,
                expectedRedirectUri = accepted.flow.redirectUri,
                expectedKeyringPk = accepted.flow.keyringPk,
            )

            return when (val getOutcome = apiClient.getKeyring(accepted.flow.vaultOrigin, accessToken)) {
                is VaultKeyringApiClient.GetKeyringOutcome.Found -> {
                    openEnvelopeAndSaveMetadata(
                        subkey = subkey,
                        binding = binding,
                        vaultUserUuid = vaultUserUuid,
                        envelopeResp = getOutcome.envelope,
                        wasInitialized = false,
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
            subkey?.fill(0)
            accepted.wipe()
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
    ): UnlockWithKeyringOutcome {
        val generated = generateFirstOpenKeys()
        return try {
            val sealedEnvelope = KeyringUserKeyEnvelope.seal(
                subkey = subkey,
                userKey = generated.userKey,
                orgId = binding.orgId,
                userId = binding.userId,
                keyVersion = keyVersion,
            )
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
                    accountStore.saveMetadata(metadata)
                    UnlockWithKeyringOutcome.Unlocked(
                        userKey = generated.userKey.clone(),
                        metadata = metadata,
                        wasFirstOpenInitialized = true,
                    )
                }

                VaultKeyringApiClient.InitializeOutcome.AlreadyInitialized -> {
                    // Spec §7.3 & Test A6: another client won the first-open race (409).
                    // Fetch the winner's stored envelope and unlock with it.
                    when (val retryGet = apiClient.getKeyring(origin, accessToken)) {
                        is VaultKeyringApiClient.GetKeyringOutcome.Found -> {
                            openEnvelopeAndSaveMetadata(
                                subkey = subkey,
                                binding = binding,
                                vaultUserUuid = vaultUserUuid,
                                envelopeResp = retryGet.envelope,
                                wasInitialized = false,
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

    private fun openEnvelopeAndSaveMetadata(
        subkey: ByteArray,
        binding: VaultKeyringBinding,
        vaultUserUuid: String,
        envelopeResp: VaultKeyringApiClient.KeyringEnvelopeResponse,
        wasInitialized: Boolean,
    ): UnlockWithKeyringOutcome {
        val rawEnvelope = envelopeResp.decodeEnvelopeBytes()
        val userKey = KeyringUserKeyEnvelope.open(
            subkey = subkey,
            envelope = rawEnvelope,
            orgId = binding.orgId,
            userId = binding.userId,
            keyVersion = envelopeResp.keyVersion,
        )
        val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = vaultUserUuid,
            issuer = binding.issuer,
            orgId = binding.orgId,
            kyUserId = binding.userId,
            keyVersion = envelopeResp.keyVersion,
            hasMasterPassword = envelopeResp.hasMasterPassword,
        )
        accountStore.saveMetadata(metadata)
        return UnlockWithKeyringOutcome.Unlocked(
            userKey = userKey,
            metadata = metadata,
            wasFirstOpenInitialized = wasInitialized,
        )
    }

    fun cancelPendingFlow() {
        synchronized(lock) {
            expiryJob?.cancel()
            expiryJob = null
            pendingFlow?.wipe()
            pendingFlow = null
            acceptedCallback?.wipe()
            acceptedCallback = null
            flowEpoch++
            _events.value = FlowEvent.Idle
        }
    }

    private fun scheduleExpiryLocked(epoch: Long, expiresAtMs: Long) {
        expiryJob?.cancel()
        val remainingMs = (expiresAtMs - nowMs()).coerceAtLeast(0L)
        expiryJob = scope.launch {
            delay(remainingMs)
            synchronized(lock) {
                if (flowEpoch != epoch) return@synchronized
                if (nowMs() >= expiresAtMs) {
                    expiryJob = null
                    pendingFlow?.wipe()
                    pendingFlow = null
                    acceptedCallback?.wipe()
                    acceptedCallback = null
                    flowEpoch++
                    if (_events.value is FlowEvent.ReadyForTokenExchange) {
                        _events.value = FlowEvent.Failed(
                            VaultKeyringErrorCode.SEED_MISSING,
                            "Keyring sign-in timed out. Please sign in again.",
                        )
                    }
                }
            }
        }
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) and clears account metadata on Tier 1
     * revocation/logout. Never returns early when metadata is missing or incomplete: falls back
     * to UUID-only owner matching so a revoked account cannot retain its cached biometric key,
     * while leaving any other account's cached record untouched.
     */
    fun wipeForTier1(vaultUserUuid: String) {
        val hadKeyringWrap = accountStore.hasKeyringWrap(vaultUserUuid)
        val issuer = accountStore.getMetadata(vaultUserUuid)?.issuer
        val wiped = userKeyStore.wipeForAccount(
            vaultUserUuid = vaultUserUuid,
            issuer = issuer,
        )
        if (wiped || (hadKeyringWrap && !userKeyStore.hasCachedRecord())) {
            cancelPendingFlow()
        }
        accountStore.clearAccount(vaultUserUuid)
    }

    /**
     * Wipes cached user key (if owned by [vaultUserUuid]) on Tier 2 unknown/refused refresh
     * (keeps local DB). Never returns early when metadata is missing or incomplete: falls back
     * to UUID-only owner matching so a refused account cannot retain its cached biometric key,
     * while leaving any other account's cached record untouched.
     */
    fun wipeForTier2(vaultUserUuid: String) {
        val hadKeyringWrap = accountStore.hasKeyringWrap(vaultUserUuid)
        val issuer = accountStore.getMetadata(vaultUserUuid)?.issuer
        val wiped = userKeyStore.wipeForAccount(
            vaultUserUuid = vaultUserUuid,
            issuer = issuer,
        )
        if (wiped || (hadKeyringWrap && !userKeyStore.hasCachedRecord())) {
            cancelPendingFlow()
        }
    }
}
