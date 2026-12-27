package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import com.bitwarden.core.MakeAccountKeysResponse
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.realtime.RealtimeManager
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.manager.appstate.FakeAppStateManager
import com.bitwarden.data.repository.model.Environment
import com.sun.net.httpserver.HttpServer
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSource
import com.x8bit.bitwarden.data.auth.manager.KdfManager
import com.x8bit.bitwarden.data.auth.manager.TrustedDeviceManager
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManagerImpl
import com.x8bit.bitwarden.data.auth.manager.UserStateManager
import com.x8bit.bitwarden.data.auth.manager.UserStateManagerImpl
import com.x8bit.bitwarden.data.auth.manager.model.LogoutEvent
import com.x8bit.bitwarden.data.platform.datasource.disk.PushDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.CredentialExchangeRegistryManager
import com.x8bit.bitwarden.data.platform.manager.FirstTimeActionManager
import com.x8bit.bitwarden.data.platform.manager.PolicyManager
import com.x8bit.bitwarden.data.platform.manager.keyrotation.KeyRotationManager
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.platform.manager.policy.PasswordPolicyManager
import com.x8bit.bitwarden.data.platform.manager.policy.UserNotificationPolicyManager
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout
import com.x8bit.bitwarden.data.platform.datasource.network.util.HEADER_VALUE_CLIENT_VERSION
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.platform.repository.util.FakeEnvironmentRepository
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.GeneratorDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import com.x8bit.bitwarden.data.vault.manager.PinProtectedUserKeyManager
import com.x8bit.bitwarden.data.vault.manager.VaultLockManagerImpl
import com.x8bit.bitwarden.data.vault.manager.model.VaultStateEvent
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.repository.util.toSdkParams
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator.DeviceUnlockPreparation
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.data.manager.toast.ToastManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import org.junit.jupiter.api.Assertions.assertNotNull
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.slot
import io.mockk.verify
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.MainCoroutineDispatcher
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.io.File
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val OTHER_ACCOUNT_ID = "44444444-4444-4444-8444-444444444444"

/**
 * End-to-end integration tests for [VaultKeyringSignInCoordinator] against a local HTTP server
 * implementing KyVault-backend's native start/exchange, `/identity/connect/token`,
 * `/api/tenancy/keyring/binding`, `/api/tenancy/keyring`, `/api/tenancy/keyring/initialize`, and
 * `/api/accounts/keys` endpoints.
 */
class VaultKeyringSignInCoordinatorTest {

    private lateinit var tempDir: File
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var issuerOrigin: String
    private val clockMs = AtomicLong(1_000_000L)
    private val random = SecureRandom()

    private val testUserUuid = "33333333-3333-4333-8333-333333333333"
    private val testOrgId = "11111111-1111-4111-8111-111111111111"
    private val testKyUserId = "22222222-2222-4222-8222-222222222222"
    private val testEmail = "alice@krotri.app"

    private var lastKeyringPk: String = ""
    private var lastState: String = ""
    private var lastIdpCode: String = "idp-code-1"
    private var lastVaultCode: String = "vault-code-1"
    private var lastTokenFormParams: Map<String, String> = emptyMap()
    private var lastTokenClientName: String? = null
    private var lastTokenClientVersion: String? = null
    private var serverUserKey: ByteArray? = null
    private var serverPrivateKey: String? = "2.existing-web-private-key"
    private var serverSubkey: ByteArray = ByteArray(32).also { random.nextBytes(it) }
    private var tokenReturnDuplicateKey: Boolean = false
    private var tokenRawOverride: Pair<Int, String>? = null
    private var bindingRawOverride: Pair<Int, String>? = null
    private var initializeReturns409: Boolean = false
    private var initializeRefusal: Int? = null
    private var winnerPrivateKey: String? = null
    private var accountKeysRawOverride: Pair<Int, String>? = null
    private var tokenExchangeHook: (() -> Unit)? = null
    private var nativeStartHook: (() -> Unit)? = null
    private val initializeCalls = AtomicInteger(0)

    @BeforeEach
    fun setUp() {
        tempDir = Files.createTempDirectory("keyring-coordinator-test").toFile()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port = server.address.port
        origin = "http://127.0.0.1:$port"
        issuerOrigin = "http://127.0.0.1:$port"

        server.createContext("/identity/connect/native/start") { ex ->
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            nativeStartHook?.invoke()
            assertTrue(body.contains("\"fresh\":true"))
            lastKeyringPk = extractJsonString(body, "keyring_pk")
            lastState = extractJsonString(body, "state")
            val cc = extractJsonString(body, "code_challenge")
            val redirectUri = "$origin${VaultKeyringProtocol.CALLBACK_PATH}"
            val authUrl = "$issuerOrigin/oauth/authorize" +
                "?client_id=kyvault" +
                "&redirect_uri=${encodeUrl(redirectUri)}" +
                "&code_challenge=${encodeUrl(cc)}" +
                "&code_challenge_method=S256" +
                "&prompt=login&max_age=0" +
                "&keyring_pk=${encodeUrl(lastKeyringPk)}" +
                "&state=${encodeUrl(lastState)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }

        server.createContext("/identity/connect/native/exchange") { ex ->
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val state = extractJsonString(body, "state")
            sendJson(ex, 200, """{"code":"$lastVaultCode","state":"$state"}""")
        }

        server.createContext("/identity/connect/token") { ex ->
            val rawForm = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            lastTokenFormParams = parseForm(rawForm)
            lastTokenClientName = ex.requestHeaders.getFirst("Bitwarden-Client-Name")
            lastTokenClientVersion = ex.requestHeaders.getFirst("Bitwarden-Client-Version")
            tokenExchangeHook?.invoke()
            val override = tokenRawOverride
            val jwt = buildTestJwt(sub = testUserUuid, email = testEmail)
            if (override != null) {
                sendJson(ex, override.first, override.second)
            } else if (tokenReturnDuplicateKey) {
                sendJson(
                    ex,
                    200,
                    """{"access_token":"$jwt","access_token":"other",""" +
                        """"token_type":"Bearer","expires_in":3600}""",
                )
            } else {
                val privField = serverPrivateKey
                    ?.let { """"PrivateKey":"$it","AccountKeys":${testAccountKeysJson(it)},""" }
                    .orEmpty()
                sendJson(
                    ex,
                    200,
                    """{
                        "access_token":"$jwt",
                        "refresh_token":"refresh-tok-1",
                        "token_type":"Bearer",
                        "expires_in":3600,
                        "scope":"api offline_access",
                        $privField
                        "Kdf":0,
                        "KdfIterations":600000,
                        "ForcePasswordReset":false,
                        "UserDecryptionOptions":{"HasMasterPassword":false}
                    }""",
                )
            }
        }

        server.createContext("/api/tenancy/keyring/binding") { ex ->
            val override = bindingRawOverride
            if (override != null) {
                sendJson(ex, override.first, override.second)
            } else {
                val redirectUri = "$origin${VaultKeyringProtocol.CALLBACK_PATH}"
                sendJson(
                    ex,
                    200,
                    """{
                        "handoff_expected":true,
                        "issuer":"$issuerOrigin",
                        "org_id":"$testOrgId",
                        "user_id":"$testKyUserId",
                        "client_id":"kyvault",
                        "redirect_uri":"$redirectUri",
                        "code":"$lastIdpCode",
                        "nonce":"nonce-1",
                        "keyring_pk":"$lastKeyringPk",
                        "delivered":true,
                        "allowance":true
                    }""",
                )
            }
        }

        server.createContext("/api/tenancy/keyring") { ex ->
            val existingKey = serverUserKey
            if (existingKey == null) {
                sendJson(ex, 404, """{"error":"not_initialized"}""")
            } else {
                val sealed = KeyringUserKeyEnvelope.seal(
                    subkey = serverSubkey.clone(),
                    userKey = existingKey,
                    orgId = testOrgId,
                    userId = testKyUserId,
                    keyVersion = 1,
                )
                val b64 = Base64.getEncoder().encodeToString(sealed)
                sendJson(
                    ex,
                    200,
                    """{"keyVersion":1,"keyringUserKey":"$b64","hasMasterPassword":false}""",
                )
            }
        }

        server.createContext("/api/tenancy/keyring/initialize") { ex ->
            initializeCalls.incrementAndGet()
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val refusal = initializeRefusal
            if (refusal != null) {
                sendJson(ex, refusal, "{}")
            } else if (initializeReturns409) {
                // Concurrent device won first-open race.
                serverUserKey = ByteArray(69) { (0x70 + it).toByte() }
                sendJson(ex, 409, """{"error":"already_initialized"}""")
            } else {
                val b64 = extractJsonString(body, "keyringUserKey")
                val opened = KeyringUserKeyEnvelope.open(
                    subkey = serverSubkey.clone(),
                    envelope = Base64.getDecoder().decode(b64),
                    orgId = testOrgId,
                    userId = testKyUserId,
                    keyVersion = 1,
                )
                serverUserKey = opened
                assertEquals("sdk-key-id", extractJsonString(body, "userKeyId"))
                serverPrivateKey = extractJsonString(body, "wrappedPrivateKey")
                sendJson(ex, 200, """{"ok":true}""")
            }
        }

        server.createContext("/api/accounts/keys") { ex ->
            val override = accountKeysRawOverride
            if (override != null) {
                sendJson(ex, override.first, override.second)
            } else {
                val pk = winnerPrivateKey ?: serverPrivateKey
                if (pk == null) {
                    sendJson(ex, 404, """{"error":"not_found"}""")
                } else {
                    sendJson(ex, 200, """{"accountKeys":${testAccountKeysJson(pk)}}""")
                }
            }
        }

        server.start()
    }

    @AfterEach
    fun tearDown() {
        server.stop(0)
        tempDir.deleteRecursively()
    }

    @Suppress("MaxLineLength")
    @Test
    fun `web-created Krotri vault exchanges token, unwraps key, unlocks, syncs, and saves biometric cache`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x20 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"

            val h = createHarness()
            val startResult = h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(startResult is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl)

            val callbackUri = buildCallbackUriWithHandoff()
            assertTrue(
                h.flowManager.deliverCallback(callbackUri, allowLoopbackHttp = true).await(),
            )

            val offer = withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
            }

            // Verify exact KyVault-backend /identity/connect/token form contract.
            assertEquals("authorization_code", lastTokenFormParams["grant_type"])
            assertEquals("api offline_access", lastTokenFormParams["scope"])
            assertEquals("mobile", lastTokenFormParams["client_id"])
            assertEquals(lastVaultCode, lastTokenFormParams["code"])
            assertTrue(!lastTokenFormParams["code_verifier"].isNullOrBlank())
            assertEquals(
                "$origin${VaultKeyringProtocol.CALLBACK_PATH}",
                lastTokenFormParams["redirect_uri"],
            )
            assertEquals(h.authDiskSource.uniqueAppId, lastTokenFormParams["device_identifier"])
            assertEquals("Pixel-Test", lastTokenFormParams["device_name"])
            assertEquals("0", lastTokenFormParams["device_type"])
            assertEquals("mobile", lastTokenClientName)
            assertEquals(HEADER_VALUE_CLIENT_VERSION, lastTokenClientVersion)

            // Verify fresh keyring account, tokens, provenance, crypto state, unlock, and sync.
            assertEquals(testUserUuid, h.authDiskSource.userState?.activeUserId)
            assertTrue(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            assertTrue(h.accountStore.hasValidKindRecord(testUserUuid))
            assertEquals(
                testV2State("2.web-created-encrypted-private-key"),
                h.authDiskSource.getAccountCryptographicState(testUserUuid),
            )
            assertEquals(0, initializeCalls.get())
            assertArrayEquals(expectedKey, h.unlockedKeyBytes)
            coVerify(exactly = 1) { h.vaultRepository.syncIfNecessary() }

            // Accepting optional biometric cache saves into VaultUserKeyStore and returns Idle.
            assertTrue(h.coordinator.commitBiometricCacheSave(offer))
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
            assertTrue(h.userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
            assertEquals(
                Environment.SelfHosted(EnvironmentUrlDataJson(base = origin)),
                h.environmentRepository.environment,
            )
        }

    @Test
    fun `skipping optional biometric cache keeps vault unlocked and leaves no cached key`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x30 + it).toByte() }
            serverUserKey = expectedKey.clone()

            val h = createHarness()
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager
                    .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                }
            }

            h.coordinator.skipBiometricCacheSave(shownOffer(h))
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
            assertFalse(h.userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
            coVerify(exactly = 1) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
            verify(exactly = 0) { h.vaultRepository.lockVault(any(), any()) }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `uninitialized account runs SDK first-open key generation, initializes server, and unlocks`() =
        runBlocking {
            serverUserKey = null
            serverPrivateKey = null
            val generatedRawKey = ByteArray(69) { (0x55 + it).toByte() }
            val generatedB64 = Base64.getEncoder().encodeToString(generatedRawKey)

            val h = createHarness(generatedSdkUserKeyB64 = generatedB64)
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager
                    .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                }
            }

            assertEquals(1, initializeCalls.get())
            assertArrayEquals(generatedRawKey, serverUserKey)
            assertArrayEquals(generatedRawKey, h.unlockedKeyBytes)
            assertEquals(
                testV2State("2.sdk-generated-private-key"),
                h.authDiskSource.getAccountCryptographicState(testUserUuid),
            )
            coVerify(exactly = 1) { h.vaultRepository.syncIfNecessary() }
            h.coordinator.skipBiometricCacheSave(shownOffer(h))
        }

    @Test
    fun `first-open 409 race recovers winning envelope and stores the winner account keys`() =
        runBlocking {
            serverUserKey = null
            serverPrivateKey = null
            initializeReturns409 = true
            winnerPrivateKey = "2.winning-device-private-key"
            val generatedB64 = Base64.getEncoder().encodeToString(ByteArray(69) { 0x11 })

            val h = createHarness(generatedSdkUserKeyB64 = generatedB64)
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager
                    .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                }
            }

            assertEquals(
                testV2State("2.winning-device-private-key"),
                h.authDiskSource.getAccountCryptographicState(testUserUuid),
            )
            assertArrayEquals(ByteArray(69) { (0x70 + it).toByte() }, h.unlockedKeyBytes)
            h.coordinator.skipBiometricCacheSave(shownOffer(h))
        }

    @Test
    fun `an answer without complete V2 account keys is refused and stores nothing`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x21 }
            serverPrivateKey = null
            val jwt = buildTestJwt(sub = testUserUuid, email = testEmail)
            val partial = testAccountKeysJson("2.p")
                .replace("\"securityVersion\":2", "\"securityVersion\":1")
            listOf(
                """"PrivateKey":"2.v1-private-key"""",
                """"PrivateKey":"2.p","AccountKeys":$partial""",
            ).forEach { fields ->
                tokenRawOverride = 200 to
                    """{"access_token":"$jwt","refresh_token":"r","token_type":"Bearer",$fields}"""
                val h = createHarness()
                assertEquals(VaultKeyringErrorCode.DECRYPT_FAILED, signInToError(h).code)
                assertNothingStored(h)
            }
        }

    @Test
    fun `account keys the SDK does not open are refused and store nothing`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x22 }
            val h = createHarness()
            coEvery { h.vaultSdkSource.initializeCrypto(any(), any()) } returns
                InitializeCryptoResult.AuthenticationError(error = Throwable()).asSuccess()

            assertEquals(VaultKeyringErrorCode.DECRYPT_FAILED, signInToError(h).code)
            assertNothingStored(h)
            verify(exactly = 1) { h.vaultSdkSource.clearCrypto(any()) }
        }

    @Test
    fun `no usable answer about the account keys is an outage and stores nothing`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x23 }
            serverPrivateKey = null
            accountKeysRawOverride = 503 to "{}"
            val h = createHarness()

            assertEquals(VaultKeyringErrorCode.UNAVAILABLE, signInToError(h).code)
            assertNothingStored(h)
        }

    @Test
    fun `losing the first-open race without complete winner account keys stores nothing`() =
        runBlocking {
            serverUserKey = null
            serverPrivateKey = null
            initializeReturns409 = true
            accountKeysRawOverride = 200 to """{"privateKey":"2.v1","accountKeys":null}"""
            val h = createHarness()

            assertEquals(VaultKeyringErrorCode.DECRYPT_FAILED, signInToError(h).code)
            assertEquals(1, initializeCalls.get())
            assertNothingStored(h)
        }

    @Test
    fun `a new vault whose keys cannot be made or opened is not sent and stores nothing`() =
        runBlocking {
            serverUserKey = null
            serverPrivateKey = null
            val unopened = createHarness()
            coEvery { unopened.vaultSdkSource.initializeCrypto(any(), any()) } returns
                InitializeCryptoResult.AuthenticationError(error = Throwable()).asSuccess()
            val unmade = createHarness()
            coEvery { unmade.authSdkSource.makeAccountKeys() } returns
                Result.failure(IllegalStateException("no keys"))

            listOf(unopened, unmade).forEach { h ->
                val error = signInToError(h)
                assertEquals(VaultKeyringErrorCode.SETUP_FAILED, error.code)
                assertEquals(
                    "Your vault could not be set up. Nothing was saved. Please try again.",
                    error.message,
                )
                assertNothingStored(h)
            }
            assertEquals(0, initializeCalls.get())
        }

    @Test
    fun `a new vault the server refuses stores nothing`() =
        runBlocking {
            serverUserKey = null
            serverPrivateKey = null
            initializeRefusal = 400
            val refused = createHarness()
            assertEquals(VaultKeyringErrorCode.SETUP_FAILED, signInToError(refused).code)
            assertNothingStored(refused)

            initializeRefusal = 503
            val outage = createHarness()
            assertEquals(VaultKeyringErrorCode.UNAVAILABLE, signInToError(outage).code)
            assertNothingStored(outage)
        }

    private suspend fun signInToError(
        h: Harness,
    ): VaultKeyringSignInCoordinator.SignInState.Error {
        h.coordinator.startSignIn(allowLoopbackHttp = true)
        assertTrue(
            h.flowManager
                .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                .await(),
        )
        return withTimeout(5_000L) {
            h.coordinator.stateFlow.first {
                it is VaultKeyringSignInCoordinator.SignInState.Error
            } as VaultKeyringSignInCoordinator.SignInState.Error
        }
    }

    private fun assertNothingStored(h: Harness) {
        assertNull(h.authDiskSource.userState)
        assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
        assertNull(h.authDiskSource.getAccountCryptographicState(testUserUuid))
        assertFalse(h.accountStore.hasValidKindRecord(testUserUuid))
        assertNull(h.unlockedKeyBytes)
        coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
    }

    @Test
    fun `existing ordinary account is refused with exact message and left untouched`() =
        runBlocking {
            serverUserKey = ByteArray(69) { (0x44 + it).toByte() }
            val h = createHarness()
            // Pre-populate an ordinary local account for the same UUID.
            val ordinaryAccount = AccountJson(
                profile = AccountJson.Profile(
                    userId = testUserUuid,
                    email = testEmail,
                    isEmailVerified = true,
                    isTwoFactorEnabled = false,
                    name = "Alice",
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = false,
                    forcePasswordResetReason = null,
                    kdfType = com.bitwarden.network.model.KdfTypeJson.PBKDF2_SHA256,
                    kdfIterations = 600_000,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson.DEFAULT_US,
                ),
            )
            h.authDiskSource.userState = UserStateJson(
                activeUserId = testUserUuid,
                accounts = mapOf(testUserUuid to ordinaryAccount),
            )

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager
                    .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            val err = withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.Error
                } as VaultKeyringSignInCoordinator.SignInState.Error
            }

            assertEquals(VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT, err.code)
            assertEquals(VaultKeyringFlowManager.EXISTING_ORDINARY_ACCOUNT_MESSAGE, err.message)
            assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
            assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    fun `anomaly detection and recovery wipes corrupt cache and starts fresh Krotri sign-in`() =
        runBlocking {
            val h = createHarness()
            // Simulate durable keyring provenance with missing kind record -> anomaly detected.
            h.authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)
            assertTrue(h.coordinator.isKeyringAnomaly(testUserUuid))

            val startResult = h.coordinator.recoverAnomalyAndStartSignIn(
                userId = testUserUuid,
                allowLoopbackHttp = true,
            )
            assertTrue(startResult is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
        }

    @Test
    fun `isKeyringAnomaly deletes unowned corrupt cache without flagging ordinary account`() =
        runBlocking {
            val h = createHarness()
            val ordinaryUserId = "ordinary-user-uuid"
            val pointerFile = File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME)
            pointerFile.writeText("corrupted-pointer-no-owner", Charsets.UTF_8)

            assertFalse(h.coordinator.isKeyringAnomaly(ordinaryUserId))
            assertFalse(pointerFile.exists())
        }

    @Test
    fun `duplicate key in token exchange response is rejected before completion`() = runBlocking {
        tokenReturnDuplicateKey = true
        serverUserKey = ByteArray(69) { 0x09 }
        val h = createHarness()
        h.coordinator.startSignIn(allowLoopbackHttp = true)
        assertTrue(
            h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                .await(),
        )
        val err = withTimeout(5_000L) {
            h.coordinator.stateFlow.first {
                it is VaultKeyringSignInCoordinator.SignInState.Error
            } as VaultKeyringSignInCoordinator.SignInState.Error
        }
        assertEquals(VaultKeyringErrorCode.INVALID_TRANSCRIPT, err.code)
        assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
    }

    @Test
    fun `cancelSignIn during token exchange keeps state Idle and saves nothing from late reply`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x42 }
            val enteredToken = java.util.concurrent.CountDownLatch(1)
            val releaseToken = java.util.concurrent.CountDownLatch(1)
            tokenExchangeHook = {
                enteredToken.countDown()
                releaseToken.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }
            val h = createHarness()
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredToken.await(5, java.util.concurrent.TimeUnit.SECONDS))

            // User taps Cancel while /identity/connect/token is in flight.
            h.coordinator.cancelSignIn()
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )

            // Now let the late HTTP reply arrive and wait for the background job to settle.
            releaseToken.countDown()
            h.coordinator.awaitActiveExchangeForTest()
            kotlinx.coroutines.delay(150L)

            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
            assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
            assertNull(h.authDiskSource.userState)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            assertNull(h.unlockedKeyBytes)
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `cancellation during suspending unlock and startSignIn rethrows CancellationException without Error state`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x55 }
            val h = createHarness()
            val enteredUnlock = kotlinx.coroutines.CompletableDeferred<Unit>()
            val holdUnlock = kotlinx.coroutines.CompletableDeferred<Unit>()
            coEvery { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                enteredUnlock.complete(Unit)
                holdUnlock.await()
                VaultUnlockResult.Success
            }

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) { enteredUnlock.await() }

            // Cancel while suspended inside unlockVaultWithKeyringKey -> CancellationException must
            // NOT be caught and turned into SignInState.Error.
            h.coordinator.cancelSignIn()
            h.coordinator.awaitActiveExchangeForTest()
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )

            // Cancelling a coroutine running startSignIn must propagate CancellationException and
            // must not overwrite Idle with SignInState.Error after cancelSignIn().
            val enteredStart = java.util.concurrent.CountDownLatch(1)
            val releaseStart = java.util.concurrent.CountDownLatch(1)
            nativeStartHook = {
                enteredStart.countDown()
                releaseStart.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }
            val startJob = kotlinx.coroutines.CoroutineScope(Dispatchers.Default).launch {
                h.coordinator.startSignIn(allowLoopbackHttp = true)
            }
            assertTrue(enteredStart.await(5, java.util.concurrent.TimeUnit.SECONDS))
            startJob.cancel()
            h.coordinator.cancelSignIn()
            releaseStart.countDown()
            startJob.join()
            assertTrue(startJob.isCancelled)
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
        }

    @Test
    @Suppress("MaxLineLength")
    fun `cancelSignIn during SDK initialization invalidates isStillCurrent and emits no Unlocked event`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x66 }
            val h = createHarness()
            val enteredInit = kotlinx.coroutines.CompletableDeferred<Unit>()
            val finishInit = kotlinx.coroutines.CompletableDeferred<Unit>()
            var capturedIsStillCurrent: (() -> Boolean)? = null
            val emittedUnlockedEvents = mutableListOf<VaultStateEvent.Unlocked>()
            coEvery { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                val verified = firstArg<KeyringVerifiedUserKey>()
                capturedIsStillCurrent = secondArg()
                assertTrue(capturedIsStillCurrent!!.invoke())
                enteredInit.complete(Unit)
                finishInit.await()
                if (!capturedIsStillCurrent!!.invoke()) {
                    VaultUnlockResult.InvalidStateError(
                        IllegalStateException("Stale sign-in unlock"),
                    )
                } else {
                    emittedUnlockedEvents.add(VaultStateEvent.Unlocked(verified.vaultUserUuid))
                    VaultUnlockResult.Success
                }
            }

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) { enteredInit.await() }

            // Cancel sign-in while SDK initialization is running -> isStillCurrent must flip false
            // immediately and no Unlocked event may be emitted when SDK init completes.
            h.coordinator.cancelSignIn()
            assertFalse(capturedIsStillCurrent!!.invoke())

            finishInit.complete(Unit)
            h.coordinator.awaitActiveExchangeForTest()
            assertTrue(emittedUnlockedEvents.isEmpty())
            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
        }

    @Test
    @Suppress("MaxLineLength")
    fun `cancelSignIn during account commit callback leaves no account tokens or keyring metadata`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x77 }
            val h = createHarness()
            val enteredCommit = java.util.concurrent.CountDownLatch(1)
            val releaseCommit = java.util.concurrent.CountDownLatch(1)
            h.coordinator.onInsideAccountCommitForTest = {
                enteredCommit.countDown()
                releaseCommit.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredCommit.await(5, java.util.concurrent.TimeUnit.SECONDS))
            // Assert the race point really was reached after tokens were already written.
            assertNotNull(h.authDiskSource.getAccountTokens(testUserUuid))
            val cancelEpochBefore = h.lifecycleGate.currentCancelEpoch()

            // Invoke cancelSignIn concurrently while persistAccountAndTokens is mid-commit.
            val cancelStarted = java.util.concurrent.CountDownLatch(1)
            val cancelFinished = java.util.concurrent.CountDownLatch(1)
            val cancelThread = Thread {
                cancelStarted.countDown()
                h.coordinator.cancelSignIn()
                cancelFinished.countDown()
            }.apply { start() }
            assertTrue(cancelStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            // Wait deterministically until cancelSignIn has bumped cancelEpoch and blocked on gate.
            val deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
            while ((cancelThread.state != Thread.State.BLOCKED ||
                    h.lifecycleGate.currentCancelEpoch() == cancelEpochBefore) &&
                cancelFinished.count > 0 &&
                System.nanoTime() < deadlineNs
            ) {
                Thread.yield()
            }
            assertTrue(
                h.lifecycleGate.currentCancelEpoch() > cancelEpochBefore,
                "Expected cancelSignIn to advance cancelEpoch while commit was paused",
            )
            assertEquals(
                Thread.State.BLOCKED,
                cancelThread.state,
                "Expected cancelSignIn to be blocked on lifecycleGate at the race point",
            )

            releaseCommit.countDown()
            assertTrue(cancelFinished.await(5, java.util.concurrent.TimeUnit.SECONDS))
            cancelThread.join(5_000L)
            h.coordinator.awaitActiveExchangeForTest()

            assertEquals(
                VaultKeyringSignInCoordinator.SignInState.Idle,
                h.coordinator.stateFlow.value,
            )
            assertNull(h.authDiskSource.userState)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            assertNull(h.authDiskSource.getAccountCryptographicState(testUserUuid))
            assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
            assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `switching accounts during token exchange prevents late callback from reversing active account or unlocking A`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x81.toByte() }
            val accountBId = "44444444-4444-4444-8444-444444444444"
            val enteredToken = java.util.concurrent.CountDownLatch(1)
            val releaseToken = java.util.concurrent.CountDownLatch(1)
            tokenExchangeHook = {
                enteredToken.countDown()
                releaseToken.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }
            val h = createHarness()
            // Start with account A active and account B also signed in.
            val accountA = AccountJson(
                profile = AccountJson.Profile(
                    userId = testUserUuid,
                    email = testEmail,
                    isEmailVerified = true,
                    isTwoFactorEnabled = false,
                    name = "Alice",
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = null,
                    kdfIterations = null,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )
            val accountB = accountA.copy(
                profile = accountA.profile.copy(userId = accountBId, email = "bob@krotri.app"),
            )
            h.authDiskSource.userState = UserStateJson(
                activeUserId = testUserUuid,
                accounts = mapOf(testUserUuid to accountA, accountBId to accountB),
            )
            h.accountStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = testUserUuid,
                    issuer = issuerOrigin,
                    orgId = testOrgId,
                    kyUserId = testKyUserId,
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            h.authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredToken.await(5, java.util.concurrent.TimeUnit.SECONDS))

            // User switches to account B while A's exchange is in flight.
            h.authDiskSource.userState = h.authDiskSource.userState?.copy(activeUserId = accountBId)
            releaseToken.countDown()
            h.coordinator.awaitActiveExchangeForTest()

            // Account B must remain active and account A must NOT be unlocked or receive new tokens,
            // and the interrupted flow reports a clear message rather than silently dropping to Idle.
            assertEquals(accountBId, h.authDiskSource.userState?.activeUserId)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
            assertTrue(h.coordinator.stateFlow.value is VaultKeyringSignInCoordinator.SignInState.Error)
        }

    @Test
    @Suppress("MaxLineLength")
    fun `logout during token persistence rolls back and leaves no account tokens or keyring metadata`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x82.toByte() }
            val h = createHarness()
            val enteredCommit = java.util.concurrent.CountDownLatch(1)
            val releaseCommit = java.util.concurrent.CountDownLatch(1)
            h.coordinator.onInsideAccountCommitForTest = {
                enteredCommit.countDown()
                releaseCommit.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredCommit.await(5, java.util.concurrent.TimeUnit.SECONDS))
            assertNotNull(h.authDiskSource.getAccountTokens(testUserUuid))
            val sessionEpochBefore = h.lifecycleGate.currentSessionEpoch(testUserUuid)

            // Tier 1 logout/wipe races with token persistence mid-commit.
            val logoutStarted = java.util.concurrent.CountDownLatch(1)
            val logoutFinished = java.util.concurrent.CountDownLatch(1)
            val logoutThread = Thread {
                logoutStarted.countDown()
                h.flowManager.wipeForTier1(testUserUuid)
                h.authDiskSource.storeAccountTokens(testUserUuid, null)
                h.authDiskSource.userState = null
                logoutFinished.countDown()
            }.apply { start() }
            assertTrue(logoutStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
            while ((logoutThread.state != Thread.State.BLOCKED ||
                    h.lifecycleGate.currentSessionEpoch(testUserUuid) == sessionEpochBefore) &&
                logoutFinished.count > 0 &&
                System.nanoTime() < deadlineNs
            ) {
                Thread.yield()
            }
            assertTrue(
                h.lifecycleGate.currentSessionEpoch(testUserUuid) > sessionEpochBefore,
                "Expected wipeForTier1 to advance sessionEpoch while commit was paused",
            )
            assertEquals(
                Thread.State.BLOCKED,
                logoutThread.state,
                "Expected wipeForTier1 to be blocked on lifecycleGate at the race point",
            )

            releaseCommit.countDown()
            assertTrue(logoutFinished.await(5, java.util.concurrent.TimeUnit.SECONDS))
            logoutThread.join(5_000L)
            h.coordinator.awaitActiveExchangeForTest()

            assertNull(h.authDiskSource.userState)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
            assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `logout, account removal, and revocation during biometric prompt prevent commitBiometricCacheSave from restoring key`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x83.toByte() }

            suspend fun runBiometricPromptRace(invalidateDuringPrompt: (Harness) -> Unit) {
                val h = createHarness()
                h.coordinator.startSignIn(allowLoopbackHttp = true)
                assertTrue(
                    h.flowManager.deliverCallback(
                        buildCallbackUriWithHandoff(),
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val offer = withTimeout(5_000L) {
                    h.coordinator.stateFlow.first {
                        it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                    } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                }

                // While the fingerprint prompt is open, invalidate the account.
                invalidateDuringPrompt(h)

                // User confirms the stale fingerprint prompt -> must NOT restore key to disk.
                assertFalse(h.coordinator.commitBiometricCacheSave(offer))
                assertFalse(h.userKeyStore.hasCachedRecord())
                assertFalse(h.userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
            }

            // 1. Tier 1 logout (wipeForTier1 + account removed).
            runBiometricPromptRace { h ->
                h.flowManager.wipeForTier1(testUserUuid)
                h.authDiskSource.storeAccountTokens(testUserUuid, null)
                h.authDiskSource.userState = null
            }

            // 2. Account removal (removed from userState without calling wipeForTier1).
            runBiometricPromptRace { h ->
                h.authDiskSource.userState = null
            }

            // 3. Tier 2 revocation (wipeForTier2 + tokens cleared while prompt is open).
            runBiometricPromptRace { h ->
                h.flowManager.wipeForTier2(testUserUuid)
                h.authDiskSource.storeAccountTokens(testUserUuid, null)
            }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `malformed token responses fail with fixed user-facing messages and persist nothing`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x84.toByte() }
            val jwtMissingEmail = Base64.getUrlEncoder().withoutPadding().let { b64 ->
                val h = b64.encodeToString("""{"alg":"none"}""".toByteArray(StandardCharsets.UTF_8))
                val p = b64.encodeToString(
                    """{"sub":"$testUserUuid"}""".toByteArray(StandardCharsets.UTF_8),
                )
                "$h.$p.sig"
            }
            val cases = listOf(
                200 to "<html><body>captive portal token response</body></html>",
                200 to """{"token_type":"Bearer","expires_in":3600}""",
                200 to """{"access_token":"not-a-jwt","token_type":"Bearer","expires_in":3600}""",
                200 to """{"access_token":"$jwtMissingEmail","token_type":"Bearer","expires_in":3600}""",
            )
            for (case in cases) {
                tokenRawOverride = case
                val h = createHarness()
                h.coordinator.startSignIn(allowLoopbackHttp = true)
                assertTrue(
                    h.flowManager.deliverCallback(
                        buildCallbackUriWithHandoff(),
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val err = withTimeout(5_000L) {
                    h.coordinator.stateFlow.first {
                        it is VaultKeyringSignInCoordinator.SignInState.Error
                    } as VaultKeyringSignInCoordinator.SignInState.Error
                }
                assertEquals(
                    VaultKeyringSignInCoordinator.userFacingMessageFor(err.code),
                    err.message,
                )
                assertFalse(err.message.contains("captive portal", ignoreCase = true))
                assertFalse(err.message.contains("Exception", ignoreCase = true))
                assertNull(h.authDiskSource.userState)
                assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
                assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
                assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            }
            tokenRawOverride = null
        }

    @Test
    @Suppress("MaxLineLength")
    fun `malformed binding responses fail with fixed user-facing messages and persist nothing`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x85.toByte() }
            val redirectUri = "$origin${VaultKeyringProtocol.CALLBACK_PATH}"
            val cases = listOf(
                (200 to "<html><body>captive portal binding response</body></html>") to
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                (200 to """{"handoff_expected":true,"issuer":"$issuerOrigin"}""") to
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                (
                    200 to """{
                        "handoff_expected":true,
                        "issuer":"$issuerOrigin",
                        "issuer":"https://evil.example",
                        "org_id":"$testOrgId",
                        "user_id":"$testKyUserId",
                        "client_id":"kyvault",
                        "redirect_uri":"$redirectUri",
                        "code":"$lastIdpCode",
                        "nonce":"nonce-1",
                        "keyring_pk":"$lastKeyringPk",
                        "delivered":true,
                        "allowance":true
                    }"""
                    ) to VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                (
                    200 to """{
                        "handoff_expected":false,
                        "issuer":"$issuerOrigin",
                        "org_id":"$testOrgId",
                        "user_id":"$testKyUserId",
                        "client_id":"kyvault",
                        "redirect_uri":"$redirectUri",
                        "code":"$lastIdpCode",
                        "nonce":"nonce-1",
                        "keyring_pk":"$lastKeyringPk",
                        "delivered":true,
                        "allowance":true
                    }"""
                    ) to VaultKeyringErrorCode.CONTINUED_WITHOUT_KEY,
            )
            for ((rawResponse, expectedCode) in cases) {
                bindingRawOverride = rawResponse
                val h = createHarness()
                h.coordinator.startSignIn(allowLoopbackHttp = true)
                assertTrue(
                    h.flowManager.deliverCallback(
                        buildCallbackUriWithHandoff(),
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val err = withTimeout(5_000L) {
                    h.coordinator.stateFlow.first {
                        it is VaultKeyringSignInCoordinator.SignInState.Error
                    } as VaultKeyringSignInCoordinator.SignInState.Error
                }
                assertEquals(expectedCode, err.code)
                assertEquals(
                    VaultKeyringSignInCoordinator.userFacingMessageFor(expectedCode),
                    err.message,
                )
                assertFalse(err.message.contains("captive portal", ignoreCase = true))
                assertFalse(err.message.contains("evil.example", ignoreCase = true))
                assertNull(h.authDiskSource.userState)
                assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
                assertFalse(h.accountStore.isKeyringAccount(testUserUuid))
                assertFalse(h.authDiskSource.hasKeyringAccountProvenance(testUserUuid))
            }
            bindingRawOverride = null
        }

    @Test
    @Suppress("LongMethod", "MaxLineLength")
    fun `real VaultLockManager observer allows flow own switch from A to B for add-account and unlock-B while still invalidating switch back to A`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x40 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"
            val accountAId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

            fun buildAccount(id: String, email: String) = AccountJson(
                profile = AccountJson.Profile(
                    userId = id,
                    email = email,
                    isEmailVerified = true,
                    isTwoFactorEnabled = null,
                    name = email,
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = null,
                    kdfIterations = null,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )

            suspend fun runWithRealObserver(
                preExistingAccountB: Boolean,
                switchBackToADuringBiometricOffer: Boolean,
            ) {
                val recordDir = Files.createTempDirectory("real-observer-test").toFile()
                try {
                    val prefs = InMemoryPrefs()
                    val accountStore = VaultKeyringAccountStore(
                        prefs = prefs,
                        packageName = "org.kysecurity.vault",
                    )
                    val userKeyStore = VaultUserKeyStore(
                        recordDir = recordDir,
                        isDeviceSecure = { true },
                        keyStoreBackend = FakeKeyStoreBackend(),
                    )
                    val authDiskSource = FakeAuthDiskSource()
                    val accountA = buildAccount(accountAId, "account-a@krotri.app")
                    val initialAccounts = if (preExistingAccountB) {
                        accountStore.registerOrVerifyAccount(
                            VaultKeyringAccountStore.KeyringAccountMetadata(
                                vaultUserUuid = testUserUuid,
                                issuer = issuerOrigin,
                                orgId = testOrgId,
                                kyUserId = testKyUserId,
                                keyVersion = 1,
                                hasMasterPassword = false,
                            ),
                        )
                        authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)
                        mapOf(
                            accountAId to accountA,
                            testUserUuid to buildAccount(testUserUuid, testEmail),
                        )
                    } else {
                        mapOf(accountAId to accountA)
                    }
                    authDiskSource.userState = UserStateJson(
                        activeUserId = accountAId,
                        accounts = initialAccounts,
                    )

                    val environmentRepository = FakeEnvironmentRepository()
                    val settingsRepository = mockk<SettingsRepository>(relaxed = true) {
                        every { getVaultTimeoutStateFlow(any()) } returns
                            MutableStateFlow(VaultTimeout.FifteenMinutes)
                        every { getVaultTimeoutActionStateFlow(any()) } returns
                            MutableStateFlow(VaultTimeoutAction.LOCK)
                    }
                    val userStateManager = mockk<UserStateManager>(relaxed = true)
                    val authSdkSource = mockk<AuthSdkSource>(relaxed = true)
                    val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true) {
                        coEvery { initializeCrypto(any(), any()) } returns
                            InitializeCryptoResult.Success.asSuccess()
                        every { clearCrypto(any()) } just runs
                    }
                    val dispatchers = object : DispatcherManager {
                        override val main: MainCoroutineDispatcher = Dispatchers.Main
                        override val default: CoroutineDispatcher = Dispatchers.IO
                        override val io: CoroutineDispatcher = Dispatchers.IO
                        override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
                    }
                    val lifecycleGate = VaultKeyringLifecycleGate()
                    val context = mockk<Context> {
                        every { registerReceiver(any(), any()) } returns null
                    }
                    val realtimeManager = mockk<RealtimeManager> {
                        every { elapsedRealtimeMs } returns 1_000L
                    }
                    val logoutEvents = MutableSharedFlow<LogoutEvent>(extraBufferCapacity = 4)
                    val userLogoutManager = mockk<UserLogoutManager>(relaxed = true) {
                        every { logoutEventFlow } returns logoutEvents
                    }
                    val realLockManager = VaultLockManagerImpl(
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        realtimeManager = realtimeManager,
                        authDiskSource = authDiskSource,
                        authSdkSource = authSdkSource,
                        vaultSdkSource = vaultSdkSource,
                        settingsRepository = settingsRepository,
                        appStateManager = FakeAppStateManager(),
                        userLogoutManager = userLogoutManager,
                        trustedDeviceManager = mockk<TrustedDeviceManager>(relaxed = true),
                        kdfManager = mockk<KdfManager>(relaxed = true),
                        pinProtectedUserKeyManager = mockk<PinProtectedUserKeyManager>(relaxed = true),
                        passwordPolicyManager = mockk<PasswordPolicyManager>(relaxed = true),
                        keyRotationManager = mockk<KeyRotationManager>(relaxed = true),
                        dispatcherManager = dispatchers,
                        context = context,
                        vaultKeyringAccountStore = accountStore,
                        vaultUserKeyStore = userKeyStore,
                        lifecycleGate = lifecycleGate,
                    )

                    val vaultRepository = mockk<VaultRepository>(relaxed = true) {
                        every { vaultStateEventFlow } returns realLockManager.vaultStateEventFlow
                        coEvery { unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                            val key = firstArg<KeyringVerifiedUserKey>()
                            val isStillCurrent = secondArg<() -> Boolean>()
                            val activeAccount = authDiskSource.userState!!.activeAccount
                            val cryptoState = authDiskSource.getAccountCryptographicState(
                                userId = activeAccount.profile.userId,
                            )!!
                            realLockManager.unlockVaultWithKeyringKey(
                                accountCryptographicState = cryptoState,
                                userId = activeAccount.profile.userId,
                                email = activeAccount.profile.email,
                                kdf = activeAccount.profile.toSdkParams(),
                                verifiedKey = key,
                                organizationKeys = null,
                                isStillCurrent = isStillCurrent,
                            )
                        }
                        coEvery { syncIfNecessary() } just runs
                    }

                    val apiClient = VaultKeyringApiClient()
                    val flowManager = VaultKeyringFlowManager(
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        elapsedRealtimeMs = { clockMs.get() },
                        isHostedBrand = true,
                        hostedVaultOrigin = origin,
                        hostedVaultHost = "127.0.0.1",
                        hostedIssuerOrigin = issuerOrigin,
                        authDiskSource = authDiskSource,
                        lifecycleGate = lifecycleGate,
                    )
                    val coordinator = VaultKeyringSignInCoordinator(
                        flowManager = flowManager,
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        authDiskSource = authDiskSource,
                        authSdkSource = authSdkSource,
                        vaultSdkSource = vaultSdkSource,
                        environmentRepository = environmentRepository,
                        settingsRepository = settingsRepository,
                        userStateManager = userStateManager,
                        vaultRepository = vaultRepository,
                        dispatcherManager = dispatchers,
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        hostedVaultOrigin = origin,
                        deviceNameProvider = { "Pixel-Test" },
                        lifecycleGate = lifecycleGate,
                    )

                    coordinator.startSignIn(allowLoopbackHttp = true)
                    assertTrue(
                        flowManager.deliverCallback(
                            buildCallbackUriWithHandoff(),
                            allowLoopbackHttp = true,
                        ).await(),
                    )

                    val offer = withTimeout(5_000L) {
                        coordinator.stateFlow.first {
                            it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                        } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                    }

                    assertEquals(testUserUuid, authDiskSource.userState?.activeUserId)
                    assertEquals(testUserUuid, offer.userId)
                    assertTrue(realLockManager.isVaultUnlocked(testUserUuid))
                    assertTrue(accountStore.hasValidKindRecord(testUserUuid))
                    assertTrue(authDiskSource.hasKeyringAccountProvenance(testUserUuid))

                    if (switchBackToADuringBiometricOffer) {
                        // Switching back B -> A through the real observer must invalidate B's pending save.
                        authDiskSource.userState = authDiskSource.userState?.copy(activeUserId = accountAId)
                        assertFalse(coordinator.commitBiometricCacheSave(offer))
                        assertFalse(userKeyStore.hasCachedRecord())
                    } else {
                        assertTrue(coordinator.commitBiometricCacheSave(offer))
                        assertTrue(userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
                    }
                } finally {
                    recordDir.deleteRecursively()
                }
            }

            // 1. Account A active -> add account B via Krotri sign-in.
            runWithRealObserver(
                preExistingAccountB = false,
                switchBackToADuringBiometricOffer = false,
            )
            // 2. Account A active, B already on device (locked) -> unlock B via Krotri sign-in.
            runWithRealObserver(
                preExistingAccountB = true,
                switchBackToADuringBiometricOffer = false,
            )
            // 3. Switch back B -> A immediately after commit invalidates B's biometric cache save.
            runWithRealObserver(
                preExistingAccountB = false,
                switchBackToADuringBiometricOffer = true,
            )
        }

    @Test
    @Suppress("LongMethod", "MaxLineLength")
    fun `active account A with Immediately LOCK or Immediately LOGOUT still allows adding or unlocking B`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x41 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"
            val accountAId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

            fun buildAccount(id: String, email: String) = AccountJson(
                profile = AccountJson.Profile(
                    userId = id,
                    email = email,
                    isEmailVerified = true,
                    isTwoFactorEnabled = null,
                    name = email,
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = null,
                    kdfIterations = null,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )

            suspend fun runImmediateTimeoutScenario(
                timeoutAction: VaultTimeoutAction,
                preExistingAccountB: Boolean,
            ) {
                val recordDir = Files.createTempDirectory("immediate-timeout-test").toFile()
                try {
                    val prefs = InMemoryPrefs()
                    val accountStore = VaultKeyringAccountStore(
                        prefs = prefs,
                        packageName = "org.kysecurity.vault",
                    )
                    val userKeyStore = VaultUserKeyStore(
                        recordDir = recordDir,
                        isDeviceSecure = { true },
                        keyStoreBackend = FakeKeyStoreBackend(),
                    )
                    val authDiskSource = FakeAuthDiskSource()
                    val accountA = buildAccount(accountAId, "account-a@krotri.app")
                    val initialAccounts = if (preExistingAccountB) {
                        accountStore.registerOrVerifyAccount(
                            VaultKeyringAccountStore.KeyringAccountMetadata(
                                vaultUserUuid = testUserUuid,
                                issuer = issuerOrigin,
                                orgId = testOrgId,
                                kyUserId = testKyUserId,
                                keyVersion = 1,
                                hasMasterPassword = false,
                            ),
                        )
                        authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)
                        mapOf(
                            accountAId to accountA,
                            testUserUuid to buildAccount(testUserUuid, testEmail),
                        )
                    } else {
                        mapOf(accountAId to accountA)
                    }
                    authDiskSource.userState = UserStateJson(
                        activeUserId = accountAId,
                        accounts = initialAccounts,
                    )
                    authDiskSource.storeAccountTokens(
                        userId = accountAId,
                        accountTokens = AccountTokensJson("a-access", "a-refresh"),
                    )
                    authDiskSource.storeAccountCryptographicState(
                        userId = accountAId,
                        accountCryptographicState = testV2State("2.a-priv"),
                    )

                    val environmentRepository = FakeEnvironmentRepository()
                    val settingsRepository = mockk<SettingsRepository>(relaxed = true) {
                        every { getVaultTimeoutStateFlow(accountAId) } returns
                            MutableStateFlow(VaultTimeout.Immediately)
                        every { getVaultTimeoutStateFlow(testUserUuid) } returns
                            MutableStateFlow(VaultTimeout.FifteenMinutes)
                        every { getVaultTimeoutActionStateFlow(accountAId) } returns
                            MutableStateFlow(timeoutAction)
                        every { getVaultTimeoutActionStateFlow(testUserUuid) } returns
                            MutableStateFlow(VaultTimeoutAction.LOCK)
                    }
                    val userStateManager = mockk<UserStateManager>(relaxed = true)
                    val authSdkSource = mockk<AuthSdkSource>(relaxed = true)
                    val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true) {
                        coEvery { initializeCrypto(any(), any()) } returns
                            InitializeCryptoResult.Success.asSuccess()
                        every { clearCrypto(any()) } just runs
                    }
                    val dispatchers = object : DispatcherManager {
                        override val main: MainCoroutineDispatcher = Dispatchers.Main
                        override val default: CoroutineDispatcher = Dispatchers.IO
                        override val io: CoroutineDispatcher = Dispatchers.IO
                        override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
                    }
                    val lifecycleGate = VaultKeyringLifecycleGate()
                    val apiClient = VaultKeyringApiClient()
                    val flowManager = VaultKeyringFlowManager(
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        elapsedRealtimeMs = { clockMs.get() },
                        isHostedBrand = true,
                        hostedVaultOrigin = origin,
                        hostedVaultHost = "127.0.0.1",
                        hostedIssuerOrigin = issuerOrigin,
                        authDiskSource = authDiskSource,
                        lifecycleGate = lifecycleGate,
                    )
                    val realLogoutManager = UserLogoutManagerImpl(
                        authDiskSource = authDiskSource,
                        generatorDiskSource = mockk<GeneratorDiskSource>(relaxed = true),
                        passwordHistoryDiskSource = mockk<PasswordHistoryDiskSource>(relaxed = true),
                        pushDiskSource = mockk<PushDiskSource>(relaxed = true),
                        settingsDiskSource = mockk<SettingsDiskSource>(relaxed = true),
                        toastManager = mockk<ToastManager>(relaxed = true),
                        vaultDiskSource = mockk<VaultDiskSource>(relaxed = true),
                        vaultSdkSource = vaultSdkSource,
                        credentialExchangeRegistryManager =
                            mockk<CredentialExchangeRegistryManager>(relaxed = true),
                        userNotificationPolicyManager =
                            mockk<UserNotificationPolicyManager>(relaxed = true),
                        dispatcherManager = dispatchers,
                        vaultKeyringFlowManager = flowManager,
                        vaultKeyringAccountStore = accountStore,
                        vaultUserKeyStore = userKeyStore,
                        lifecycleGate = lifecycleGate,
                    )
                    val context = mockk<Context> {
                        every { registerReceiver(any(), any()) } returns null
                    }
                    val realtimeManager = mockk<RealtimeManager> {
                        every { elapsedRealtimeMs } returns 1_000L
                    }
                    val realLockManager = VaultLockManagerImpl(
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        realtimeManager = realtimeManager,
                        authDiskSource = authDiskSource,
                        authSdkSource = authSdkSource,
                        vaultSdkSource = vaultSdkSource,
                        settingsRepository = settingsRepository,
                        appStateManager = FakeAppStateManager(),
                        userLogoutManager = realLogoutManager,
                        trustedDeviceManager = mockk<TrustedDeviceManager>(relaxed = true),
                        kdfManager = mockk<KdfManager>(relaxed = true),
                        pinProtectedUserKeyManager = mockk<PinProtectedUserKeyManager>(relaxed = true),
                        passwordPolicyManager = mockk<PasswordPolicyManager>(relaxed = true),
                        keyRotationManager = mockk<KeyRotationManager>(relaxed = true),
                        dispatcherManager = dispatchers,
                        context = context,
                        vaultKeyringAccountStore = accountStore,
                        vaultUserKeyStore = userKeyStore,
                        lifecycleGate = lifecycleGate,
                    )
                    // Ensure A is genuinely logged in and unlocked after init (AppCreated with
                    // Immediately+LOGOUT runs during VaultLockManagerImpl.init), so switching A->B
                    // during B's commit genuinely triggers A's immediate LOCK or softLogout(A).
                    authDiskSource.storeAccountTokens(
                        userId = accountAId,
                        accountTokens = AccountTokensJson("a-access", "a-refresh"),
                    )
                    authDiskSource.storeAccountCryptographicState(
                        userId = accountAId,
                        accountCryptographicState = testV2State("2.a-priv"),
                    )
                    val unlockA = realLockManager.unlockVault(
                        accountCryptographicState = testV2State("2.a-priv"),
                        userId = accountAId,
                        email = "account-a@krotri.app",
                        kdf = accountA.profile.toSdkParams(),
                        initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("a-key"),
                        organizationKeys = null,
                    )
                    assertEquals(VaultUnlockResult.Success, unlockA)
                    assertTrue(realLockManager.isVaultUnlocked(accountAId))
                    assertNotNull(authDiskSource.getAccountTokens(accountAId))

                    val vaultRepository = mockk<VaultRepository>(relaxed = true) {
                        every { vaultStateEventFlow } returns realLockManager.vaultStateEventFlow
                        coEvery { unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                            val key = firstArg<KeyringVerifiedUserKey>()
                            val isStillCurrent = secondArg<() -> Boolean>()
                            val activeAccount = authDiskSource.userState!!.activeAccount
                            val cryptoState = authDiskSource.getAccountCryptographicState(
                                userId = activeAccount.profile.userId,
                            )!!
                            realLockManager.unlockVaultWithKeyringKey(
                                accountCryptographicState = cryptoState,
                                userId = activeAccount.profile.userId,
                                email = activeAccount.profile.email,
                                kdf = activeAccount.profile.toSdkParams(),
                                verifiedKey = key,
                                organizationKeys = null,
                                isStillCurrent = isStillCurrent,
                            )
                        }
                        coEvery { syncIfNecessary() } just runs
                    }
                    val coordinator = VaultKeyringSignInCoordinator(
                        flowManager = flowManager,
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        authDiskSource = authDiskSource,
                        authSdkSource = authSdkSource,
                        vaultSdkSource = vaultSdkSource,
                        environmentRepository = environmentRepository,
                        settingsRepository = settingsRepository,
                        userStateManager = userStateManager,
                        vaultRepository = vaultRepository,
                        dispatcherManager = dispatchers,
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        hostedVaultOrigin = origin,
                        deviceNameProvider = { "Pixel-Test" },
                        lifecycleGate = lifecycleGate,
                    )

                    coordinator.startSignIn(allowLoopbackHttp = true)
                    assertTrue(
                        flowManager.deliverCallback(
                            buildCallbackUriWithHandoff(),
                            allowLoopbackHttp = true,
                        ).await(),
                    )
                    val offer = withTimeout(5_000L) {
                        coordinator.stateFlow.first {
                            it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                        } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                    }

                    // A was locked (or soft-logged-out) immediately on switch, while B succeeded.
                    assertFalse(realLockManager.isVaultUnlocked(accountAId))
                    verify(atLeast = 1) { vaultSdkSource.clearCrypto(accountAId) }
                    if (timeoutAction == VaultTimeoutAction.LOGOUT) {
                        assertNull(authDiskSource.getAccountTokens(accountAId))
                    }
                    assertEquals(testUserUuid, authDiskSource.userState?.activeUserId)
                    assertTrue(realLockManager.isVaultUnlocked(testUserUuid))
                    assertNotNull(authDiskSource.getAccountTokens(testUserUuid))
                    assertTrue(accountStore.hasValidKindRecord(testUserUuid))
                    assertTrue(coordinator.commitBiometricCacheSave(offer))
                    assertTrue(userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
                } finally {
                    recordDir.deleteRecursively()
                }
            }

            runImmediateTimeoutScenario(VaultTimeoutAction.LOCK, preExistingAccountB = false)
            runImmediateTimeoutScenario(VaultTimeoutAction.LOCK, preExistingAccountB = true)
            runImmediateTimeoutScenario(VaultTimeoutAction.LOGOUT, preExistingAccountB = false)
            runImmediateTimeoutScenario(VaultTimeoutAction.LOGOUT, preExistingAccountB = true)
        }

    @Test
    @Suppress("LongMethod", "MaxLineLength")
    fun `paused userStateFlow observer delivering A to B late preserves B and handles quick switch back B to A`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x46 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"
            val accountAId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            val accountA = AccountJson(
                profile = AccountJson.Profile(
                    userId = accountAId,
                    email = "account-a@krotri.app",
                    isEmailVerified = true,
                    isTwoFactorEnabled = null,
                    name = "A",
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = null,
                    kdfIterations = null,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )

            suspend fun runPausedObserver(switchBackBeforeObserverRuns: Boolean) {
                val recordDir = Files.createTempDirectory("paused-observer-test").toFile()
                try {
                    val prefs = InMemoryPrefs()
                    val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val userKeyStore = VaultUserKeyStore(recordDir, { true }, FakeKeyStoreBackend())
                    val authDiskSource = FakeAuthDiskSource().apply {
                        userState = UserStateJson(
                            activeUserId = accountAId,
                            accounts = mapOf(accountAId to accountA),
                        )
                    }
                    // StandardTestDispatcher holds VaultLockManagerImpl's observer paused until
                    // we explicitly flush it with observerScheduler.runCurrent().
                    val observerScheduler = TestCoroutineScheduler()
                    val pausedObserverDispatcher = StandardTestDispatcher(observerScheduler)
                    val lockDispatchers = object : DispatcherManager {
                        override val main: MainCoroutineDispatcher = Dispatchers.Main
                        override val default: CoroutineDispatcher = Dispatchers.IO
                        override val io: CoroutineDispatcher = Dispatchers.IO
                        override val unconfined: CoroutineDispatcher = pausedObserverDispatcher
                    }
                    val coordDispatchers = object : DispatcherManager {
                        override val main: MainCoroutineDispatcher = Dispatchers.Main
                        override val default: CoroutineDispatcher = Dispatchers.IO
                        override val io: CoroutineDispatcher = Dispatchers.IO
                        override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
                    }
                    val lifecycleGate = VaultKeyringLifecycleGate()
                    val settingsRepository = mockk<SettingsRepository>(relaxed = true) {
                        every { getVaultTimeoutStateFlow(any()) } returns
                            MutableStateFlow(VaultTimeout.FifteenMinutes)
                        every { getVaultTimeoutActionStateFlow(any()) } returns
                            MutableStateFlow(VaultTimeoutAction.LOCK)
                    }
                    val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true) {
                        coEvery { initializeCrypto(any(), any()) } returns
                            InitializeCryptoResult.Success.asSuccess()
                        every { clearCrypto(any()) } just runs
                    }
                    val realLockManager = VaultLockManagerImpl(
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        realtimeManager = mockk<RealtimeManager> { every { elapsedRealtimeMs } returns 1_000L },
                        authDiskSource = authDiskSource,
                        authSdkSource = mockk<AuthSdkSource>(relaxed = true),
                        vaultSdkSource = vaultSdkSource,
                        settingsRepository = settingsRepository,
                        appStateManager = FakeAppStateManager(),
                        userLogoutManager = mockk<UserLogoutManager>(relaxed = true) {
                            every { logoutEventFlow } returns MutableSharedFlow(extraBufferCapacity = 4)
                        },
                        trustedDeviceManager = mockk<TrustedDeviceManager>(relaxed = true),
                        kdfManager = mockk<KdfManager>(relaxed = true),
                        pinProtectedUserKeyManager = mockk<PinProtectedUserKeyManager>(relaxed = true),
                        passwordPolicyManager = mockk<PasswordPolicyManager>(relaxed = true),
                        keyRotationManager = mockk<KeyRotationManager>(relaxed = true),
                        dispatcherManager = lockDispatchers,
                        context = mockk<Context> { every { registerReceiver(any(), any()) } returns null },
                        vaultKeyringAccountStore = accountStore,
                        vaultUserKeyStore = userKeyStore,
                        lifecycleGate = lifecycleGate,
                    )
                    // Start subscription so userSwitchingChangesFlow records initial A, then stays paused.
                    observerScheduler.runCurrent()

                    val vaultRepository = mockk<VaultRepository>(relaxed = true) {
                        every { vaultStateEventFlow } returns realLockManager.vaultStateEventFlow
                        coEvery { unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                            val key = firstArg<KeyringVerifiedUserKey>()
                            val isStillCurrent = secondArg<() -> Boolean>()
                            val activeAccount = authDiskSource.userState!!.activeAccount
                            val cryptoState = authDiskSource.getAccountCryptographicState(
                                userId = activeAccount.profile.userId,
                            )!!
                            realLockManager.unlockVaultWithKeyringKey(
                                accountCryptographicState = cryptoState,
                                userId = activeAccount.profile.userId,
                                email = activeAccount.profile.email,
                                kdf = activeAccount.profile.toSdkParams(),
                                verifiedKey = key,
                                organizationKeys = null,
                                isStillCurrent = isStillCurrent,
                            )
                        }
                        coEvery { syncIfNecessary() } just runs
                    }
                    val apiClient = VaultKeyringApiClient()
                    val flowManager = VaultKeyringFlowManager(
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        elapsedRealtimeMs = { clockMs.get() },
                        isHostedBrand = true,
                        hostedVaultOrigin = origin,
                        hostedVaultHost = "127.0.0.1",
                        hostedIssuerOrigin = issuerOrigin,
                        authDiskSource = authDiskSource,
                        lifecycleGate = lifecycleGate,
                    )
                    val coordinator = VaultKeyringSignInCoordinator(
                        flowManager = flowManager,
                        apiClient = apiClient,
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        authDiskSource = authDiskSource,
                        authSdkSource = mockk<AuthSdkSource>(relaxed = true),
                        vaultSdkSource = vaultSdkSource,
                        environmentRepository = FakeEnvironmentRepository(),
                        settingsRepository = settingsRepository,
                        userStateManager = mockk<UserStateManager>(relaxed = true),
                        vaultRepository = vaultRepository,
                        dispatcherManager = coordDispatchers,
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        hostedVaultOrigin = origin,
                        deviceNameProvider = { "Pixel-Test" },
                        lifecycleGate = lifecycleGate,
                    )

                    coordinator.startSignIn(allowLoopbackHttp = true)
                    assertTrue(
                        flowManager.deliverCallback(
                            buildCallbackUriWithHandoff(),
                            allowLoopbackHttp = true,
                        ).await(),
                    )
                    val offer = withTimeout(5_000L) {
                        coordinator.stateFlow.first {
                            it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                        } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                    }
                    assertTrue(realLockManager.isVaultUnlocked(testUserUuid))

                    if (switchBackBeforeObserverRuns) {
                        // Direct switch B -> A while observer is still paused with queued (A -> B).
                        lifecycleGate.withGate {
                            lifecycleGate.bumpAccountSwitchInsideGate(testUserUuid, accountAId)
                            authDiskSource.userState =
                                authDiskSource.userState?.copy(activeUserId = accountAId)
                        }
                        // Now flush paused observer: delivers stale (A -> B) then (B -> A).
                        observerScheduler.runCurrent()
                        assertEquals(accountAId, lifecycleGate.currentActiveUserIdInsideGate())
                        assertFalse(coordinator.commitBiometricCacheSave(offer))
                        assertFalse(userKeyStore.hasCachedRecord())
                    } else {
                        // Flush paused observer LATE after commit & unlock finished -> must NOT invalidate B.
                        observerScheduler.runCurrent()
                        assertEquals(testUserUuid, lifecycleGate.currentActiveUserIdInsideGate())
                        assertTrue(realLockManager.isVaultUnlocked(testUserUuid))
                        assertTrue(coordinator.commitBiometricCacheSave(offer))
                        assertTrue(userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
                    }
                } finally {
                    recordDir.deleteRecursively()
                }
            }

            runPausedObserver(switchBackBeforeObserverRuns = false)
            runPausedObserver(switchBackBeforeObserverRuns = true)
        }

    @Test
    @Suppress("MaxLineLength")
    fun `cancelled anomaly recovery of keyring account with master password preserves durable provenance`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x52 }
            val h = createHarness()
            // Account already exists on disk with durable provenance (e.g. keyring account with
            // a master password whose kind record was damaged and cleared by recovery).
            val existingAccount = AccountJson(
                profile = AccountJson.Profile(
                    userId = testUserUuid,
                    email = testEmail,
                    isEmailVerified = true,
                    isTwoFactorEnabled = false,
                    name = "Alice",
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = com.bitwarden.network.model.KdfTypeJson.PBKDF2_SHA256,
                    kdfIterations = 600_000,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )
            h.authDiskSource.userState = UserStateJson(
                activeUserId = testUserUuid,
                accounts = mapOf(testUserUuid to existingAccount),
            )
            h.authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)
            assertTrue(h.coordinator.isKeyringAnomaly(testUserUuid))

            val enteredCommit = java.util.concurrent.CountDownLatch(1)
            val releaseCommit = java.util.concurrent.CountDownLatch(1)
            h.coordinator.onInsideAccountCommitForTest = {
                enteredCommit.countDown()
                releaseCommit.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }

            val startResult = h.coordinator.recoverAnomalyAndStartSignIn(
                userId = testUserUuid,
                allowLoopbackHttp = true,
            )
            assertTrue(startResult is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredCommit.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val cancelEpochBefore = h.lifecycleGate.currentCancelEpoch()

            val cancelStarted = java.util.concurrent.CountDownLatch(1)
            val cancelFinished = java.util.concurrent.CountDownLatch(1)
            val cancelThread = Thread {
                cancelStarted.countDown()
                h.coordinator.cancelSignIn()
                cancelFinished.countDown()
            }.apply { start() }
            assertTrue(cancelStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val deadlineNs = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
            while ((cancelThread.state != Thread.State.BLOCKED ||
                    h.lifecycleGate.currentCancelEpoch() == cancelEpochBefore) &&
                cancelFinished.count > 0 &&
                System.nanoTime() < deadlineNs
            ) {
                Thread.yield()
            }
            assertTrue(h.lifecycleGate.currentCancelEpoch() > cancelEpochBefore)
            assertEquals(Thread.State.BLOCKED, cancelThread.state)

            releaseCommit.countDown()
            assertTrue(cancelFinished.await(5, java.util.concurrent.TimeUnit.SECONDS))
            cancelThread.join(5_000L)
            h.coordinator.awaitActiveExchangeForTest()

            // Rollback must remove the newly created kind record but MUST preserve durable
            // provenance so the account with a master password can never downgrade to ordinary.
            assertFalse(h.accountStore.hasValidKindRecord(testUserUuid))
            assertTrue(
                h.authDiskSource.hasKeyringAccountProvenance(testUserUuid),
                "Aborted recovery must never clear pre-existing durable keyring provenance",
            )
            assertTrue(
                VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
                    userId = testUserUuid,
                    authDiskSource = h.authDiskSource,
                    vaultKeyringAccountStore = h.accountStore,
                    vaultUserKeyStore = h.userKeyStore,
                ),
            )
            assertTrue(h.coordinator.isKeyringAnomaly(testUserUuid))
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
        }

    @Test
    @Suppress("MaxLineLength")
    fun `mid-commit disk write failure rolls back tokens, userState, kind record, provenance, and gate active user`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x63 }
            var failNextUserStateWrite = true
            val backingAuthDisk = FakeAuthDiskSource()
            val throwingAuthDisk = object : AuthDiskSource by backingAuthDisk {
                override var userState: UserStateJson?
                    get() = backingAuthDisk.userState
                    set(value) {
                        if (failNextUserStateWrite && value?.activeUserId == testUserUuid) {
                            failNextUserStateWrite = false
                            throw IllegalStateException("Simulated disk write failure")
                        }
                        backingAuthDisk.userState = value
                    }
            }
            val prefs = InMemoryPrefs()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val lifecycleGate = VaultKeyringLifecycleGate()
            val apiClient = VaultKeyringApiClient()
            val flowManager = VaultKeyringFlowManager(
                apiClient = apiClient,
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                elapsedRealtimeMs = { clockMs.get() },
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuerOrigin,
                authDiskSource = throwingAuthDisk,
                lifecycleGate = lifecycleGate,
            )
            val dispatchers = object : DispatcherManager {
                override val main: MainCoroutineDispatcher = Dispatchers.Main
                override val default: CoroutineDispatcher = Dispatchers.IO
                override val io: CoroutineDispatcher = Dispatchers.IO
                override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
            }
            val vaultRepository = mockk<VaultRepository>(relaxed = true) {
                every { vaultStateEventFlow } returns MutableSharedFlow(extraBufferCapacity = 4)
            }
            val coordinator = VaultKeyringSignInCoordinator(
                flowManager = flowManager,
                apiClient = apiClient,
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                authDiskSource = throwingAuthDisk,
                authSdkSource = mockk<AuthSdkSource>(relaxed = true),
                vaultSdkSource = mockk<VaultSdkSource>(relaxed = true),
                environmentRepository = FakeEnvironmentRepository(),
                settingsRepository = mockk<SettingsRepository>(relaxed = true),
                userStateManager = mockk<UserStateManager>(relaxed = true),
                vaultRepository = vaultRepository,
                dispatcherManager = dispatchers,
                clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                hostedVaultOrigin = origin,
                deviceNameProvider = { "Pixel-Test" },
                lifecycleGate = lifecycleGate,
            )

            coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            val err = withTimeout(5_000L) {
                coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.Error
                } as VaultKeyringSignInCoordinator.SignInState.Error
            }
            assertEquals(VaultKeyringSignInCoordinator.userFacingMessageFor(err.code), err.message)
            assertFalse(err.message.contains("Simulated disk write failure"))
            assertNull(throwingAuthDisk.userState)
            assertNull(throwingAuthDisk.getAccountTokens(testUserUuid))
            assertNull(throwingAuthDisk.getAccountCryptographicState(testUserUuid))
            assertFalse(accountStore.isKeyringAccount(testUserUuid))
            assertFalse(throwingAuthDisk.hasKeyringAccountProvenance(testUserUuid))
            assertNull(lifecycleGate.currentActiveUserIdInsideGate())
            coVerify(exactly = 0) { vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    @Suppress("LongMethod", "MaxLineLength")
    fun `process death at each commit step is cleanly recovered or kept closed on next app start`() {
        val dispatchers = object : DispatcherManager {
            override val main: MainCoroutineDispatcher = Dispatchers.Main
            override val default: CoroutineDispatcher = Dispatchers.IO
            override val io: CoroutineDispatcher = Dispatchers.IO
            override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
        }
        val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = testUserUuid,
            issuer = issuerOrigin,
            orgId = testOrgId,
            kyUserId = testKyUserId,
            keyVersion = 1,
            hasMasterPassword = true,
        )
        fun restartApp(
            prefs: InMemoryPrefs,
            authDisk: FakeAuthDiskSource,
            recordDir: File,
            backend: FakeKeyStoreBackend,
        ): Triple<UserStateManagerImpl, VaultKeyringAccountStore, VaultUserKeyStore> {
            val freshAccountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val freshKeyStore = VaultUserKeyStore(recordDir, { true }, backend)
            val lockManager = mockk<VaultLockManagerImpl>(relaxed = true) {
                every { vaultUnlockDataStateFlow } returns MutableStateFlow(emptyList())
                every { isActiveUserUnlockingFlow } returns MutableStateFlow(false)
            }
            val firstTime = mockk<FirstTimeActionManager>(relaxed = true) {
                every { firstTimeStateFlow } returns MutableStateFlow(FirstTimeState())
                every { currentOrDefaultUserFirstTimeState } returns FirstTimeState()
            }
            val manager = UserStateManagerImpl(
                authDiskSource = authDisk,
                firstTimeActionManager = firstTime,
                vaultLockManager = lockManager,
                policyManager = mockk<PolicyManager>(relaxed = true),
                dispatcherManager = dispatchers,
                vaultKeyringAccountStore = freshAccountStore,
                vaultUserKeyStore = freshKeyStore,
            )
            return Triple(manager, freshAccountStore, freshKeyStore)
        }

        // Crash Step 2: after kind record written, before provenance / tokens / userState.
        run {
            val dir = Files.createTempDirectory("crash-step2").toFile()
            try {
                val prefs = InMemoryPrefs()
                val authDisk = FakeAuthDiskSource()
                val backend = FakeKeyStoreBackend()
                VaultKeyringAccountStore(prefs, "org.kysecurity.vault").registerOrVerifyAccount(metadata)

                val (_, freshStore, _) = restartApp(prefs, authDisk, dir, backend)
                assertFalse(freshStore.isKeyringAccount(testUserUuid))
                assertFalse(authDisk.hasKeyringAccountProvenance(testUserUuid))
            } finally {
                dir.deleteRecursively()
            }
        }

        // Crash Step 3: after kind + provenance written, before tokens / userState.
        run {
            val dir = Files.createTempDirectory("crash-step3").toFile()
            try {
                val prefs = InMemoryPrefs()
                val authDisk = FakeAuthDiskSource()
                val backend = FakeKeyStoreBackend()
                VaultKeyringAccountStore(prefs, "org.kysecurity.vault").registerOrVerifyAccount(metadata)
                authDisk.storeKeyringAccountProvenance(testUserUuid, true)

                val (_, freshStore, _) = restartApp(prefs, authDisk, dir, backend)
                assertFalse(freshStore.isKeyringAccount(testUserUuid))
                assertFalse(authDisk.hasKeyringAccountProvenance(testUserUuid))
            } finally {
                dir.deleteRecursively()
            }
        }

        // Crash Step 4: after kind + provenance + tokens + cryptoState written, before userState.
        run {
            val dir = Files.createTempDirectory("crash-step4").toFile()
            try {
                val prefs = InMemoryPrefs()
                val authDisk = FakeAuthDiskSource()
                val backend = FakeKeyStoreBackend()
                VaultKeyringAccountStore(prefs, "org.kysecurity.vault").registerOrVerifyAccount(metadata)
                authDisk.storeKeyringAccountProvenance(testUserUuid, true)
                authDisk.storeAccountTokens(testUserUuid, AccountTokensJson("orphan-a", "orphan-r"))
                authDisk.storeAccountCryptographicState(
                    testUserUuid,
                    testV2State("2.orphan-priv"),
                )

                val (_, freshStore, _) = restartApp(prefs, authDisk, dir, backend)
                assertFalse(freshStore.isKeyringAccount(testUserUuid))
                assertFalse(authDisk.hasKeyringAccountProvenance(testUserUuid))
                assertNull(authDisk.getAccountTokens(testUserUuid))
                assertNull(authDisk.getAccountCryptographicState(testUserUuid))
            } finally {
                dir.deleteRecursively()
            }
        }

        // Crash Step 3b (anomaly recovery for existing account in userState): keeps provenance closed.
        run {
            val dir = Files.createTempDirectory("crash-step3b").toFile()
            try {
                val prefs = InMemoryPrefs()
                val authDisk = FakeAuthDiskSource().apply {
                    userState = UserStateJson(
                        activeUserId = testUserUuid,
                        accounts = mapOf(
                            testUserUuid to AccountJson(
                                profile = AccountJson.Profile(
                                    userId = testUserUuid,
                                    email = testEmail,
                                    isEmailVerified = true,
                                    isTwoFactorEnabled = false,
                                    name = "Alice",
                                    stamp = null,
                                    organizationId = null,
                                    avatarColorHex = null,
                                    hasPremiumPersonally = false,
                                    hasPremiumFromOrganization = null,
                                    forcePasswordResetReason = null,
                                    kdfType = null,
                                    kdfIterations = null,
                                    kdfMemory = null,
                                    kdfParallelism = null,
                                    userDecryptionOptions = null,
                                    creationDate = null,
                                ),
                                settings = AccountJson.Settings(
                                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                                ),
                            ),
                        ),
                    )
                    storeKeyringAccountProvenance(testUserUuid, true)
                }
                val backend = FakeKeyStoreBackend()
                val (manager, freshStore, _) = restartApp(prefs, authDisk, dir, backend)
                assertTrue(authDisk.hasKeyringAccountProvenance(testUserUuid))
                assertFalse(freshStore.hasValidKindRecord(testUserUuid))
                assertTrue(manager.userStateFlow.value?.activeAccount?.hasKeyringWrap == true)
            } finally {
                dir.deleteRecursively()
            }
        }

        // Crash Step 5 & Step 6: after userState committed and biometric staging .tmp written
        // before atomic rename -> account stays locked keyring, no corrupt cache, next save works.
        run {
            val dir = Files.createTempDirectory("crash-step5-6").toFile()
            try {
                val prefs = InMemoryPrefs()
                val authDisk = FakeAuthDiskSource().apply {
                    userState = UserStateJson(
                        activeUserId = testUserUuid,
                        accounts = mapOf(
                            testUserUuid to AccountJson(
                                profile = AccountJson.Profile(
                                    userId = testUserUuid,
                                    email = testEmail,
                                    isEmailVerified = true,
                                    isTwoFactorEnabled = false,
                                    name = "Alice",
                                    stamp = null,
                                    organizationId = null,
                                    avatarColorHex = null,
                                    hasPremiumPersonally = false,
                                    hasPremiumFromOrganization = null,
                                    forcePasswordResetReason = null,
                                    kdfType = null,
                                    kdfIterations = null,
                                    kdfMemory = null,
                                    kdfParallelism = null,
                                    userDecryptionOptions = null,
                                    creationDate = null,
                                ),
                                settings = AccountJson.Settings(
                                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                                ),
                            ),
                        ),
                    )
                    storeKeyringAccountProvenance(testUserUuid, true)
                    storeAccountTokens(testUserUuid, AccountTokensJson("live-a", "live-r"))
                }
                val backend = FakeKeyStoreBackend()
                val preCrashStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                preCrashStore.registerOrVerifyAccount(metadata)
                val preCrashKeyStore = VaultUserKeyStore(dir, { true }, backend)
                val prepared = preCrashKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
                val staged = preCrashKeyStore.stageSaveOutsideGate(
                    authenticatedCipher = prepared.cipher,
                    userKey = ByteArray(69) { 0x7A },
                    scope = preCrashStore.getRecordScope(testUserUuid)!!,
                )
                assertNotNull(staged)
                assertTrue(staged!!.tmpFile.isFile)

                // Simulate process death before publishStagedSaveInsideGate().
                val (manager, freshStore, freshKeyStore) = restartApp(prefs, authDisk, dir, backend)
                assertTrue(freshStore.hasValidKindRecord(testUserUuid))
                assertTrue(authDisk.hasKeyringAccountProvenance(testUserUuid))
                assertFalse(freshKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
                assertTrue(manager.userStateFlow.value?.activeAccount?.hasKeyringWrap == true)
                assertFalse(manager.userStateFlow.value?.activeAccount?.isBiometricsEnabled == true)
                // Subsequent biometric enrollment succeeds cleanly on restart.
                val nextPrep = freshKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
                assertTrue(
                    freshKeyStore.commitSave(
                        nextPrep.cipher,
                        ByteArray(69) { 0x7A },
                        freshStore.getRecordScope(testUserUuid)!!,
                    ),
                )
                assertTrue(freshKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
            } finally {
                dir.deleteRecursively()
            }
        }
    }

    @Test
    @Suppress("MaxLineLength")
    fun `malformed account keys response stores nothing and a retry unlocks cleanly`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x5A + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = null

            val apiClient = VaultKeyringApiClient()
            // 1. Direct client checks: wrong field types and HTML 200 both return null instead of throwing.
            accountKeysRawOverride = 200 to """{"accountKeys":"not-an-object"}"""
            assertNull(apiClient.fetchAccountCryptographicState(origin, "tok"))
            accountKeysRawOverride = 200 to "<html><body>captive portal</body></html>"
            assertNull(apiClient.fetchAccountCryptographicState(origin, "tok"))

            // 2. End-to-end: a malformed answer stores nothing, and retrying unlocks cleanly.
            val h = createHarness()
            accountKeysRawOverride = 200 to """{"accountKeys":[]}"""
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            val err = withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.Error
                } as VaultKeyringSignInCoordinator.SignInState.Error
            }
            assertEquals(VaultKeyringErrorCode.DECRYPT_FAILED, err.code)
            assertEquals(
                VaultKeyringSignInCoordinator.userFacingMessageFor(VaultKeyringErrorCode.DECRYPT_FAILED),
                err.message,
            )
            assertNothingStored(h)

            // Retry once the server returns valid keys -> unlocks and offers the cache cleanly.
            accountKeysRawOverride = null
            winnerPrivateKey = "2.recovered-profile-private-key"
            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                }
            }
            assertArrayEquals(expectedKey, h.unlockedKeyBytes)
            assertEquals(
                testV2State("2.recovered-profile-private-key"),
                h.authDiskSource.getAccountCryptographicState(testUserUuid),
            )
            h.coordinator.skipBiometricCacheSave(shownOffer(h))
        }

    @Test
    @Suppress("MaxLineLength")
    fun `revocation on unrelated background account does not cancel active Krotri sign-in for another account`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x6B + it).toByte() }
            serverUserKey = expectedKey.clone()
            val backgroundAccountId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
            val enteredToken = java.util.concurrent.CountDownLatch(1)
            val releaseToken = java.util.concurrent.CountDownLatch(1)
            tokenExchangeHook = {
                enteredToken.countDown()
                releaseToken.await(5, java.util.concurrent.TimeUnit.SECONDS)
            }
            val h = createHarness()
            h.accountStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = backgroundAccountId,
                    issuer = issuerOrigin,
                    orgId = testOrgId,
                    kyUserId = "other-ky-user",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            h.authDiskSource.storeKeyringAccountProvenance(backgroundAccountId, true)

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                    .await(),
            )
            assertTrue(enteredToken.await(5, java.util.concurrent.TimeUnit.SECONDS))

            // Tier 1 & Tier 2 revocation on unrelated background account must not cancel this sign-in.
            h.flowManager.wipeForTier2(backgroundAccountId)
            assertTrue(h.flowManager.wipeForTier1(backgroundAccountId))
            releaseToken.countDown()

            val offer = withTimeout(5_000L) {
                h.coordinator.stateFlow.first {
                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
            }
            assertEquals(testUserUuid, offer.userId)
            assertArrayEquals(expectedKey, h.unlockedKeyBytes)
            assertTrue(h.accountStore.hasValidKindRecord(testUserUuid))
            assertFalse(h.accountStore.isKeyringAccount(backgroundAccountId))
            assertTrue(h.coordinator.commitBiometricCacheSave(offer))
            assertTrue(h.userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
        }

    private data class Harness(
        val coordinator: VaultKeyringSignInCoordinator,
        val flowManager: VaultKeyringFlowManager,
        val lifecycleGate: VaultKeyringLifecycleGate,
        val accountStore: VaultKeyringAccountStore,
        val userKeyStore: VaultUserKeyStore,
        val authDiskSource: FakeAuthDiskSource,
        val environmentRepository: FakeEnvironmentRepository,
        val vaultRepository: VaultRepository,
        val authSdkSource: AuthSdkSource,
        val vaultSdkSource: VaultSdkSource,
        val vaultEvents: MutableSharedFlow<VaultStateEvent>,
        var unlockedKeyBytes: ByteArray? = null,
    )

    @Test
    fun `signing in again ends a pause and replaces a cached key the Keystore cannot use`() =
        runBlocking {
            serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
            val basePrefs = InMemoryPrefs()
            var isCommitFailing = false
            val prefs = object : android.content.SharedPreferences by basePrefs {
                override fun edit(): android.content.SharedPreferences.Editor =
                    if (isCommitFailing) {
                        mockk(relaxed = true) { every { commit() } returns false }
                    } else {
                        basePrefs.edit()
                    }
            }
            val backend = FakeKeyStoreBackend()
            val h = createHarness(prefs = prefs, keyStoreBackend = backend)
            assertTrue(h.coordinator.commitBiometricCacheSave(signInToCacheOffer(h)))

            h.accountStore.recordRefusal(testUserUuid)
            h.accountStore.recordSignOut(testUserUuid)
            isCommitFailing = true
            assertFalse(h.accountStore.clearAccount(testUserUuid))
            isCommitFailing = false
            assertTrue(h.accountStore.isWipePending(testUserUuid))
            backend.isDecryptFailing = true

            val offer = signInToCacheOffer(h)

            assertNull(h.accountStore.accessPause(testUserUuid))
            assertFalse(h.accountStore.isWipePending(testUserUuid))
            assertTrue(h.accountStore.pendingSignOuts().isEmpty())
            assertTrue(h.accountStore.hasValidKindRecord(testUserUuid))
            assertTrue(h.coordinator.commitBiometricCacheSave(offer))
            backend.isDecryptFailing = false
            assertTrue(
                h.userKeyStore.prepareUnlock(testUserUuid, issuerOrigin)
                    is VaultUserKeyStore.PrepareResult.Ready,
            )
        }

    @Test
    fun `sign-in whose last write fails is rolled back and keeps the pause`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val prefs = RestartablePreferences()
        val h = createHarness(prefs = prefs)
        signInToCacheOffer(h)
        val earlierTokens = AccountTokensJson(accessToken = "earlier", refreshToken = "earlier")
        h.authDiskSource.storeAccountTokens(testUserUuid, earlierTokens)
        h.accountStore.recordRefusal(testUserUuid)
        prefs.isDiskFull = true

        assertTrue(
            h.coordinator.startSignIn(allowLoopbackHttp = true)
                is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl,
        )
        h.flowManager
            .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
            .await()
        val state = withTimeout(5_000L) {
            h.coordinator.stateFlow.first { it is VaultKeyringSignInCoordinator.SignInState.Error }
        } as VaultKeyringSignInCoordinator.SignInState.Error

        assertEquals(VaultKeyringErrorCode.UNAVAILABLE, state.code)
        h.authDiskSource.assertAccountTokens(testUserUuid, earlierTokens)
        assertEquals(
            VaultKeyringAccountStore.AccessPause.REFUSED,
            h.accountStore.accessPause(testUserUuid),
        )
        assertTrue(h.accountStore.hasValidKindRecord(testUserUuid))
    }

    @Test
    fun `not now is remembered for the account until it logs out`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val h = createHarness()
        signInAndDeclineOffer(h)

        assertEquals(
            VaultKeyringSignInCoordinator.SignInState.Idle,
            h.coordinator.stateFlow.value,
        )
        assertFalse(h.userKeyStore.hasCachedRecord())
        assertTrue(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
        assertFalse(h.accountStore.isDeviceUnlockDeclined(OTHER_ACCOUNT_ID))

        // The next sign-in opens the vault without an offer and keeps the answer.
        h.coordinator.startSignIn(allowLoopbackHttp = true)
        h.flowManager
            .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
            .await()
        val end = withTimeout(5_000L) {
            h.coordinator.stateFlow.first {
                it !is VaultKeyringSignInCoordinator.SignInState.InProgress
            }
        }
        assertEquals(VaultKeyringSignInCoordinator.SignInState.Idle, end)
        coVerify(exactly = 2) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        assertTrue(h.accountStore.isDeviceUnlockDeclined(testUserUuid))

        assertTrue(h.accountStore.recordSignOut(testUserUuid))
        assertTrue(h.accountStore.clearAccount(testUserUuid))
        h.accountStore.finishSignOut(testUserUuid)
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))

        // An answer that arrives after the log out isn't kept for the next sign-in.
        h.coordinator.disableDeviceUnlock(testUserUuid)
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
    }

    @Test
    fun `not now counts only for the sign-in it was given in`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val backend = FakeKeyStoreBackend()
        val h = createHarness(keyStoreBackend = backend)
        val earlier = signInToCacheOffer(h)
        val current = signInToCacheOffer(h)

        // An answer to the earlier offer leaves the current one alone.
        h.coordinator.declineBiometricCacheSave(earlier)
        assertEquals(current, h.coordinator.stateFlow.value)

        // The account is logged out while its offer is answered.
        h.lifecycleGate.requestAccountInvalidation(testUserUuid)
        h.coordinator.declineBiometricCacheSave(current)
        assertEquals(
            VaultKeyringSignInCoordinator.SignInState.Idle,
            h.coordinator.stateFlow.value,
        )
        awaitTrue { !backend.hasKey(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS) }
        assertTrue(h.accountStore.hasValidKindRecord(testUserUuid))
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
    }

    @Test
    fun `an answer to an earlier offer leaves the current one alone`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val h = createHarness()
        val earlier = signInToCacheOffer(h)
        val current = signInToCacheOffer(h)

        h.coordinator.skipBiometricCacheSave(earlier)
        assertFalse(h.coordinator.commitBiometricCacheSave(earlier))

        assertEquals(current, h.coordinator.stateFlow.value)
        assertTrue(h.coordinator.commitBiometricCacheSave(current))
        assertTrue(h.userKeyStore.hasCachedKeyFor(testUserUuid, issuerOrigin))
    }

    @Test
    fun `not now is not stored over a newer choice`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val io = HoldableDispatcher()
        val h = createHarness(ioDispatcher = io)
        every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns true

        // Asked again by a new sign-in before the answer was stored.
        val first = signInToCacheOffer(h)
        io.isHolding = true
        h.coordinator.declineBiometricCacheSave(first)
        io.isHolding = false
        val second = signInToCacheOffer(h)
        assertTrue(io.runHeld() > 0)
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
        assertEquals(second, h.coordinator.stateFlow.value)

        // Switched on in Account security before the answer was stored.
        io.isHolding = true
        h.coordinator.declineBiometricCacheSave(second)
        io.isHolding = false
        val prepared = h.coordinator.prepareDeviceUnlock(testUserUuid)
            as DeviceUnlockPreparation.Ready
        assertTrue(h.coordinator.enableDeviceUnlock(prepared))
        assertTrue(io.runHeld() > 0)
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
        assertTrue(h.coordinator.isDeviceUnlockEnabledFlow(testUserUuid).first())
    }

    @Test
    fun `not now stored during a sign-in ends its offer before it is shown`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val fake = FakeKeyStoreBackend()
        lateinit var h: Harness
        val heldKey = slot<KeyringVerifiedUserKey>()
        var isGateFree = false
        var isKeyWiped = false
        val backend = object : VaultUserKeyStore.KeyStoreBackend by fake {
            override fun generateKey(alias: String): SecretKey {
                h.accountStore.setDeviceUnlockDeclined(testUserUuid, isDeclined = true)
                coVerify { h.vaultRepository.unlockVaultWithKeyringKey(capture(heldKey), any()) }
                return fake.generateKey(alias)
            }

            override fun deleteKey(alias: String) {
                if (heldKey.isCaptured) {
                    isKeyWiped = runCatching { heldKey.captured.copyRawKeyBytes() }.isFailure
                    isGateFree = CompletableFuture
                        .runAsync { h.lifecycleGate.withGate {} }
                        .runCatching { get(2, TimeUnit.SECONDS) }
                        .isSuccess
                }
                fake.deleteKey(alias)
            }
        }
        h = createHarness(keyStoreBackend = backend)

        h.coordinator.startSignIn(allowLoopbackHttp = true)
        assertTrue(
            h.flowManager
                .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                .await(),
        )
        h.coordinator.awaitNextExchangeForTest()

        assertTrue(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
        assertEquals(
            VaultKeyringSignInCoordinator.SignInState.Idle,
            h.coordinator.stateFlow.value,
        )
        assertFalse(fake.hasKey(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS))
        assertTrue(isKeyWiped)
        assertTrue(isGateFree)
    }

    @Test
    fun `the key of an offer is wiped before its Keystore key is deleted`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val fake = FakeKeyStoreBackend()
        var heldKey: KeyringVerifiedUserKey? = null
        val wasWipedAtDelete = mutableListOf<Boolean>()
        val backend = object : VaultUserKeyStore.KeyStoreBackend by fake {
            override fun deleteKey(alias: String) {
                heldKey?.let { key ->
                    wasWipedAtDelete += runCatching { key.copyRawKeyBytes() }.isFailure
                }
                fake.deleteKey(alias)
            }
        }
        val io = HoldableDispatcher()
        val h = createHarness(keyStoreBackend = backend, ioDispatcher = io)

        // Cancelling only wipes; the Keystore isn't called on this thread.
        signInToCacheOffer(h)
        heldKey = h.coordinator.heldOfferKey()
        io.isHolding = true
        h.coordinator.cancelSignIn()
        assertTrue(wasWipedAtDelete.isEmpty())
        assertTrue(runCatching { heldKey?.copyRawKeyBytes() }.isFailure)
        io.isHolding = false
        assertTrue(io.runHeld() > 0)
        assertEquals(setOf(true), wasWipedAtDelete.toSet())

        // Saving wipes it before the superseded key is deleted.
        heldKey = null
        wasWipedAtDelete.clear()
        val offer = signInToCacheOffer(h)
        heldKey = h.coordinator.heldOfferKey()
        assertTrue(h.coordinator.commitBiometricCacheSave(offer))
        assertEquals(setOf(true), wasWipedAtDelete.toSet())
    }

    /** The key held for the offer on display. */
    private fun VaultKeyringSignInCoordinator.heldOfferKey(): KeyringVerifiedUserKey {
        fun Any.read(name: String): Any =
            javaClass.getDeclaredField(name).apply { isAccessible = true }.get(this)!!
        return read("pendingBiometricSave").read("verifiedKey") as KeyringVerifiedUserKey
    }

    @Test
    fun `the end of an offer leaves a newer save of Account security alone`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val ends = listOf<(Harness, VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave) -> Unit>(
            { h, offer -> assertFalse(h.coordinator.commitBiometricCacheSave(offer)) },
            { h, _ -> h.coordinator.cancelSignIn() },
            { h, _ ->
                h.vaultEvents.tryEmit(VaultStateEvent.Locked(userId = testUserUuid))
                runBlocking {
                    awaitTrue {
                        h.coordinator.stateFlow.value is VaultKeyringSignInCoordinator.SignInState.Idle
                    }
                }
            },
        )
        ends.forEach { endOffer ->
            val h = createHarness()
            every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns true
            val offer = signInToCacheOffer(h)
            val prepared = h.coordinator.prepareDeviceUnlock(testUserUuid)
                as DeviceUnlockPreparation.Ready

            endOffer(h, offer)

            assertTrue(h.coordinator.enableDeviceUnlock(prepared))
            assertTrue(
                h.userKeyStore.prepareUnlock(testUserUuid, issuerOrigin)
                    is VaultUserKeyStore.PrepareResult.Ready,
            )
            h.userKeyStore.wipe()
        }
    }

    @Test
    fun `an offer ends when another account is opened`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val h = createHarness()
        val offer = signInToCacheOffer(h)

        openOtherAccount(h)

        withTimeout(5_000L) {
            h.coordinator.stateFlow.first {
                it is VaultKeyringSignInCoordinator.SignInState.Idle
            }
        }
        assertFalse(h.coordinator.commitBiometricCacheSave(offer))
        assertFalse(h.userKeyStore.hasCachedRecord())
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
    }

    @Test
    fun `an error belongs to the account it was reported for`() {
        fun error(accountId: String?) = VaultKeyringSignInCoordinator.SignInState.Error(
            code = VaultKeyringErrorCode.UNAVAILABLE,
            message = "message",
            accountId = accountId,
        )
        assertTrue(error(testUserUuid).isFor(testUserUuid.uppercase()))
        assertFalse(error(testUserUuid).isFor(OTHER_ACCOUNT_ID))
        assertTrue(error(accountId = null).isFor(OTHER_ACCOUNT_ID))
        assertTrue(error(testUserUuid).isFor(activeUserId = null))
    }

    @Test
    fun `a failed sign-in reports the account that was open`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val h = createHarness()
        signInAndDeclineOffer(h)
        coEvery {
            h.vaultRepository.unlockVaultWithKeyringKey(any(), any())
        } returns VaultUnlockResult.GenericError(error = null)

        h.coordinator.startSignIn(allowLoopbackHttp = true)
        h.flowManager
            .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
            .await()
        val error = withTimeout(5_000L) {
            h.coordinator.stateFlow.first { it is VaultKeyringSignInCoordinator.SignInState.Error }
        } as VaultKeyringSignInCoordinator.SignInState.Error
        assertEquals(testUserUuid, error.accountId)
        assertFalse(error.isFor(OTHER_ACCOUNT_ID))
    }

    @Test
    fun `device unlock can be switched on and off for the open account`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val backend = FakeKeyStoreBackend()
        val h = createHarness(keyStoreBackend = backend)
        signInAndDeclineOffer(h)
        every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns true
        val isEnabled = h.coordinator.isDeviceUnlockEnabledFlow(testUserUuid)
        assertFalse(isEnabled.first())

        val prepared = h.coordinator.prepareDeviceUnlock(testUserUuid) as DeviceUnlockPreparation.Ready
        assertFalse(isEnabled.first())
        assertTrue(h.coordinator.enableDeviceUnlock(prepared))

        assertTrue(isEnabled.first())
        assertFalse(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
        assertFalse(h.coordinator.isDeviceUnlockEnabledFlow(OTHER_ACCOUNT_ID).first())
        val unlock = h.userKeyStore.prepareUnlock(testUserUuid, issuerOrigin)
            as VaultUserKeyStore.PrepareResult.Ready
        val decrypted = h.userKeyStore.finishUnlock(
            authenticatedCipher = unlock.cipher,
            scope = requireNotNull(h.accountStore.getRecordScope(testUserUuid)),
        ) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(ByteArray(69) { 0x01 }, decrypted.userKey)

        // Another account's switch leaves this one alone.
        assertTrue(h.coordinator.disableDeviceUnlock(OTHER_ACCOUNT_ID))
        assertTrue(isEnabled.first())

        assertTrue(h.coordinator.disableDeviceUnlock(testUserUuid))
        assertFalse(isEnabled.first())
        assertFalse(h.userKeyStore.hasCachedRecord())
        assertFalse(backend.hasKey(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS))
        assertFalse(backend.hasKey(VaultUserKeyStore.ALT_KEYSTORE_ALIAS))
        assertTrue(h.accountStore.isDeviceUnlockDeclined(testUserUuid))
    }

    @Test
    fun `a cancelled prompt stores no key and keeps the earlier one`() = runBlocking {
        serverUserKey = ByteArray(69) { (0x20 + it).toByte() }
        val backend = FakeKeyStoreBackend()
        val h = createHarness(keyStoreBackend = backend)
        val offer = signInToCacheOffer(h)
        assertTrue(h.coordinator.commitBiometricCacheSave(offer))
        every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns true

        val prepared = h.coordinator.prepareDeviceUnlock(testUserUuid)
            as DeviceUnlockPreparation.Ready
        assertTrue(backend.hasKey(VaultUserKeyStore.ALT_KEYSTORE_ALIAS))
        h.coordinator.cancelDeviceUnlock(prepared)
        awaitTrue { !backend.hasKey(VaultUserKeyStore.ALT_KEYSTORE_ALIAS) }

        assertTrue(
            h.userKeyStore.prepareUnlock(testUserUuid, issuerOrigin)
                is VaultUserKeyStore.PrepareResult.Ready,
        )
    }

    @Test
    fun `device unlock stores nothing once the account was locked, left or signed out`() =
        runBlocking {
            serverUserKey = ByteArray(69) { (0x20 + it).toByte() }

            suspend fun runPromptRace(duringPrompt: (Harness) -> Unit) {
                val backend = FakeKeyStoreBackend()
                val h = createHarness(keyStoreBackend = backend)
                signInAndDeclineOffer(h)
                every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns true
                val prepared = h.coordinator.prepareDeviceUnlock(testUserUuid)
                    as DeviceUnlockPreparation.Ready

                duringPrompt(h)

                assertFalse(h.coordinator.enableDeviceUnlock(prepared))
                assertFalse(h.userKeyStore.hasCachedRecord())
                assertFalse(backend.hasKey(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS))
                assertFalse(backend.hasKey(VaultUserKeyStore.ALT_KEYSTORE_ALIAS))
            }

            // Locked now.
            runPromptRace { h ->
                every { h.vaultRepository.isVaultUnlocked(testUserUuid) } returns false
            }
            // Locked and opened again: the prompt belongs to the earlier unlock.
            runPromptRace { h ->
                h.lifecycleGate.withGate {
                    h.lifecycleGate.bumpVaultLockedInsideGate(testUserUuid)
                }
            }
            // Another account is open.
            runPromptRace(::openOtherAccount)
            // Signed out.
            runPromptRace { h -> h.authDiskSource.storeAccountTokens(testUserUuid, null) }
        }

    private fun openOtherAccount(h: Harness) {
        val userState = requireNotNull(h.authDiskSource.userState)
        val account = userState.accounts.getValue(testUserUuid)
        h.authDiskSource.userState = UserStateJson(
            activeUserId = OTHER_ACCOUNT_ID,
            accounts = userState.accounts + (
                OTHER_ACCOUNT_ID to account.copy(
                    profile = account.profile.copy(userId = OTHER_ACCOUNT_ID),
                )
                ),
        )
    }

    private fun shownOffer(h: Harness) =
        h.coordinator.stateFlow.value
            as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave

    private suspend fun signInAndDeclineOffer(h: Harness) {
        h.coordinator.declineBiometricCacheSave(signInToCacheOffer(h))
        awaitTrue { h.accountStore.isDeviceUnlockDeclined(testUserUuid) }
    }

    private suspend fun awaitTrue(condition: () -> Boolean) = withTimeout(5_000L) {
        while (!condition()) delay(5L)
    }

    private suspend fun signInToCacheOffer(
        h: Harness,
    ): VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave {
        val startResult = h.coordinator.startSignIn(allowLoopbackHttp = true)
        assertTrue(startResult is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl)
        assertTrue(
            h.flowManager
                .deliverCallback(buildCallbackUriWithHandoff(), allowLoopbackHttp = true)
                .await(),
        )
        return withTimeout(5_000L) {
            h.coordinator.stateFlow.first {
                it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
            } as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
        }
    }

    private fun createHarness(
        generatedSdkUserKeyB64: String = Base64.getEncoder().encodeToString(ByteArray(69) { 0x01 }),
        prefs: android.content.SharedPreferences = InMemoryPrefs(),
        keyStoreBackend: VaultUserKeyStore.KeyStoreBackend = FakeKeyStoreBackend(),
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ): Harness {
        val accountStore = VaultKeyringAccountStore(
            prefs = prefs,
            packageName = "org.kysecurity.vault",
        )
        val userKeyStore = VaultUserKeyStore(
            recordDir = tempDir,
            isDeviceSecure = { true },
            keyStoreBackend = keyStoreBackend,
        )
        val authDiskSource = FakeAuthDiskSource()
        val environmentRepository = FakeEnvironmentRepository()
        val settingsRepository = mockk<SettingsRepository>(relaxed = true)
        val userStateManager = mockk<UserStateManager>(relaxed = true)
        val authSdkSource = mockk<AuthSdkSource> {
            coEvery { makeAccountKeys() } returns MakeAccountKeysResponse(
                userKey = generatedSdkUserKeyB64,
                userKeyId = "sdk-key-id",
                accountCryptographicState = testV2State("2.sdk-generated-private-key"),
                accountKeys = testAccountKeysJson("2.sdk-generated-private-key"),
            ).asSuccess()
        }
        val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true) {
            coEvery { initializeCrypto(any(), any()) } returns
                InitializeCryptoResult.Success.asSuccess()
            coEvery { getUserEncryptionKey(any()) } returns generatedSdkUserKeyB64.asSuccess()
            every { clearCrypto(any()) } just runs
        }
        val vaultEvents = MutableSharedFlow<VaultStateEvent>(extraBufferCapacity = 4)
        lateinit var harness: Harness
        val vaultRepository = mockk<VaultRepository>(relaxed = true) {
            every { vaultStateEventFlow } returns vaultEvents
            coEvery { unlockVaultWithKeyringKey(any(), any()) } coAnswers {
                val key = firstArg<KeyringVerifiedUserKey>()
                harness.unlockedKeyBytes = key.copyRawKeyBytes()
                VaultUnlockResult.Success
            }
            coEvery { syncIfNecessary() } just runs
        }
        val apiClient = VaultKeyringApiClient()
        val lifecycleGate = VaultKeyringLifecycleGate()
        val flowManager = VaultKeyringFlowManager(
            apiClient = apiClient,
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            elapsedRealtimeMs = { clockMs.get() },
            isHostedBrand = true,
            hostedVaultOrigin = origin,
            hostedVaultHost = "127.0.0.1",
            hostedIssuerOrigin = issuerOrigin,
            authDiskSource = authDiskSource,
            lifecycleGate = lifecycleGate,
        )
        val dispatchers = object : DispatcherManager {
            override val main: MainCoroutineDispatcher = Dispatchers.Main
            override val default: CoroutineDispatcher = Dispatchers.IO
            override val io: CoroutineDispatcher = ioDispatcher
            override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
        }
        val coordinator = VaultKeyringSignInCoordinator(
            flowManager = flowManager,
            apiClient = apiClient,
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            authDiskSource = authDiskSource,
            authSdkSource = authSdkSource,
            vaultSdkSource = vaultSdkSource,
            environmentRepository = environmentRepository,
            settingsRepository = settingsRepository,
            userStateManager = userStateManager,
            vaultRepository = vaultRepository,
            dispatcherManager = dispatchers,
            clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
            hostedVaultOrigin = origin,
            deviceNameProvider = { "Pixel-Test" },
            lifecycleGate = lifecycleGate,
        )
        harness = Harness(
            coordinator = coordinator,
            flowManager = flowManager,
            lifecycleGate = lifecycleGate,
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            authDiskSource = authDiskSource,
            environmentRepository = environmentRepository,
            vaultRepository = vaultRepository,
            authSdkSource = authSdkSource,
            vaultSdkSource = vaultSdkSource,
            vaultEvents = vaultEvents,
        )
        return harness
    }

    private fun buildCallbackUriWithHandoff(): String {
        val redirectUri = "$origin${VaultKeyringProtocol.CALLBACK_PATH}"
        val binding = VaultKeyringBinding(
            handoffExpected = true,
            issuer = issuerOrigin,
            orgId = testOrgId,
            userId = testKyUserId,
            clientId = "kyvault",
            redirectUri = redirectUri,
            code = lastIdpCode,
            nonce = "nonce-1",
            keyringPk = lastKeyringPk,
            delivered = true,
            allowance = true,
        )
        val keyringVersion = "44444444-4444-4444-8444-444444444444"
        val (info, aad) = VaultCanonicalTranscript.handoffTranscript(
            binding = binding,
            keyVersion = 1,
            keyringVersion = keyringVersion,
        )
        val pkBytes = VaultKeyringProtocol.decodeStrictBase64UrlNoPad(lastKeyringPk)!!
        val khPacket = VaultXWing.seal(
            publicKey = VaultXWing.PublicKey(pkBytes),
            info = info,
            aad = aad,
            plaintext = serverSubkey,
        )
        val khB64 = VaultKeyringProtocol.encodeBase64UrlNoPad(khPacket)
        return "$origin${VaultKeyringProtocol.CALLBACK_PATH}" +
            "?code=$lastIdpCode&state=$lastState" +
            "#kh=$khB64&kh_pk=${VaultKeyringProtocol.XWING_MARKER}&kh_kv=1&kh_rv=$keyringVersion"
    }

    private fun buildTestJwt(sub: String, email: String): String {
        val header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"none","typ":"JWT"}""".toByteArray(StandardCharsets.UTF_8))
        val payloadJson = """{"sub":"$sub","email":"$email","email_verified":true,""" +
            """"name":"Alice","premium":false,"exp":2000000000}"""
        val payload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(payloadJson.toByteArray(StandardCharsets.UTF_8))
        return "$header.$payload.sig"
    }

    private fun sendJson(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun extractJsonString(json: String, key: String): String =
        Regex(""""$key"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.get(1) ?: ""

    @Test
    @Suppress("LongMethod", "MaxLineLength")
    fun `start for B while A is active survives A lock and A logout in background before callback and interrupts with message on real switch`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x51 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"
            val accountAId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            val accountCId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

            fun buildAccount(id: String, email: String) = AccountJson(
                profile = AccountJson.Profile(
                    userId = id,
                    email = email,
                    isEmailVerified = true,
                    isTwoFactorEnabled = null,
                    name = email,
                    stamp = null,
                    organizationId = null,
                    avatarColorHex = null,
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    forcePasswordResetReason = null,
                    kdfType = null,
                    kdfIterations = null,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    creationDate = null,
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson(base = origin),
                ),
            )

            suspend fun runBackgroundEventBeforeCallback(
                scenario: String,
                includeAccountC: Boolean = false,
                performBackgroundEvent: (
                    lifecycleGate: VaultKeyringLifecycleGate,
                    authDiskSource: FakeAuthDiskSource,
                ) -> Unit,
                expectSuccessForB: Boolean,
            ) {
                val h = createHarness()
                val initialAccounts = buildMap {
                    put(accountAId, buildAccount(accountAId, "account-a@krotri.app"))
                    if (includeAccountC) {
                        put(accountCId, buildAccount(accountCId, "account-c@krotri.app"))
                    }
                }
                h.authDiskSource.userState = UserStateJson(
                    activeUserId = accountAId,
                    accounts = initialAccounts,
                )
                h.authDiskSource.storeAccountTokens(
                    userId = accountAId,
                    accountTokens = AccountTokensJson("a-access", "a-refresh", 1_800_000_000L),
                )

                val startResult = h.coordinator.startSignIn(allowLoopbackHttp = true)
                assertTrue(
                    startResult is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl,
                    "$scenario: startSignIn should succeed",
                )

                // App is now in the background while the Custom Tab is open for B.
                performBackgroundEvent(h.lifecycleGate, h.authDiskSource)

                assertTrue(
                    h.flowManager.deliverCallback(
                        buildCallbackUriWithHandoff(),
                        allowLoopbackHttp = true,
                    ).await(),
                    "$scenario: callback should be delivered",
                )
                h.coordinator.awaitNextExchangeForTest()

                if (expectSuccessForB) {
                    assertEquals(
                        testUserUuid,
                        h.authDiskSource.userState?.activeUserId,
                        "$scenario: B should become active after callback",
                    )
                    assertNotNull(
                        h.authDiskSource.getAccountTokens(testUserUuid),
                        "$scenario: B should have tokens persisted",
                    )
                    assertTrue(
                        h.accountStore.hasValidKindRecord(testUserUuid),
                        "$scenario: B should have keyring metadata persisted",
                    )
                    assertTrue(
                        h.coordinator.stateFlow.value is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave,
                        "$scenario: B should unlock and reach OfferBiometricCacheSave, was ${h.coordinator.stateFlow.value}",
                    )
                    coVerify(exactly = 1) {
                        h.vaultRepository.unlockVaultWithKeyringKey(any(), any())
                    }
                } else {
                    assertEquals(
                        accountCId,
                        h.authDiskSource.userState?.activeUserId,
                        "$scenario: C should remain active after explicit switch",
                    )
                    assertNull(
                        h.authDiskSource.getAccountTokens(testUserUuid),
                        "$scenario: B must not persist tokens after explicit switch",
                    )
                    val err = h.coordinator.stateFlow.value
                    assertTrue(
                        err is VaultKeyringSignInCoordinator.SignInState.Error,
                        "$scenario: switch interruption must surface Error message, not silent Idle (was $err)",
                    )
                    coVerify(exactly = 0) {
                        h.vaultRepository.unlockVaultWithKeyringKey(any(), any())
                    }
                }
            }

            // 1. A locks in the background (e.g. Immediately timeout on Custom Tab launch) -> B succeeds!
            runBackgroundEventBeforeCallback(
                scenario = "A locks while browser is open",
                performBackgroundEvent = { gate, _ ->
                    gate.withGate { gate.bumpVaultLockedInsideGate(accountAId) }
                },
                expectSuccessForB = true,
            )

            // 2. A soft-logs out in the background -> B succeeds!
            runBackgroundEventBeforeCallback(
                scenario = "A soft-logs out while browser is open",
                performBackgroundEvent = { gate, authDisk ->
                    gate.requestAccountInvalidation(accountAId)
                    gate.withGate {
                        gate.bumpAccountInvalidatedInsideGate(accountAId)
                        authDisk.storeAccountTokens(accountAId, null)
                    }
                },
                expectSuccessForB = true,
            )

            // 3. A full-logs out in the background (userState becomes null) -> B succeeds!
            runBackgroundEventBeforeCallback(
                scenario = "A full-logs out while browser is open",
                performBackgroundEvent = { gate, authDisk ->
                    gate.requestAccountInvalidation(accountAId)
                    gate.withGate {
                        gate.bumpAccountInvalidatedInsideGate(accountAId)
                        gate.setActiveUserInsideGate(null)
                        authDisk.storeAccountTokens(accountAId, null)
                        authDisk.userState = null
                    }
                },
                expectSuccessForB = true,
            )

            // 4. Real explicit account switch A -> C while browser is open -> B ends WITH a message!
            runBackgroundEventBeforeCallback(
                scenario = "explicit switch A -> C while browser is open",
                includeAccountC = true,
                performBackgroundEvent = { gate, authDisk ->
                    gate.requestAccountSwitch(accountAId, accountCId)
                    gate.withGate {
                        gate.bumpAccountSwitchInsideGate(accountAId, accountCId)
                        authDisk.userState = authDisk.userState?.copy(activeUserId = accountCId)
                    }
                },
                expectSuccessForB = false,
            )
        }

    @Test
    @Suppress("MaxLineLength")
    fun `holding completion check while logout races finishes without deadlock and debug lock-order guard rejects inversion`() =
        runBlocking {
            serverUserKey = ByteArray(69) { 0x63.toByte() }
            val h = createHarness()

            // 1. Direct verification of debug/test Thread.holdsLock guard: requesting gateLock while
            // holding FlowManager.lock MUST fail fast with IllegalStateException.
            var violationThrown = false
            try {
                h.flowManager.runWithFlowLockForTest {
                    h.lifecycleGate.withGate { Unit }
                }
            } catch (e: IllegalStateException) {
                violationThrown = e.message?.contains("Lock-order violation") == true
            }
            assertTrue(
                violationThrown,
                "Expected debug lock-order guard to fail when gateLock is requested while FlowManager.lock is held",
            )

            // 2. Latch deadlock test: hold Thread 1 inside checkCompletionState's FlowManager.lock
            // while Thread 2 runs wipeForTier1 (acquires gateLock first, then waits for FlowManager.lock).
            // Release Thread 1 -> both MUST finish cleanly within 5s without deadlock, and logout wins.
            val enteredCompletionLock = java.util.concurrent.CountDownLatch(1)
            val releaseCompletionLock = java.util.concurrent.CountDownLatch(1)
            val hookedOnce = java.util.concurrent.atomic.AtomicBoolean(false)
            h.flowManager.onInsideCompletionCheckFlowLockForTest = {
                if (hookedOnce.compareAndSet(false, true)) {
                    enteredCompletionLock.countDown()
                    releaseCompletionLock.await(5, java.util.concurrent.TimeUnit.SECONDS)
                }
            }

            h.coordinator.startSignIn(allowLoopbackHttp = true)
            assertTrue(
                h.flowManager.deliverCallback(
                    buildCallbackUriWithHandoff(),
                    allowLoopbackHttp = true,
                ).await(),
            )
            assertTrue(
                enteredCompletionLock.await(5, java.util.concurrent.TimeUnit.SECONDS),
                "Expected completion check to enter FlowManager.lock",
            )

            val logoutStarted = java.util.concurrent.CountDownLatch(1)
            val logoutFinished = java.util.concurrent.CountDownLatch(1)
            val logoutThread = Thread {
                logoutStarted.countDown()
                h.flowManager.wipeForTier1(testUserUuid)
                h.authDiskSource.storeAccountTokens(testUserUuid, null)
                h.authDiskSource.userState = null
                logoutFinished.countDown()
            }.apply { start() }

            assertTrue(logoutStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val waitDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
            while (logoutThread.state != Thread.State.BLOCKED &&
                logoutFinished.count > 0 &&
                System.nanoTime() < waitDeadline
            ) {
                Thread.yield()
            }
            assertEquals(
                Thread.State.BLOCKED,
                logoutThread.state,
                "Expected logout thread to hold gateLock and block waiting for FlowManager.lock",
            )

            releaseCompletionLock.countDown()
            assertTrue(
                logoutFinished.await(5, java.util.concurrent.TimeUnit.SECONDS),
                "Logout thread deadlocked or timed out",
            )
            logoutThread.join(5_000L)
            h.coordinator.awaitNextExchangeForTest()

            assertNull(h.authDiskSource.userState)
            assertNull(h.authDiskSource.getAccountTokens(testUserUuid))
            coVerify(exactly = 0) { h.vaultRepository.unlockVaultWithKeyringKey(any(), any()) }
        }

    @Test
    @Suppress("LongMethod")
    fun `queued logout vault deletion runs after failed or cancelled re-sign-in and skips only after committed sign-in`() =
        runBlocking {
            val expectedKey = ByteArray(69) { (0x51 + it).toByte() }
            serverUserKey = expectedKey.clone()
            serverPrivateKey = "2.web-created-encrypted-private-key"
            val cases = listOf("failed", "cancelled", "succeeded")
            for (mode in cases) {
                val recordDir = Files.createTempDirectory("vault-reg-epoch-$mode-").toFile()
                try {
                    val prefs = InMemoryPrefs()
                    val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val userKeyStore = VaultUserKeyStore(recordDir, { true }, FakeKeyStoreBackend())
                    val lifecycleGate = VaultKeyringLifecycleGate()
                    val authDiskSource = FakeAuthDiskSource()
                    val existingAccount = AccountJson(
                        profile = AccountJson.Profile(
                            userId = testUserUuid,
                            email = "alice@example.com",
                            isEmailVerified = true,
                            isTwoFactorEnabled = false,
                            name = "Alice",
                            stamp = "stamp-old",
                            organizationId = null,
                            avatarColorHex = null,
                            hasPremiumPersonally = false,
                            hasPremiumFromOrganization = null,
                            forcePasswordResetReason = null,
                            kdfType = null,
                            kdfIterations = null,
                            kdfMemory = null,
                            kdfParallelism = null,
                            userDecryptionOptions = null,
                            creationDate = null,
                        ),
                        settings = AccountJson.Settings(
                            environmentUrlData = EnvironmentUrlDataJson(base = origin),
                        ),
                    )
                    authDiskSource.userState = UserStateJson(
                        activeUserId = testUserUuid,
                        accounts = mapOf(testUserUuid to existingAccount),
                    )
                    authDiskSource.storeAccountTokens(
                        userId = testUserUuid,
                        accountTokens = AccountTokensJson("old-access", "old-refresh"),
                    )
                    accountStore.registerOrVerifyAccount(
                        VaultKeyringAccountStore.KeyringAccountMetadata(
                            vaultUserUuid = testUserUuid,
                            issuer = issuerOrigin,
                            orgId = testOrgId,
                            kyUserId = testKyUserId,
                            keyVersion = 1,
                            hasMasterPassword = false,
                        ),
                    )
                    authDiskSource.storeKeyringAccountProvenance(testUserUuid, true)

                    // Simulate vault database + password history on disk for testUserUuid.
                    val vaultDataPresent = java.util.concurrent.atomic.AtomicBoolean(true)
                    val passwordHistoryPresent = java.util.concurrent.atomic.AtomicBoolean(true)
                    val vaultDiskSource = mockk<com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource>(relaxed = true) {
                        coEvery { deleteVaultData(userId = testUserUuid) } coAnswers {
                            vaultDataPresent.set(false)
                        }
                    }
                    val passwordHistoryDiskSource =
                        mockk<com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource>(
                            relaxed = true,
                        ) {
                            coEvery { clearPasswordHistories(userId = testUserUuid) } coAnswers {
                                passwordHistoryPresent.set(false)
                            }
                        }

                    val deletionScheduler = TestCoroutineScheduler()
                    val pausedDeletionDispatcher = StandardTestDispatcher(deletionScheduler)
                    val logoutDispatchers = object : DispatcherManager {
                        override val main: MainCoroutineDispatcher = Dispatchers.Main
                        override val default: CoroutineDispatcher = pausedDeletionDispatcher
                        override val io: CoroutineDispatcher = pausedDeletionDispatcher
                        override val unconfined: CoroutineDispatcher = pausedDeletionDispatcher
                    }
                    val coordinatorRef =
                        java.util.concurrent.atomic.AtomicReference<VaultKeyringSignInCoordinator?>(null)
                    // The sign-in purges first, the queued sign-out after it.
                    val isSignInPurge = java.util.concurrent.atomic.AtomicBoolean(true)
                    val flowManager = VaultKeyringFlowManager(
                        apiClient = VaultKeyringApiClient(),
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        elapsedRealtimeMs = { clockMs.get() },
                        isHostedBrand = true,
                        hostedVaultOrigin = origin,
                        hostedVaultHost = "127.0.0.1",
                        hostedIssuerOrigin = issuerOrigin,
                        authDiskSource = authDiskSource,
                        // Simulate failure or cancellation right inside commitUnlockAtomically:
                        // previously advanceRegistrationEpoch ran before this point and suppressed
                        // the queued logout deletion.
                        purgeLocalVaultData = { userId ->
                            if (isSignInPurge.getAndSet(false)) {
                                if (mode == "cancelled") {
                                    coordinatorRef.get()?.cancelSignIn()
                                }
                                mode != "failed"
                            } else {
                                passwordHistoryDiskSource.clearPasswordHistories(userId)
                                vaultDiskSource.deleteVaultData(userId)
                                true
                            }
                        },
                        lifecycleGate = lifecycleGate,
                    )
                    val logoutManager = com.x8bit.bitwarden.data.auth.manager.UserLogoutManagerImpl(
                        authDiskSource = authDiskSource,
                        generatorDiskSource = mockk(relaxed = true),
                        passwordHistoryDiskSource = passwordHistoryDiskSource,
                        pushDiskSource = mockk(relaxed = true),
                        settingsDiskSource = mockk(relaxed = true),
                        toastManager = mockk(relaxed = true),
                        vaultDiskSource = vaultDiskSource,
                        vaultSdkSource = mockk(relaxed = true),
                        credentialExchangeRegistryManager = mockk(relaxed = true),
                        userNotificationPolicyManager = mockk(relaxed = true),
                        dispatcherManager = logoutDispatchers,
                        vaultKeyringFlowManager = flowManager,
                        vaultKeyringAccountStore = accountStore,
                        vaultUserKeyStore = userKeyStore,
                        lifecycleGate = lifecycleGate,
                    )

                    // 1. Log out X: async deletion coroutine is now queued on pausedDeletionDispatcher.
                    logoutManager.logout(
                        userId = testUserUuid,
                        reason = com.x8bit.bitwarden.data.auth.repository.model.LogoutReason.Click("test"),
                    )
                    assertTrue(vaultDataPresent.get(), "deletion queued, not yet executed ($mode)")
                    assertTrue(passwordHistoryPresent.get(), "history deletion queued ($mode)")

                    // 2. Start a Krotri re-sign-in for the same X while deletion is waiting.
                    val coordinator = VaultKeyringSignInCoordinator(
                        flowManager = flowManager,
                        apiClient = VaultKeyringApiClient(),
                        accountStore = accountStore,
                        userKeyStore = userKeyStore,
                        authDiskSource = authDiskSource,
                        authSdkSource = mockk(relaxed = true),
                        vaultSdkSource = mockk(relaxed = true) {
                            coEvery { initializeCrypto(any(), any()) } returns
                                InitializeCryptoResult.Success.asSuccess()
                        },
                        environmentRepository = FakeEnvironmentRepository(),
                        settingsRepository = mockk(relaxed = true),
                        userStateManager = mockk(relaxed = true),
                        vaultRepository = mockk(relaxed = true) {
                            coEvery { unlockVaultWithKeyringKey(any(), any()) } returns
                                VaultUnlockResult.Success
                            coEvery { syncIfNecessary() } just runs
                        },
                        dispatcherManager = object : DispatcherManager {
                            override val main: MainCoroutineDispatcher = Dispatchers.Main
                            override val default: CoroutineDispatcher = Dispatchers.IO
                            override val io: CoroutineDispatcher = Dispatchers.IO
                            override val unconfined: CoroutineDispatcher = Dispatchers.Unconfined
                        },
                        clock = Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC),
                        hostedVaultOrigin = origin,
                        deviceNameProvider = { "Pixel-Test" },
                        lifecycleGate = lifecycleGate,
                    ).also { coordinatorRef.set(it) }

                    coordinator.startSignIn(allowLoopbackHttp = true)
                    assertTrue(
                        flowManager.deliverCallback(
                            buildCallbackUriWithHandoff(),
                            allowLoopbackHttp = true,
                        ).await(),
                    )
                    when (mode) {
                        "failed" -> {
                            withTimeout(5_000L) {
                                coordinator.stateFlow.first {
                                    it is VaultKeyringSignInCoordinator.SignInState.Error
                                }
                            }
                            // Flush waiting logout deletion -> MUST delete vault data & history!
                            deletionScheduler.advanceUntilIdle()
                            assertFalse(vaultDataPresent.get(), "vault data must be deleted after failed sign-in")
                            assertFalse(passwordHistoryPresent.get(), "password history must be cleared after failed sign-in")
                        }
                        "cancelled" -> {
                            coordinator.awaitNextExchangeForTest()
                            // Flush waiting logout deletion -> MUST delete vault data & history!
                            deletionScheduler.advanceUntilIdle()
                            assertFalse(vaultDataPresent.get(), "vault data must be deleted after cancelled sign-in")
                            assertFalse(passwordHistoryPresent.get(), "password history must be cleared after cancelled sign-in")
                        }
                        "succeeded" -> {
                            withTimeout(5_000L) {
                                coordinator.stateFlow.first {
                                    it is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
                                }
                            }
                            // Re-populate new session's vault data, then flush old queued deletion -> MUST keep new data!
                            vaultDataPresent.set(true)
                            passwordHistoryPresent.set(true)
                            deletionScheduler.advanceUntilIdle()
                            assertTrue(vaultDataPresent.get(), "new session vault data must be kept after committed sign-in")
                            assertTrue(passwordHistoryPresent.get(), "new session password history must be kept after committed sign-in")
                        }
                    }
                } finally {
                    recordDir.deleteRecursively()
                }
            }
        }

    @Test
    fun `deliverCallback rejects callback without acquiring gateLock when pendingFlowSnapshot is missing`() {
        runBlocking {
            val recordDir = Files.createTempDirectory("missing-snapshot-test").toFile()
            try {
                val lifecycleGate = VaultKeyringLifecycleGate()
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = VaultKeyringAccountStore(InMemoryPrefs(), "org.kysecurity.vault"),
                    userKeyStore = VaultUserKeyStore(recordDir, { true }, FakeKeyStoreBackend()),
                    elapsedRealtimeMs = { clockMs.get() },
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuerOrigin,
                    lifecycleGate = lifecycleGate,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                flowManager.clearPendingFlowSnapshotForTest()

                val callbackUri = buildCallbackUriWithHandoff()
                val accepted = flowManager.deliverCallback(
                    rawUri = callbackUri,
                    allowLoopbackHttp = true,
                ).await()
                assertFalse(accepted, "callback with missing flow snapshot must be rejected")
                assertEquals(
                    VaultKeyringFlowManager.FlowEvent.Idle,
                    flowManager.events.value,
                    "rejected flow must not emit Ready",
                )
                assertFalse(
                    flowManager.deliverCallback(
                        rawUri = callbackUri,
                        allowLoopbackHttp = true,
                    ).await(),
                    "rejected flow must be wiped and cleared",
                )
            } finally {
                recordDir.deleteRecursively()
            }
        }
    }

    private fun encodeUrl(raw: String): String =
        URLEncoder.encode(raw, StandardCharsets.UTF_8.name())

    private fun parseForm(raw: String): Map<String, String> = raw
        .split('&')
        .filter { it.isNotBlank() }
        .associate { pair ->
            val idx = pair.indexOf('=')
            val k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8.name())
            val v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8.name())
            k to v
        }

    /** Keeps back what is launched while [isHolding], until [runHeld]. */
    private class HoldableDispatcher : CoroutineDispatcher() {
        private val held = ConcurrentLinkedQueue<Runnable>()

        @Volatile
        var isHolding = false

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            if (isHolding) held.add(block) else Dispatchers.IO.dispatch(context, block)
        }

        fun runHeld(): Int = generateSequence { held.poll() }.onEach { it.run() }.count()
    }

    private class FakeKeyStoreBackend : VaultUserKeyStore.KeyStoreBackend {
        private val keys = mutableMapOf<String, SecretKey>()
        private val rnd = SecureRandom()
        var isDecryptFailing = false
        override fun getKey(alias: String): SecretKey? = keys[alias]
        override fun generateKey(alias: String): SecretKey {
            val raw = ByteArray(32).also { rnd.nextBytes(it) }
            return SecretKeySpec(raw, "AES").also { keys[alias] = it }
        }
        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
        override fun createEncryptCipher(key: SecretKey): Cipher {
            val iv = ByteArray(12).also { rnd.nextBytes(it) }
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        }
        override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher {
            if (isDecryptFailing) throw java.security.ProviderException("unusable")
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        }
    }

    private class InMemoryPrefs : android.content.SharedPreferences {
        private val map = linkedMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? =
            map[key] as? String ?: defValue
        override fun getStringSet(
            key: String?,
            defValues: MutableSet<String>?,
        ): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            map[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun edit(): android.content.SharedPreferences.Editor =
            object : android.content.SharedPreferences.Editor {
                private val staged = linkedMapOf<String, Any?>()
                private val removed = mutableSetOf<String>()
                private var cleared = false
                override fun putString(k: String?, v: String?) = apply {
                    if (k != null) staged[k] = v
                }
                override fun putStringSet(k: String?, v: MutableSet<String>?) = this
                override fun putInt(k: String?, v: Int) = apply { if (k != null) staged[k] = v }
                override fun putLong(k: String?, v: Long) = apply { if (k != null) staged[k] = v }
                override fun putFloat(k: String?, v: Float) = apply {
                    if (k != null) staged[k] = v
                }
                override fun putBoolean(k: String?, v: Boolean) = apply {
                    if (k != null) staged[k] = v
                }
                override fun remove(k: String?) = apply { if (k != null) removed.add(k) }
                override fun clear() = apply { cleared = true }
                override fun commit(): Boolean {
                    if (cleared) map.clear()
                    removed.forEach { map.remove(it) }
                    staged.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
                    return true
                }
                override fun apply() {
                    commit()
                }
            }
        override fun registerOnSharedPreferenceChangeListener(
            listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(
            listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
    }
}
