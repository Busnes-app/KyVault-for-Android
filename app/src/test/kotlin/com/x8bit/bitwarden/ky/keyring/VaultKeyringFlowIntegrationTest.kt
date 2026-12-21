package com.x8bit.bitwarden.ky.keyring

import android.content.SharedPreferences
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.repository.model.VaultUnlockType
import com.x8bit.bitwarden.data.auth.repository.util.toUserState
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.ui.auth.feature.accountsetup.SetupUnlockState
import com.x8bit.bitwarden.ui.platform.feature.settings.accountsecurity.AccountSecurityState
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.network.model.KdfTypeJson
import com.bitwarden.network.model.UserDecryptionOptionsJson
import com.bitwarden.ui.util.asText
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * End-to-end JVM verification of Krotri Vault Android's Wave 3 keyring protocol,
 * X-Wing handoff unwrap, first-open 409 race recovery, export-DoS state guard,
 * cert-pinned browser allow-list, and Spec §7.9 Tests A5, A6, A7, A8.
 */
class VaultKeyringFlowIntegrationTest {

    @TempDir
    lateinit var tempDir: File

    private val testOrgId = "11111111-1111-4111-8111-111111111111"
    private val testKyUserId = "22222222-2222-4222-8222-222222222222"
    private val testVaultUserUuid = "33333333-3333-4333-8333-333333333333"
    private val testKeyringVersion = "44444444-4444-4444-8444-444444444444"

    @Test
    fun `xwing handoff round-trip and canonical transcript`() {
        val creds = VaultKeyringProtocol.generateEphemeralCredentials()
        assertEquals(VaultKeyringProtocol.XWING_PK_B64_LEN, creds.keyringPk.length)

        val binding = VaultKeyringBinding(
            handoffExpected = true,
            issuer = "https://id.krotri.app",
            orgId = testOrgId,
            userId = testKyUserId,
            clientId = "kyvault",
            redirectUri = "https://vault.krotri.app/auth/android/callback",
            code = "idp-code-123",
            nonce = "nonce-abc",
            keyringPk = creds.keyringPk,
            delivered = true,
            allowance = true,
        )
        val (info, aad) = VaultCanonicalTranscript.handoffTranscript(
            binding = binding,
            keyVersion = 1,
            keyringVersion = testKeyringVersion,
        )
        // Canonical JSON never escapes `/` as `\/`
        val aadStr = String(aad, StandardCharsets.UTF_8)
        assertTrue(aadStr.contains("\"https://id.krotri.app\""))
        assertFalse(aadStr.contains("\\/"))

        val subkey = ByteArray(32) { (it + 7).toByte() }
        val pubKey = VaultXWing.parsePublicKey(VaultKeyringProtocol.decodeStrictBase64UrlNoPad(creds.keyringPk)!!)
        val sealed = VaultXWing.seal(pubKey, info, aad, subkey)
        assertEquals(VaultKeyringProtocol.XWING_PACKET_BYTES, sealed.size)

        val fragment = VaultHandoffFragment(
            kh = sealed,
            khPk = VaultKeyringProtocol.XWING_MARKER,
            keyVersion = 1,
            keyringVersion = testKeyringVersion,
        )
        val opened = VaultKeyringProtocol.openHandoffPacket(
            seed = creds.seed,
            binding = binding,
            fragment = fragment,
            expectedIssuer = "https://id.krotri.app",
            expectedClientId = "kyvault",
            expectedRedirectUri = "https://vault.krotri.app/auth/android/callback",
            expectedKeyringPk = creds.keyringPk,
        )
        assertArrayEquals(subkey, opened)
        creds.wipe()
    }

    @Test
    fun `forged wrong-state callback is ignored without wiping live seed`() = runBlocking {
        val capturedStart = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                body,
            )
            capturedStart["state"] = req.state
            capturedStart["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-one-time-code","state":"${capturedStart["state"]}"}""")
        }
        server.start()
        try {
            val prefs = InMemorySharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                expectedClientId = "kyvault",
            )

            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val realState = capturedStart["state"]!!

            val forgedVerdict = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=evil&state=wrong-state",
                allowLoopbackHttp = true,
            ).await()
            assertFalse(forgedVerdict, "Forged wrong-state callback must be ignored")

            val realVerdict = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=real-idp-code&state=$realState",
                allowLoopbackHttp = true,
            ).await()
            assertTrue(realVerdict, "Real callback must succeed after ignored forged callback")
            val event = flowManager.events.value
            assertTrue(event is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange)
            assertEquals("vault-one-time-code", (event as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange).vaultCode)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `Test A6 - first open initializes and 409 race recovers winner envelope`() = runBlocking {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"

        val subkey = ByteArray(32) { (it + 33).toByte() }
        val winnerUserKey = ByteArray(64) { (0xA0 + it).toByte() }
        val winnerEnvelopeB64 = Base64.getEncoder().encodeToString(
            KeyringUserKeyEnvelope.seal(subkey, winnerUserKey, testOrgId, testKyUserId, 1),
        )

        var getCalls = 0
        var initCalls = 0
        val captured = mutableMapOf<String, String>()
        val nonce = "race-nonce-1"
        val idpCode = "idp-race-code-1"

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-race","state":"${captured["state"]}"}""")
        }
        server.createContext("/api/tenancy/keyring/binding") { ex ->
            sendJson(
                ex,
                200,
                """{
                    "handoff_expected": true,
                    "issuer": "$issuer",
                    "org_id": "$testOrgId",
                    "user_id": "$testKyUserId",
                    "client_id": "kyvault",
                    "redirect_uri": "$redirectUri",
                    "code": "$idpCode",
                    "nonce": "$nonce",
                    "keyring_pk": "${captured["keyring_pk"]}",
                    "delivered": true,
                    "allowance": true
                }""",
            )
        }
        server.createContext("/api/tenancy/keyring/initialize") { ex ->
            initCalls++
            sendJson(ex, 409, """{"error":"already set up"}""")
        }
        server.createContext("/api/tenancy/keyring") { ex ->
            getCalls++
            if (getCalls == 1) {
                sendJson(ex, 404, """{"error":"not initialized"}""")
            } else {
                sendJson(
                    ex,
                    200,
                    """{"keyVersion":1,"keyringUserKey":"$winnerEnvelopeB64","hasMasterPassword":false}""",
                )
            }
        }
        server.start()
        try {
            val prefs = InMemorySharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                expectedClientId = "kyvault",
            )

            flowManager.startNativeFlow(allowLoopbackHttp = true)

            val bindingForSeal = VaultKeyringBinding(
                handoffExpected = true,
                issuer = issuer,
                orgId = testOrgId,
                userId = testKyUserId,
                clientId = "kyvault",
                redirectUri = redirectUri,
                code = idpCode,
                nonce = nonce,
                keyringPk = captured["keyring_pk"]!!,
            )
            val (info, aad) = VaultCanonicalTranscript.handoffTranscript(bindingForSeal, 1, testKeyringVersion)
            val pubKey = VaultXWing.parsePublicKey(
                VaultKeyringProtocol.decodeStrictBase64UrlNoPad(captured["keyring_pk"]!!)!!,
            )
            val khB64 = VaultKeyringProtocol.encodeBase64UrlNoPad(VaultXWing.seal(pubKey, info, aad, subkey))

            val accepted = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                    "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                allowLoopbackHttp = true,
            ).await()
            assertTrue(accepted)

            val readyEvent = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
            val outcome = flowManager.completeKeyringUnlock(
                accessToken = testJwt(testVaultUserUuid),
                vaultUserUuid = testVaultUserUuid,
                expectedFlowEpoch = readyEvent.flowEpoch,
                generateFirstOpenKeys = {
                    VaultKeyringFlowManager.GeneratedAccountKeys(
                        userKey = ByteArray(64) { 0x55 },
                        publicKey = "rsa-pub",
                        encryptedPrivateKey = "rsa-priv",
                    )
                },
            )

            assertTrue(outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked)
            val unlocked = outcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked
            assertEquals(1, initCalls)
            assertEquals(2, getCalls)
            assertFalse(unlocked.wasFirstOpenInitialized)
            assertArrayEquals(winnerUserKey, unlocked.userKey)
            assertTrue(accountStore.hasKeyringWrap(testVaultUserUuid))
            val storedValues = prefs.all.values.map { it.toString() }.joinToString("\n")
            assertFalse(storedValues.contains(winnerEnvelopeB64))
            unlocked.userKey.fill(0)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `Test A7 - keyring-wrapped account hides App PIN, skips Set Master Password, and allows unlock`() {
        val setupState = SetupUnlockState(
            userId = testVaultUserUuid,
            isUnlockWithPasswordEnabled = false,
            isUnlockWithPinEnabled = false,
            isUnlockWithBiometricsEnabled = false,
            dialogState = null,
            isInitialSetup = false,
            isUpdatedOnboardingFlowEnabled = false,
            hasKeyringWrap = true,
        )
        assertFalse(setupState.shouldShowUnlockWithPin, "App PIN must be hidden for keyring-wrapped account")

        val securityState = AccountSecurityState(
            dialog = null,
            fingerprintPhrase = "".asText(),
            isAuthenticatorSyncChecked = false,
            isUnlockWithBiometricsEnabled = false,
            isUnlockWithPasswordEnabled = false,
            isUnlockWithPinEnabled = false,
            isManageDevicesEnabled = false,
            shouldShowEnableAuthenticatorSync = false,
            userId = testVaultUserUuid,
            vaultTimeout = VaultTimeout.FifteenMinutes,
            vaultTimeoutAction = VaultTimeoutAction.LOCK,
            vaultTimeoutPolicy = null,
            shouldShowUnlockActionCard = false,
            removeUnlockWithPinPolicyEnabled = true,
            hasKeyringWrap = true,
        )
        assertTrue(securityState.hasUnlockMechanism)

        val userStateJson = UserStateJson(
            activeUserId = testVaultUserUuid,
            accounts = mapOf(
                testVaultUserUuid to AccountJson(
                    profile = AccountJson.Profile(
                        userId = testVaultUserUuid,
                        email = "member@krotri.example",
                        isEmailVerified = true,
                        name = "Member",
                        hasPremiumPersonally = true,
                        hasPremiumFromOrganization = false,
                        stamp = "stamp",
                        organizationId = testOrgId,
                        avatarColorHex = null,
                        forcePasswordResetReason = null,
                        kdfType = KdfTypeJson.PBKDF2_SHA256,
                        kdfIterations = 600_000,
                        kdfMemory = null,
                        kdfParallelism = null,
                        userDecryptionOptions = UserDecryptionOptionsJson(
                            hasMasterPassword = false,
                            trustedDeviceUserDecryptionOptions = null,
                            keyConnectorUserDecryptionOptions = null,
                            masterPasswordUnlock = null,
                        ),
                        isTwoFactorEnabled = false,
                        creationDate = null,
                    ),
                    tokens = null,
                    settings = AccountJson.Settings(
                        environmentUrlData = EnvironmentUrlDataJson.DEFAULT_US,
                    ),
                ),
            ),
        )
        val userState = userStateJson.toUserState(
            vaultState = emptyList(),
            userAccountTokens = emptyList(),
            userOrganizationsList = emptyList(),
            userIsUsingKeyConnectorList = emptyList(),
            hasPendingAccountAddition = false,
            onboardingStatus = null,
            firstTimeState = FirstTimeState(),
            isBiometricsEnabledProvider = { false },
            vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
            isDeviceTrustedProvider = { false },
            getUserPolicies = { _, _ -> emptyList() },
            hasKeyringWrapProvider = { it == testVaultUserUuid },
        )
        assertFalse(userState.activeAccount.needsMasterPassword, "Keyring account must skip Set master password")
        assertTrue(userState.activeAccount.hasKeyringWrap)
        assertTrue(userState.activeAccount.hasManualUnlockMechanism)
    }

    @Test
    fun `Test A8 - non-hosted Ky build refuses native keyring flow and never sends keyring_pk`() {
        val prefs = InMemorySharedPreferences()
        val flowManager = VaultKeyringFlowManager(
            apiClient = VaultKeyringApiClient(),
            accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.kyvault"),
            userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
            isHostedBrand = false,
            hostedVaultOrigin = "",
            hostedVaultHost = "",
            hostedIssuerOrigin = "",
        )
        val ex = assertThrows(VaultKeyringException::class.java) {
            flowManager.startNativeFlow()
        }
        assertEquals(VaultKeyringErrorCode.UNAVAILABLE, ex.code)
    }

    @Test
    fun `cert-pinned browser allow-list fails closed on multi-signer mismatch`() {
        val chrome = VaultBrowserAllowList.findByPackage("com.android.chrome")!!
        assertTrue(
            VaultBrowserAllowList.verifySigners(
                signerSha256s = listOf(VaultBrowserAllowList.CHROME_CERT_SHA256),
                hasMultipleSigners = false,
                entry = chrome,
            ),
        )
        assertFalse(
            VaultBrowserAllowList.verifySigners(
                signerSha256s = listOf(VaultBrowserAllowList.CHROME_CERT_SHA256, "DEADBEEF"),
                hasMultipleSigners = true,
                entry = chrome,
            ),
        )
        assertFalse(
            VaultBrowserAllowList.verifySigners(
                signerSha256s = emptyList(),
                hasMultipleSigners = false,
                entry = chrome,
            ),
        )
        val installReq = VaultBrowserAllowList.selectBrowser(
            defaultBrowserPackage = "com.evil.browser",
            installedAllowListed = emptyList(),
            isPlayChannel = false,
        )
        assertTrue(installReq is VaultBrowserSelection.InstallRequired)
        val urls = (installReq as VaultBrowserSelection.InstallRequired).candidates.map { it.installUrl }
        assertTrue(urls.none { it.contains("play.google.com") })
    }

    @Test
    fun `deliverCallback runs nativeExchange on ioDispatcher off caller thread and respects cancellation`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val exchangeEntered = CountDownLatch(1)
        val allowExchangeFinish = CountDownLatch(1)
        val exchangeThreadName = AtomicReference<String>()
        var blockSecondExchange = false

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            if (blockSecondExchange) {
                exchangeEntered.countDown()
                allowExchangeFinish.await(5, TimeUnit.SECONDS)
            }
            sendJson(ex, 200, """{"code":"vault-code-io","state":"${captured["state"]}"}""")
        }
        server.start()

        val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "test-keyring-io") }
        val ioDispatcher = executor.asCoroutineDispatcher()
        try {
            val callerThreadName = Thread.currentThread().name
            val trackingHttpClient = VaultKeyringApiClient.defaultHttpClient()
                .newBuilder()
                .addInterceptor { chain ->
                    if (chain.request().url.encodedPath.endsWith("/native/exchange")) {
                        exchangeThreadName.set(Thread.currentThread().name)
                    }
                    chain.proceed(chain.request())
                }
                .build()
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(httpClient = trackingHttpClient),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                expectedClientId = "kyvault",
                ioDispatcher = ioDispatcher,
            )

            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val verdict = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=idp-code&state=${captured["state"]}",
                allowLoopbackHttp = true,
            ).await()
            assertTrue(verdict)
            assertTrue(
                exchangeThreadName.get().orEmpty().startsWith("test-keyring-io"),
                "Expected exchange on ioDispatcher, got ${exchangeThreadName.get()}",
            )
            assertNotEquals(callerThreadName, exchangeThreadName.get())

            // Cancel while nativeExchange is in flight: must not clobber Idle state or emit Ready.
            blockSecondExchange = true
            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val cancelledDeferred = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=idp-code-2&state=${captured["state"]}",
                allowLoopbackHttp = true,
            )
            assertTrue(exchangeEntered.await(5, TimeUnit.SECONDS))
            flowManager.cancelPendingFlow()
            allowExchangeFinish.countDown()

            assertFalse(cancelledDeferred.await(), "Cancelled exchange must resolve to false")
            assertEquals(VaultKeyringFlowManager.FlowEvent.Idle, flowManager.events.value)
        } finally {
            executor.shutdownNow()
            server.stop(0)
        }
    }

    @Test
    fun `wipeForTier1 and wipeForTier2 ignore non-keyring accounts without touching keyring cache or pending flow`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-kept","state":"${captured["state"]}"}""")
        }
        server.start()
        try {
            val prefs = InMemorySharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val metadata = VaultKeyringAccountStore.KeyringAccountMetadata(
                vaultUserUuid = testVaultUserUuid,
                issuer = issuer,
                orgId = testOrgId,
                kyUserId = testKyUserId,
                keyVersion = 1,
                hasMasterPassword = false,
            )
            accountStore.saveMetadata(metadata)
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            userKeyStore.commitSave(
                authenticatedCipher = encReady.cipher,
                userKey = ByteArray(64) { 0x42 },
                scope = metadata.toRecordScope("org.kysecurity.vault"),
            )
            assertTrue(userKeyStore.hasCachedRecord())

            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                expectedClientId = "kyvault",
            )
            flowManager.startNativeFlow(allowLoopbackHttp = true)

            // Non-keyring account logout/softLogout must not touch keyring user's cache or live flow.
            val nonKeyringUserId = "99999999-9999-4999-8999-999999999999"
            flowManager.wipeForTier2(nonKeyringUserId)
            flowManager.wipeForTier1(nonKeyringUserId)

            assertTrue(userKeyStore.hasCachedRecord(), "Non-keyring wipe must not delete keyring cached key")
            assertTrue(accountStore.hasKeyringWrap(testVaultUserUuid))
            assertTrue(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-ok&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
                "Non-keyring wipe must not cancel active keyring flow",
            )

            // Tier 2 on the keyring user wipes cached key but keeps metadata.
            flowManager.wipeForTier2(testVaultUserUuid)
            assertFalse(userKeyStore.hasCachedRecord())
            assertTrue(accountStore.hasKeyringWrap(testVaultUserUuid))

            // Tier 1 on the keyring user wipes both cached key and metadata.
            val encReady2 = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            userKeyStore.commitSave(
                authenticatedCipher = encReady2.cipher,
                userKey = ByteArray(64) { 0x43 },
                scope = metadata.toRecordScope("org.kysecurity.vault"),
            )
            flowManager.wipeForTier1(testVaultUserUuid)
            assertFalse(userKeyStore.hasCachedRecord())
            assertFalse(accountStore.hasKeyringWrap(testVaultUserUuid))
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `account A tier-1 and tier-2 wipes preserve account B cached unlock while account B wipe removes it`() {
        val prefs = InMemorySharedPreferences()
        val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
        val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
        val issuer = "https://id.krotri.app"
        val accountAUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val accountBUuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

        val metaA = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = accountAUuid,
            issuer = issuer,
            orgId = testOrgId,
            kyUserId = "ky-user-A",
            keyVersion = 1,
            hasMasterPassword = false,
        )
        val metaB = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = accountBUuid,
            issuer = issuer,
            orgId = testOrgId,
            kyUserId = "ky-user-B",
            keyVersion = 1,
            hasMasterPassword = false,
        )
        accountStore.saveMetadata(metaA)
        accountStore.saveMetadata(metaB)

        val scopeB = metaB.toRecordScope("org.kysecurity.vault")
        val keyB = ByteArray(64) { (0x30 + it).toByte() }
        val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(userKeyStore.commitSave(encReady.cipher, keyB, scopeB))

        val flowManager = VaultKeyringFlowManager(
            apiClient = VaultKeyringApiClient(),
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            isHostedBrand = true,
            hostedVaultOrigin = "https://vault.krotri.app",
            hostedVaultHost = "vault.krotri.app",
            hostedIssuerOrigin = issuer,
        )

        // Account A Tier 2 and Tier 1 wipes must keep Account B's cached unlock intact.
        flowManager.wipeForTier2(accountAUuid)
        assertTrue(userKeyStore.hasCachedRecord())
        assertTrue(accountStore.hasKeyringWrap(accountAUuid))

        flowManager.wipeForTier1(accountAUuid)
        assertFalse(accountStore.hasKeyringWrap(accountAUuid))
        assertTrue(accountStore.hasKeyringWrap(accountBUuid))
        assertTrue(userKeyStore.hasCachedRecord())

        val decReady = userKeyStore.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val unlockedB = userKeyStore.finishUnlock(decReady.cipher, scopeB) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(keyB, unlockedB.userKey)

        // Account B's own Tier 2 wipe removes Account B's cached record while preserving metadata.
        flowManager.wipeForTier2(accountBUuid)
        assertFalse(userKeyStore.hasCachedRecord())
        assertTrue(accountStore.hasKeyringWrap(accountBUuid))
    }

    @Test
    fun `wipeForTier1 and wipeForTier2 wipe owning account even when metadata is missing or incomplete`() {
        val prefs = InMemorySharedPreferences()
        val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
        val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
        val issuer = "https://id.krotri.app"
        val accountAUuid = "1111aaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val accountBUuid = "2222bbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

        val metaA = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = accountAUuid,
            issuer = issuer,
            orgId = testOrgId,
            kyUserId = "ky-user-A",
            keyVersion = 1,
            hasMasterPassword = false,
        )
        val metaB = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = accountBUuid,
            issuer = issuer,
            orgId = testOrgId,
            kyUserId = "ky-user-B",
            keyVersion = 1,
            hasMasterPassword = false,
        )
        val scopeA = metaA.toRecordScope("org.kysecurity.vault")
        val scopeB = metaB.toRecordScope("org.kysecurity.vault")
        val keyA = ByteArray(64) { (0x11 + it).toByte() }
        val keyB = ByteArray(64) { (0x22 + it).toByte() }

        val flowManager = VaultKeyringFlowManager(
            apiClient = VaultKeyringApiClient(),
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            isHostedBrand = true,
            hostedVaultOrigin = "https://vault.krotri.app",
            hostedVaultHost = "vault.krotri.app",
            hostedIssuerOrigin = issuer,
        )

        // Case 1: Account A has has_wrap=true, but issuer/key_version metadata is missing -> getMetadata returns null.
        // Account A's cached key MUST still be wiped on Tier 2 and Tier 1.
        prefs.edit().putBoolean("vault_kr_${accountAUuid}_has_wrap", true).commit()
        assertTrue(accountStore.hasKeyringWrap(accountAUuid))
        assertNull(accountStore.getMetadata(accountAUuid))

        val encA1 = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(userKeyStore.commitSave(encA1.cipher, keyA, scopeA))
        flowManager.wipeForTier2(accountAUuid)
        assertFalse(userKeyStore.hasCachedRecord(), "Tier 2 must wipe A even when metadata is incomplete")
        assertTrue(accountStore.hasKeyringWrap(accountAUuid))

        val encA2 = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(userKeyStore.commitSave(encA2.cipher, keyA, scopeA))
        flowManager.wipeForTier1(accountAUuid)
        assertFalse(userKeyStore.hasCachedRecord(), "Tier 1 must wipe A even when metadata is incomplete")
        assertFalse(accountStore.hasKeyringWrap(accountAUuid), "Tier 1 must clear partial metadata")

        // Case 2: Account A has has_wrap=true with missing metadata, while Account B's key is cached.
        // Wiping A must NOT touch Account B's cached unlock.
        prefs.edit().putBoolean("vault_kr_${accountAUuid}_has_wrap", true).commit()
        accountStore.saveMetadata(metaB)
        val encB = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(userKeyStore.commitSave(encB.cipher, keyB, scopeB))

        flowManager.wipeForTier2(accountAUuid)
        assertTrue(userKeyStore.hasCachedRecord())
        flowManager.wipeForTier1(accountAUuid)
        assertFalse(accountStore.hasKeyringWrap(accountAUuid))
        assertTrue(userKeyStore.hasCachedRecord(), "Wiping A with missing metadata must not delete B's cached key")

        val decB = userKeyStore.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val unlockedB = userKeyStore.finishUnlock(decB.cipher, scopeB) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(keyB, unlockedB.userKey)
    }

    @Test
    fun `acceptedCallback enforces 18-minute TTL and scheduled timer wipes abandoned seed`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-ttl","state":"${captured["state"]}"}""")
        }
        server.start()
        try {
            // 1. Advancing clock past 18-minute TTL rejects completeKeyringUnlock with SEED_MISSING.
            var clockMs = 1_000_000L
            val clockFlowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                elapsedRealtimeMs = { clockMs },
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
            )
            clockFlowManager.startNativeFlow(allowLoopbackHttp = true)
            assertTrue(
                clockFlowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-code&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
            )
            val clockReady = clockFlowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
            clockMs += VaultKeyringProtocol.SEED_TTL_MS + 1L
            val expiredOutcome = clockFlowManager.completeKeyringUnlock(
                accessToken = testJwt(testVaultUserUuid),
                vaultUserUuid = testVaultUserUuid,
                expectedFlowEpoch = clockReady.flowEpoch,
                generateFirstOpenKeys = { error("must not generate keys after TTL") },
            )
            assertTrue(expiredOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed)
            assertEquals(
                VaultKeyringErrorCode.SEED_MISSING,
                (expiredOutcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
            )

            // 2. Scheduled expiry timer automatically wipes abandoned acceptedCallback without
            //    completeKeyringUnlock ever being called.
            val timerFlowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                seedTtlMs = 80L,
            )
            timerFlowManager.startNativeFlow(allowLoopbackHttp = true)
            assertTrue(
                timerFlowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-code-2&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
            )
            assertTrue(timerFlowManager.events.value is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange)

            // Wait for the scheduled TTL timer to fire.
            val deadline = System.currentTimeMillis() + 3_000L
            while (timerFlowManager.events.value is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange &&
                System.currentTimeMillis() < deadline
            ) {
                kotlinx.coroutines.delay(20L)
            }
            val eventAfterTtl = timerFlowManager.events.value
            assertTrue(
                eventAfterTtl is VaultKeyringFlowManager.FlowEvent.Failed &&
                    eventAfterTtl.code == VaultKeyringErrorCode.SEED_MISSING,
                "Scheduled TTL wipe must expire ReadyForTokenExchange with SEED_MISSING, got $eventAfterTtl",
            )
            val afterTimerOutcome = timerFlowManager.completeKeyringUnlock(
                accessToken = testJwt(testVaultUserUuid),
                vaultUserUuid = testVaultUserUuid,
                expectedFlowEpoch = timerFlowManager.currentFlowEpoch,
                generateFirstOpenKeys = { error("must not run after scheduled wipe") },
            )
            assertTrue(afterTimerOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed)
            assertEquals(
                VaultKeyringErrorCode.SEED_MISSING,
                (afterTimerOutcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
            )
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `network IOException in nativeStart, nativeExchange, and claimBinding maps to UNAVAILABLE`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-io","state":"${captured["state"]}"}""")
        }
        server.start()
        try {
            var failPath: String? = "/native/start"
            val flakyClient = VaultKeyringApiClient.defaultHttpClient()
                .newBuilder()
                .addInterceptor { chain ->
                    val target = failPath
                    if (target != null && chain.request().url.encodedPath.endsWith(target)) {
                        throw java.io.IOException("simulated transport failure on $target")
                    }
                    chain.proceed(chain.request())
                }
                .build()
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(httpClient = flakyClient),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
            )

            // 1. nativeStart IOException -> VaultKeyringException(UNAVAILABLE), never raw IOException.
            val startEx = assertThrows(VaultKeyringException::class.java) {
                flowManager.startNativeFlow(allowLoopbackHttp = true)
            }
            assertEquals(VaultKeyringErrorCode.UNAVAILABLE, startEx.code)

            // 2. nativeExchange IOException -> FlowEvent.Failed(UNAVAILABLE).
            failPath = "/native/exchange"
            flowManager.startNativeFlow(allowLoopbackHttp = true)
            assertTrue(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-code&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
            )
            val exEvent = flowManager.events.value
            assertTrue(
                exEvent is VaultKeyringFlowManager.FlowEvent.Failed &&
                    exEvent.code == VaultKeyringErrorCode.UNAVAILABLE,
                "Expected Failed(UNAVAILABLE), got $exEvent",
            )

            // 3. claimBinding IOException -> UnlockWithKeyringOutcome.Failed(UNAVAILABLE), NOT DECRYPT_FAILED.
            failPath = "/keyring/binding"
            flowManager.startNativeFlow(allowLoopbackHttp = true)
            assertTrue(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-code-2&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
            )
            val claimReady = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
            val claimOutcome = flowManager.completeKeyringUnlock(
                accessToken = testJwt(testVaultUserUuid),
                vaultUserUuid = testVaultUserUuid,
                expectedFlowEpoch = claimReady.flowEpoch,
                generateFirstOpenKeys = { error("must not generate keys on network error") },
            )
            assertTrue(
                claimOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                    claimOutcome.code == VaultKeyringErrorCode.UNAVAILABLE,
                "Expected Failed(UNAVAILABLE) on claimBinding IOException, got $claimOutcome",
            )
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `wipeForTier1 and wipeForTier2 do not cancel an in-flight native sign-in flow`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-preserved","state":"${captured["state"]}"}""")
        }
        server.start()
        try {
            val prefs = InMemorySharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val metaA = VaultKeyringAccountStore.KeyringAccountMetadata(
                vaultUserUuid = testVaultUserUuid,
                issuer = issuer,
                orgId = testOrgId,
                kyUserId = testKyUserId,
                keyVersion = 1,
                hasMasterPassword = false,
            )
            accountStore.saveMetadata(metaA)
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(
                userKeyStore.commitSave(
                    authenticatedCipher = encReady.cipher,
                    userKey = ByteArray(64) { 0x51 },
                    scope = metaA.toRecordScope("org.kysecurity.vault"),
                ),
            )

            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
            )
            flowManager.startNativeFlow(allowLoopbackHttp = true)

            // Tier 2 and Tier 1 wipes on Account A wipe Account A's cached key & metadata
            // without cancelling the in-flight native sign-in flow.
            flowManager.wipeForTier2(testVaultUserUuid)
            assertFalse(userKeyStore.hasCachedRecord())
            flowManager.wipeForTier1(testVaultUserUuid)
            assertFalse(accountStore.hasKeyringWrap(testVaultUserUuid))

            assertTrue(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=idp-ok&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
                "In-flight native flow must survive tier-1/tier-2 wipes",
            )
            assertTrue(flowManager.events.value is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `wipeForTier2 clears PIN material for keyring account without touching other accounts`() {
        val prefs = InMemorySharedPreferences()
        val authDiskSource = FakeAuthDiskSource()
        val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault", authDiskSource)
        val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
        val flowManager = VaultKeyringFlowManager(
            apiClient = VaultKeyringApiClient(),
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            authDiskSource = authDiskSource,
            isHostedBrand = true,
            hostedVaultOrigin = "https://vault.krotri.app",
            hostedVaultHost = "vault.krotri.app",
            hostedIssuerOrigin = "https://id.krotri.app",
        )
        val nonKeyringUuid = "99999999-9999-4999-8999-999999999999"
        accountStore.saveMetadata(
            VaultKeyringAccountStore.KeyringAccountMetadata(
                vaultUserUuid = testVaultUserUuid,
                issuer = "https://id.krotri.app",
                orgId = testOrgId,
                kyUserId = testKyUserId,
                keyVersion = 1,
                hasMasterPassword = false,
            ),
        )
        // Re-seed stale PIN material on both accounts to verify Tier 2 wipe clears only keyring account.
        authDiskSource.apply {
            storeEncryptedPin(testVaultUserUuid, "enc-pin")
            storePinLength(testVaultUserUuid, 4)
            @Suppress("DEPRECATION")
            storePinProtectedUserKey(testVaultUserUuid, "legacy-pin")
            storeEphemeralPinProtectedUserKeyEnvelope(testVaultUserUuid, "eph-env")
            storePersistentPinProtectedUserKeyEnvelope(testVaultUserUuid, "pers-env")

            storeEncryptedPin(nonKeyringUuid, "other-enc-pin")
            storePersistentPinProtectedUserKeyEnvelope(nonKeyringUuid, "other-pers-env")
        }

        flowManager.wipeForTier2(nonKeyringUuid)
        assertEquals("other-enc-pin", authDiskSource.getEncryptedPin(nonKeyringUuid))
        assertEquals(
            "other-pers-env",
            authDiskSource.getPersistentPinProtectedUserKeyEnvelope(nonKeyringUuid),
        )

        flowManager.wipeForTier2(testVaultUserUuid)
        assertNull(authDiskSource.getEncryptedPin(testVaultUserUuid))
        assertNull(authDiskSource.getPinLength(testVaultUserUuid))
        @Suppress("DEPRECATION")
        assertNull(authDiskSource.getPinProtectedUserKey(testVaultUserUuid))
        assertNull(authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(testVaultUserUuid))
        assertNull(authDiskSource.getPersistentPinProtectedUserKeyEnvelope(testVaultUserUuid))
        // Non-keyring account PIN material remains untouched.
        assertEquals("other-enc-pin", authDiskSource.getEncryptedPin(nonKeyringUuid))
    }

    @Test
    fun `monotonic TTL ignores backward wall-clock shift and zeroes seed and fragment on expiry`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        val subkey = ByteArray(32) { (it + 19).toByte() }
        val idpCode = "idp-mono-code"
        val nonce = "mono-nonce"

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-mono","state":"${captured["state"]}"}""")
        }
        server.start()
        try {
            // Monotonic clock advances regardless of any backward wall-clock jump.
            var monotonicMs = 5_000_000L
            var simulatedWallClockMs = 1_800_000_000_000L
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                elapsedRealtimeMs = { monotonicMs },
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                seedTtlMs = VaultKeyringProtocol.SEED_TTL_MS,
            )

            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val (pendingSeed, _) = flowManager.activeSensitiveBuffersForTest()
            assertNotNull(pendingSeed)
            assertTrue(pendingSeed!!.any { it != 0.toByte() })

            // Wall clock jumps backward by 2 hours while monotonic clock moves past 18 minutes.
            simulatedWallClockMs -= 2L * 60L * 60L * 1000L
            assertTrue(simulatedWallClockMs < 1_800_000_000_000L)
            monotonicMs += VaultKeyringProtocol.SEED_TTL_MS

            assertFalse(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}",
                    allowLoopbackHttp = true,
                ).await(),
                "Expired pending flow must reject callback even if wall clock moved backward",
            )
            assertTrue(pendingSeed.all { it == 0.toByte() }, "Expired pending seed must be zeroed")

            // Scheduled expiry timer with controllable monotonic clock zeroes both seed and #kh
            // fragment in memory deterministically without racing slow CI hosts during setup.
            var timerMonotonicMs = 1_000_000L
            val timerManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                elapsedRealtimeMs = { timerMonotonicMs },
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
                seedTtlMs = 80L,
            )
            timerManager.startNativeFlow(allowLoopbackHttp = true)
            val khB64 = sealHandoffForTest(
                issuer = issuer,
                redirectUri = redirectUri,
                idpCode = idpCode,
                nonce = nonce,
                keyringPk = captured["keyring_pk"]!!,
                subkey = subkey,
            )
            assertTrue(
                timerManager.deliverCallback(
                    rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                        "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                    allowLoopbackHttp = true,
                ).await(),
            )
            val (acceptedSeed, acceptedKh) = timerManager.activeSensitiveBuffersForTest()
            assertNotNull(acceptedSeed)
            assertNotNull(acceptedKh)
            assertTrue(acceptedSeed!!.any { it != 0.toByte() })
            assertTrue(acceptedKh!!.any { it != 0.toByte() })

            // Advance monotonic clock past TTL so the scheduled expiry job fires and zeroes buffers.
            timerMonotonicMs += 80L
            val deadline = System.currentTimeMillis() + 3_000L
            while (timerManager.events.value is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange &&
                System.currentTimeMillis() < deadline
            ) {
                kotlinx.coroutines.delay(20L)
            }
            val event = timerManager.events.value
            assertTrue(
                event is VaultKeyringFlowManager.FlowEvent.Failed &&
                    event.code == VaultKeyringErrorCode.SEED_MISSING,
            )
            assertTrue(acceptedSeed.all { it == 0.toByte() }, "Scheduled expiry must zero seed")
            assertTrue(acceptedKh.all { it == 0.toByte() }, "Scheduled expiry must zero fragment kh")
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `completeKeyringUnlock rechecks monotonic expiry across every blocking stage`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val subkey = ByteArray(32) { (it + 41).toByte() }
        val userKey = ByteArray(64) { (0x60 + it).toByte() }
        val envelopeB64 = Base64.getEncoder().encodeToString(
            KeyringUserKeyEnvelope.seal(subkey, userKey, testOrgId, testKyUserId, 1),
        )
        val idpCode = "idp-stage-exp"
        val nonce = "nonce-stage-exp"

        var clockMs = 10_000L
        var expireAtStage = ""
        var getKeyringMode = "found" // "found" | "not_initialized" | "race_409"
        var getCalls = 0
        var initCalls = 0

        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-exp","state":"${captured["state"]}"}""")
        }
        server.createContext("/api/tenancy/keyring/binding") { ex ->
            if (expireAtStage == "claimBinding") {
                clockMs += VaultKeyringProtocol.SEED_TTL_MS
            }
            sendJson(
                ex,
                200,
                """{
                    "handoff_expected": true,
                    "issuer": "$issuer",
                    "org_id": "$testOrgId",
                    "user_id": "$testKyUserId",
                    "client_id": "kyvault",
                    "redirect_uri": "$redirectUri",
                    "code": "$idpCode",
                    "nonce": "$nonce",
                    "keyring_pk": "${captured["keyring_pk"]}",
                    "delivered": true,
                    "allowance": true
                }""",
            )
        }
        server.createContext("/api/tenancy/keyring/initialize") { ex ->
            initCalls++
            if (expireAtStage == "initialize") {
                clockMs += VaultKeyringProtocol.SEED_TTL_MS
            }
            if (getKeyringMode == "race_409") {
                sendJson(ex, 409, """{"error":"already set up"}""")
            } else {
                sendJson(ex, 200, """{"status":"ok"}""")
            }
        }
        server.createContext("/api/tenancy/keyring") { ex ->
            getCalls++
            if (expireAtStage == "getKeyring" && getCalls == 1) {
                clockMs += VaultKeyringProtocol.SEED_TTL_MS
            }
            if (expireAtStage == "retryGetKeyring" && getCalls == 2) {
                clockMs += VaultKeyringProtocol.SEED_TTL_MS
            }
            when {
                getKeyringMode == "found" || (getKeyringMode == "race_409" && getCalls >= 2) -> {
                    sendJson(
                        ex,
                        200,
                        """{"keyVersion":1,"keyringUserKey":"$envelopeB64","hasMasterPassword":false}""",
                    )
                }
                else -> sendJson(ex, 404, """{"error":"not initialized"}""")
            }
        }
        server.start()
        try {
            val stages = listOf(
                Triple("claimBinding", "found", 0),
                Triple("getKeyring", "found", 1),
                Triple("generateKeys", "not_initialized", 1),
                Triple("initialize", "not_initialized", 1),
                Triple("retryGetKeyring", "race_409", 2),
            )
            for ((stage, mode, expectedGetCalls) in stages) {
                clockMs = 10_000L
                expireAtStage = stage
                getKeyringMode = mode
                getCalls = 0
                initCalls = 0

                val prefs = InMemorySharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    elapsedRealtimeMs = { clockMs },
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val (seedRef, khRef) = flowManager.activeSensitiveBuffersForTest()
                val generatedUserKeyRef = AtomicReference<ByteArray>()

                val stageReady = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = testJwt(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = stageReady.flowEpoch,
                    generateFirstOpenKeys = {
                        if (stage == "generateKeys") {
                            clockMs += VaultKeyringProtocol.SEED_TTL_MS
                        }
                        val generatedKey = ByteArray(64) { 0x77 }
                        generatedUserKeyRef.set(generatedKey)
                        VaultKeyringFlowManager.GeneratedAccountKeys(
                            userKey = generatedKey,
                            publicKey = "rsa-pub",
                            encryptedPrivateKey = "rsa-priv",
                        )
                    },
                )

                assertTrue(
                    outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        outcome.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Stage $stage must fail with SEED_MISSING, got $outcome",
                )
                assertEquals(expectedGetCalls, getCalls, "Unexpected getKeyring calls for stage $stage")
                if (stage == "generateKeys") {
                    assertEquals(0, initCalls, "Expired during generateFirstOpenKeys must not call initialize")
                }
                assertFalse(
                    accountStore.hasKeyringWrap(testVaultUserUuid),
                    "Metadata must NOT be saved when expired at stage $stage",
                )
                assertTrue(seedRef!!.all { it == 0.toByte() }, "Seed must be zeroed at stage $stage")
                assertTrue(khRef!!.all { it == 0.toByte() }, "Fragment kh must be zeroed at stage $stage")
                generatedUserKeyRef.get()?.let { genKey ->
                    assertTrue(genKey.all { it == 0.toByte() }, "Generated key must be zeroed at stage $stage")
                }
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `completeKeyringUnlock aborts and wipes without saving metadata on mid-flight cancel, replace, or wipe`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val subkey = ByteArray(32) { (it + 61).toByte() }
        val userKey = ByteArray(64) { (0x80 + it).toByte() }
        val envelopeB64 = Base64.getEncoder().encodeToString(
            KeyringUserKeyEnvelope.seal(subkey, userKey, testOrgId, testKyUserId, 1),
        )
        val idpCode = "idp-epoch-code"
        val nonce = "nonce-epoch"

        var onGetKeyringEntered: (() -> Unit)? = null
        val serverExecutor = Executors.newCachedThreadPool()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = serverExecutor
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-epoch","state":"${captured["state"]}"}""")
        }
        server.createContext("/api/tenancy/keyring/binding") { ex ->
            sendJson(
                ex,
                200,
                """{
                    "handoff_expected": true,
                    "issuer": "$issuer",
                    "org_id": "$testOrgId",
                    "user_id": "$testKyUserId",
                    "client_id": "kyvault",
                    "redirect_uri": "$redirectUri",
                    "code": "$idpCode",
                    "nonce": "$nonce",
                    "keyring_pk": "${captured["keyring_pk"]}",
                    "delivered": true,
                    "allowance": true
                }""",
            )
        }
        server.createContext("/api/tenancy/keyring") { ex ->
            onGetKeyringEntered?.invoke()
            sendJson(
                ex,
                200,
                """{"keyVersion":1,"keyringUserKey":"$envelopeB64","hasMasterPassword":false}""",
            )
        }
        server.start()
        val worker = Executors.newSingleThreadExecutor()
        try {
            val actions = listOf("cancel", "replace", "wipeTier1", "wipeTier2")
            for (action in actions) {
                val prefs = InMemorySharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val (seedRef, khRef) = flowManager.activeSensitiveBuffersForTest()
                val entered = CountDownLatch(1)
                val resume = CountDownLatch(1)
                onGetKeyringEntered = {
                    entered.countDown()
                    resume.await(5, TimeUnit.SECONDS)
                }

                val actionReady = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val future = worker.submit<VaultKeyringFlowManager.UnlockWithKeyringOutcome> {
                    flowManager.completeKeyringUnlock(
                        accessToken = testJwt(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = actionReady.flowEpoch,
                        generateFirstOpenKeys = { error("not first open") },
                    )
                }
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                when (action) {
                    "cancel" -> flowManager.cancelPendingFlow()
                    "replace" -> flowManager.startNativeFlow(allowLoopbackHttp = true)
                    "wipeTier1" -> flowManager.wipeForTier1(testVaultUserUuid)
                    "wipeTier2" -> flowManager.wipeForTier2(testVaultUserUuid)
                }
                resume.countDown()

                val outcome = future.get(5, TimeUnit.SECONDS)
                assertTrue(
                    outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        outcome.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Action $action must abort completeKeyringUnlock with SEED_MISSING, got $outcome",
                )
                assertFalse(
                    accountStore.hasKeyringWrap(testVaultUserUuid),
                    "Action $action must NOT save metadata",
                )
                assertTrue(seedRef!!.all { it == 0.toByte() }, "Seed must be zeroed on $action")
                assertTrue(khRef!!.all { it == 0.toByte() }, "Fragment kh must be zeroed on $action")

                if (action == "replace") {
                    // The replacement flow started mid-flight must remain usable.
                    val newState = captured["state"]!!
                    assertTrue(
                        flowManager.deliverCallback(
                            rawUri = "$redirectUri?code=new-idp&state=$newState",
                            allowLoopbackHttp = true,
                        ).await(),
                        "Replacement flow must remain intact after old completion aborted",
                    )
                }
            }

            // Stale expectedFlowEpoch must fail without consuming the active accepted callback.
            onGetKeyringEntered = null
            val accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault")
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                isHostedBrand = true,
                hostedVaultOrigin = origin,
                hostedVaultHost = "127.0.0.1",
                hostedIssuerOrigin = issuer,
            )
            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val khB64 = sealHandoffForTest(
                issuer = issuer,
                redirectUri = redirectUri,
                idpCode = idpCode,
                nonce = nonce,
                keyringPk = captured["keyring_pk"]!!,
                subkey = subkey,
            )
            assertTrue(
                flowManager.deliverCallback(
                    rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                        "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                    allowLoopbackHttp = true,
                ).await(),
            )
            val ready = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
            val staleOutcome = flowManager.completeKeyringUnlock(
                accessToken = testJwt(testVaultUserUuid),
                vaultUserUuid = testVaultUserUuid,
                expectedFlowEpoch = ready.flowEpoch - 1L,
                generateFirstOpenKeys = { error("must not run") },
            )
            assertTrue(
                staleOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                    staleOutcome.code == VaultKeyringErrorCode.SEED_MISSING,
            )
            // Current epoch still succeeds even if an unrelated account is wiped mid-flight.
            val unrelatedEntered = CountDownLatch(1)
            val unrelatedResume = CountDownLatch(1)
            onGetKeyringEntered = {
                unrelatedEntered.countDown()
                unrelatedResume.await(5, TimeUnit.SECONDS)
            }
            val currentFuture = worker.submit<VaultKeyringFlowManager.UnlockWithKeyringOutcome> {
                flowManager.completeKeyringUnlock(
                    accessToken = testJwt(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = ready.flowEpoch,
                    generateFirstOpenKeys = { error("not first open") },
                )
            }
            assertTrue(unrelatedEntered.await(5, TimeUnit.SECONDS))
            flowManager.wipeForTier1("99999999-9999-4999-8999-999999999999")
            unrelatedResume.countDown()
            val currentOutcome = currentFuture.get(5, TimeUnit.SECONDS)
            assertTrue(currentOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked)
            assertTrue(accountStore.hasKeyringWrap(testVaultUserUuid))
            (currentOutcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked).userKey.fill(0)
        } finally {
            worker.shutdownNow()
            server.stop(0)
            serverExecutor.shutdownNow()
        }
    }

    @Test
    fun `native exchange response with mismatched or missing state fails and wipes pending flow`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        var exchangeBodyProvider: () -> String = { """{"code":"vault-code","state":"wrong-state"}""" }
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        val subkey = ByteArray(32) { (it + 71).toByte() }

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, exchangeBodyProvider())
        }
        server.start()
        try {
            val invalidResponses = listOf(
                "mismatched" to """{"code":"vault-code-1","state":"different-state"}""",
                "missing" to """{"code":"vault-code-2"}""",
                "null" to """{"code":"vault-code-3","state":null}""",
                "blank" to """{"code":"vault-code-4","state":"   "}""",
            )
            for ((label, responseJson) in invalidResponses) {
                exchangeBodyProvider = { responseJson }
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val (seedRef, _) = flowManager.activeSensitiveBuffersForTest()
                assertNotNull(seedRef)
                assertTrue(seedRef!!.any { it != 0.toByte() })

                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = "idp-$label",
                    nonce = "nonce-$label",
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=idp-$label&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val event = flowManager.events.value
                assertTrue(
                    event is VaultKeyringFlowManager.FlowEvent.Failed &&
                        event.code == VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Case $label must fail with INVALID_TRANSCRIPT, got $event",
                )
                assertTrue(seedRef.all { it == 0.toByte() }, "Case $label must zero pending seed")
                val unlockOutcome = flowManager.completeKeyringUnlock(
                    accessToken = testJwt(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = flowManager.currentFlowEpoch,
                    generateFirstOpenKeys = { error("must not run after state mismatch") },
                )
                assertTrue(
                    unlockOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        unlockOutcome.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Case $label must leave no acceptedCallback",
                )
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `native exchange rejects repeated state JSON keys in both orders and wipes pending flow`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        var exchangeBodyProvider: () -> String = { "" }
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"
        val subkey = ByteArray(32) { (it + 81).toByte() }

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, exchangeBodyProvider())
        }
        server.start()
        try {
            val orders = listOf(
                "expected-then-other" to { s: String -> """{"code":"c1","state":"$s","state":"other"}""" },
                "other-then-expected" to { s: String -> """{"code":"c2","state":"other","state":"$s"}""" },
                "unicode-escaped-duplicate" to { s: String -> """{"code":"c3","state":"other","\u0073tate":"$s"}""" },
            )
            for ((label, buildJson) in orders) {
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val expectedState = captured["state"]!!
                exchangeBodyProvider = { buildJson(expectedState) }
                val (seedRef, _) = flowManager.activeSensitiveBuffersForTest()
                assertTrue(seedRef!!.any { it != 0.toByte() })

                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = "idp-dup-$label",
                    nonce = "nonce-dup-$label",
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=idp-dup-$label&state=$expectedState" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val event = flowManager.events.value
                assertTrue(
                    event is VaultKeyringFlowManager.FlowEvent.Failed &&
                        event.code == VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Duplicate state ($label) must fail with INVALID_TRANSCRIPT, got $event",
                )
                assertTrue(seedRef.all { it == 0.toByte() }, "Duplicate state ($label) must zero seed")
            }
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `cancel during startNativeFlow, token sub mismatch, concurrent completions, persistence rollback, and stalled expiry timer`() = runBlocking {
        val captured = mutableMapOf<String, String>()
        val subkey = ByteArray(32) { (it + 91).toByte() }
        val userKey = ByteArray(64) { (0x40 + it).toByte() }
        val envelopeB64 = Base64.getEncoder().encodeToString(
            KeyringUserKeyEnvelope.seal(subkey, userKey, testOrgId, testKyUserId, 1),
        )
        val idpCode = "idp-commit-code"
        val nonce = "nonce-commit"

        var onStartEntered: (() -> Unit)? = null
        var onBindingEntered: (() -> Unit)? = null
        var onGetKeyringEntered: (() -> Unit)? = null

        val serverExecutor = Executors.newCachedThreadPool()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = serverExecutor
        val origin = "http://127.0.0.1:${server.address.port}"
        val issuer = origin
        val redirectUri = "$origin/auth/android/callback"

        server.createContext("/identity/connect/native/start") { ex ->
            val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                VaultKeyringApiClient.NativeStartRequest.serializer(),
                ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
            )
            captured["state"] = req.state
            captured["keyring_pk"] = req.keyringPk
            onStartEntered?.invoke()
            val authUrl = "$issuer/api/oauth/authorize?" +
                "client_id=kyvault" +
                "&redirect_uri=${enc(redirectUri)}" +
                "&state=${enc(req.state)}" +
                "&code_challenge=${enc(req.codeChallenge)}" +
                "&code_challenge_method=S256" +
                "&keyring_pk=${enc(req.keyringPk)}"
            sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
        }
        server.createContext("/identity/connect/native/exchange") { ex ->
            sendJson(ex, 200, """{"code":"vault-code-commit","state":"${captured["state"]}"}""")
        }
        server.createContext("/api/tenancy/keyring/binding") { ex ->
            onBindingEntered?.invoke()
            sendJson(
                ex,
                200,
                """{
                    "handoff_expected": true,
                    "issuer": "$issuer",
                    "org_id": "$testOrgId",
                    "user_id": "$testKyUserId",
                    "client_id": "kyvault",
                    "redirect_uri": "$redirectUri",
                    "code": "$idpCode",
                    "nonce": "$nonce",
                    "keyring_pk": "${captured["keyring_pk"]}",
                    "delivered": true,
                    "allowance": true
                }""",
            )
        }
        server.createContext("/api/tenancy/keyring") { ex ->
            onGetKeyringEntered?.invoke()
            sendJson(
                ex,
                200,
                """{"keyVersion":1,"keyringUserKey":"$envelopeB64","hasMasterPassword":false}""",
            )
        }
        server.start()
        val worker = Executors.newFixedThreadPool(2)
        try {
            // 1. Cancel during startNativeFlow while nativeStart HTTP call is in flight:
            //    must throw SEED_MISSING and NOT leave pendingFlow populated.
            run {
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault"),
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                val startEntered = CountDownLatch(1)
                val startResume = CountDownLatch(1)
                onStartEntered = {
                    startEntered.countDown()
                    startResume.await(5, TimeUnit.SECONDS)
                }
                val startFuture = worker.submit<Throwable?> {
                    try {
                        flowManager.startNativeFlow(allowLoopbackHttp = true)
                        null
                    } catch (t: Throwable) {
                        t
                    }
                }
                assertTrue(startEntered.await(5, TimeUnit.SECONDS))
                flowManager.cancelPendingFlow()
                startResume.countDown()
                val thrown = startFuture.get(5, TimeUnit.SECONDS)
                assertTrue(
                    thrown is VaultKeyringException && thrown.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Expected SEED_MISSING when cancelled during startNativeFlow, got $thrown",
                )
                assertNull(flowManager.activeSensitiveBuffersForTest().first)
                assertFalse(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=late&state=${captured["state"]}",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                onStartEntered = null
            }

            // 2. Access token `sub` mismatching vaultUserUuid is rejected before any network call or save.
            run {
                val accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault")
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val ready = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val mismatchOutcome = flowManager.completeKeyringUnlock(
                    accessToken = testJwt("other-account-uuid"),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = ready.flowEpoch,
                    generateFirstOpenKeys = { error("must not run") },
                )
                assertTrue(
                    mismatchOutcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        mismatchOutcome.code == VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                )
                assertFalse(accountStore.hasKeyringWrap(testVaultUserUuid))
            }

            // 3. Two concurrent completeKeyringUnlock calls: at most one succeeds; the second fails cleanly.
            run {
                val accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault")
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val ready = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val startBarrier = CountDownLatch(1)
                val f1 = worker.submit<VaultKeyringFlowManager.UnlockWithKeyringOutcome> {
                    startBarrier.await(5, TimeUnit.SECONDS)
                    flowManager.completeKeyringUnlock(
                        accessToken = testJwt(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = ready.flowEpoch,
                        generateFirstOpenKeys = { error("not first open") },
                    )
                }
                val f2 = worker.submit<VaultKeyringFlowManager.UnlockWithKeyringOutcome> {
                    startBarrier.await(5, TimeUnit.SECONDS)
                    flowManager.completeKeyringUnlock(
                        accessToken = testJwt(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = ready.flowEpoch,
                        generateFirstOpenKeys = { error("not first open") },
                    )
                }
                startBarrier.countDown()
                val outcomes = listOf(f1.get(5, TimeUnit.SECONDS), f2.get(5, TimeUnit.SECONDS))
                val unlocked = outcomes.filterIsInstance<VaultKeyringFlowManager.UnlockWithKeyringOutcome.Unlocked>()
                val failed = outcomes.filterIsInstance<VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed>()
                assertEquals(1, unlocked.size, "Exactly one concurrent completion must succeed")
                assertEquals(1, failed.size, "Second concurrent completion must fail cleanly")
                assertEquals(VaultKeyringErrorCode.SEED_MISSING, failed.first().code)
                unlocked.first().userKey.fill(0)
            }

            // 4. Persistence failure during commit rolls back metadata and does NOT retire legacy unlock material.
            run {
                val failingPrefs = InMemorySharedPreferences(failCommits = true)
                val authDiskSource = FakeAuthDiskSource()
                authDiskSource.storeEncryptedPin(testVaultUserUuid, "keep-me-pin")
                authDiskSource.storeDeviceKey(testVaultUserUuid, "keep-me-device-key")
                val accountStore = VaultKeyringAccountStore(
                    prefs = failingPrefs,
                    packageName = "org.kysecurity.vault",
                    legacyUnlockRetirer = KeyringLegacyUnlockRetirer(authDiskSource = authDiskSource),
                )
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val ready = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = testJwt(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = ready.flowEpoch,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertTrue(
                    outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        outcome.code == VaultKeyringErrorCode.UNAVAILABLE,
                    "Persistence failure must return Failed(UNAVAILABLE), got $outcome",
                )
                assertFalse(accountStore.hasKeyringWrap(testVaultUserUuid), "Failed commit must roll back metadata")
                assertEquals(
                    "keep-me-pin",
                    authDiskSource.getEncryptedPin(testVaultUserUuid),
                    "Failed commit must NOT retire existing PIN",
                )
                assertEquals(
                    "keep-me-device-key",
                    authDiskSource.getDeviceKey(testVaultUserUuid),
                    "Failed commit must NOT retire existing device key",
                )
            }

            // 5. Expiry timer stays active while completeKeyringUnlock is blocked in a network call
            //    and zeroes seed & fragment BEFORE the blocked network call returns.
            run {
                var monoMs = 100_000L
                val accountStore = VaultKeyringAccountStore(InMemorySharedPreferences(), "org.kysecurity.vault")
                val flowManager = VaultKeyringFlowManager(
                    apiClient = VaultKeyringApiClient(),
                    accountStore = accountStore,
                    userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                    elapsedRealtimeMs = { monoMs },
                    isHostedBrand = true,
                    hostedVaultOrigin = origin,
                    hostedVaultHost = "127.0.0.1",
                    hostedIssuerOrigin = issuer,
                    seedTtlMs = 40L,
                )
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                val khB64 = sealHandoffForTest(
                    issuer = issuer,
                    redirectUri = redirectUri,
                    idpCode = idpCode,
                    nonce = nonce,
                    keyringPk = captured["keyring_pk"]!!,
                    subkey = subkey,
                )
                assertTrue(
                    flowManager.deliverCallback(
                        rawUri = "$redirectUri?code=$idpCode&state=${captured["state"]}" +
                            "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$testKeyringVersion",
                        allowLoopbackHttp = true,
                    ).await(),
                )
                val ready = flowManager.events.value as VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange
                val (seedRef, khRef) = flowManager.activeSensitiveBuffersForTest()
                assertTrue(seedRef!!.any { it != 0.toByte() })
                assertTrue(khRef!!.any { it != 0.toByte() })

                val bindingEntered = CountDownLatch(1)
                val bindingResume = CountDownLatch(1)
                onBindingEntered = {
                    bindingEntered.countDown()
                    bindingResume.await(5, TimeUnit.SECONDS)
                }
                val stalledFuture = worker.submit<VaultKeyringFlowManager.UnlockWithKeyringOutcome> {
                    flowManager.completeKeyringUnlock(
                        accessToken = testJwt(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = ready.flowEpoch,
                        generateFirstOpenKeys = { error("not first open") },
                    )
                }
                assertTrue(bindingEntered.await(5, TimeUnit.SECONDS))

                // Advance monotonic clock past TTL while completeKeyringUnlock is STILL blocked.
                monoMs += 100L
                val deadline = System.currentTimeMillis() + 3_000L
                while ((seedRef.any { it != 0.toByte() } || khRef.any { it != 0.toByte() }) &&
                    System.currentTimeMillis() < deadline
                ) {
                    kotlinx.coroutines.delay(15L)
                }
                assertTrue(
                    seedRef.all { it == 0.toByte() },
                    "Active completion expiry timer must zero seed even while network call is blocked",
                )
                assertTrue(
                    khRef.all { it == 0.toByte() },
                    "Active completion expiry timer must zero fragment kh even while network call is blocked",
                )

                bindingResume.countDown()
                val outcome = stalledFuture.get(5, TimeUnit.SECONDS)
                assertTrue(
                    outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed &&
                        outcome.code == VaultKeyringErrorCode.SEED_MISSING,
                )
                assertFalse(accountStore.hasKeyringWrap(testVaultUserUuid))
                onBindingEntered = null
            }
        } finally {
            worker.shutdownNow()
            server.stop(0)
            serverExecutor.shutdownNow()
        }
    }

    private fun testJwt(subject: String): String {
        val header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"RS256","typ":"JWT"}""".toByteArray(StandardCharsets.UTF_8))
        val payload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"sub":"$subject"}""".toByteArray(StandardCharsets.UTF_8))
        return "$header.$payload.test-sig"
    }

    private fun sealHandoffForTest(
        issuer: String,
        redirectUri: String,
        idpCode: String,
        nonce: String,
        keyringPk: String,
        subkey: ByteArray,
    ): String {
        val binding = VaultKeyringBinding(
            handoffExpected = true,
            issuer = issuer,
            orgId = testOrgId,
            userId = testKyUserId,
            clientId = "kyvault",
            redirectUri = redirectUri,
            code = idpCode,
            nonce = nonce,
            keyringPk = keyringPk,
        )
        val (info, aad) = VaultCanonicalTranscript.handoffTranscript(binding, 1, testKeyringVersion)
        val pubKey = VaultXWing.parsePublicKey(
            VaultKeyringProtocol.decodeStrictBase64UrlNoPad(keyringPk)!!,
        )
        return VaultKeyringProtocol.encodeBase64UrlNoPad(VaultXWing.seal(pubKey, info, aad, subkey))
    }

    private fun enc(v: String): String = URLEncoder.encode(v, StandardCharsets.UTF_8.name())

    private fun sendJson(ex: HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private class FakeKeyStoreBackend : VaultUserKeyStore.KeyStoreBackend {
        private val keys = mutableMapOf<String, SecretKey>()

        override fun getKey(alias: String): SecretKey? = keys[alias]

        override fun generateKey(alias: String): SecretKey {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            keys[alias] = key
            return key
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }

        override fun createEncryptCipher(key: SecretKey): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

        override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
    }

    private class InMemorySharedPreferences(
        private val failCommits: Boolean = false,
    ) : SharedPreferences {
        private val map = linkedMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (failCommits) return false
                if (clearAll) map.clear()
                pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
                return true
            }
            override fun apply() {
                commit()
            }
        }
    }
}
