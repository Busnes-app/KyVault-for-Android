package com.x8bit.bitwarden.ky.keyring

import android.content.Intent
import android.net.Uri
import com.sun.net.httpserver.HttpServer
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.MainActivity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicLong

/**
 * Callback isolation tests verifying [VaultKeyringCallbackActivity] and
 * [VaultKeyringFlowManager.deliverCallback] reject unsolicited, post-process-death, forged,
 * wrong-host, wrong-path, wrong-scheme, expired, and replayed callbacks without launching
 * [MainActivity] or mutating flow state.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], application = android.app.Application::class)
class VaultKeyringCallbackActivityTest {

    private lateinit var tempDir: java.io.File
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var issuerOrigin: String
    private val clockMs = AtomicLong(1_000_000L)
    private var lastState: String = ""

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("callback-activity-test").toFile()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port = server.address.port
        origin = "http://127.0.0.1:$port"
        issuerOrigin = "http://127.0.0.1:$port"

        server.createContext("/identity/connect/native/start") { ex ->
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val pk = extractJsonString(body, "keyring_pk")
            val cc = extractJsonString(body, "code_challenge")
            val state = extractJsonString(body, "state")
            lastState = state
            val redirectUri = "$origin${VaultKeyringProtocol.CALLBACK_PATH}"
            val authUrl = "$issuerOrigin/oauth/authorize" +
                "?client_id=kyvault" +
                "&redirect_uri=${encodeUrl(redirectUri)}" +
                "&code_challenge=${encodeUrl(cc)}" +
                "&code_challenge_method=S256" +
                "&prompt=login&max_age=0" +
                "&keyring_pk=${encodeUrl(pk)}" +
                "&state=${encodeUrl(state)}"
            val resp = """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}"""
                .toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }

        server.createContext("/identity/connect/native/exchange") { ex ->
            val body = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            val state = extractJsonString(body, "state")
            val resp = """{"code":"vault-code-live","state":"$state"}"""
                .toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.stop(0)
        tempDir.deleteRecursively()
    }

    @Suppress("MaxLineLength")
    @Test
    fun `unsolicited callback after simulated process death is rejected and does not launch MainActivity`() {
        val originalManager = newFlowManager(
            hostedHost = "vault.krotri.app",
            hostedOrigin = "https://vault.krotri.app",
        )
        // Simulate starting a flow in process 1, then process death -> fresh FlowManager.
        val fakeCallbackUri = "https://vault.krotri.app/auth/android/callback" +
            "?code=stale-code&state=dead-process-state#kh=AAAA&kv=1&kr=1"
        val freshManagerAfterDeath = newFlowManager(
            hostedHost = "vault.krotri.app",
            hostedOrigin = "https://vault.krotri.app",
        )
        assertTrue(originalManager !== freshManagerAfterDeath)

        val accepted = runBlocking {
            freshManagerAfterDeath.deliverCallback(fakeCallbackUri).await()
        }
        assertFalse(accepted)
        assertEquals(VaultKeyringFlowManager.FlowEvent.Idle, freshManagerAfterDeath.events.value)

        // Drive VaultKeyringCallbackActivity directly with the stale post-death Intent.
        val activity = launchCallbackActivityWith(
            manager = freshManagerAfterDeath,
            rawUri = fakeCallbackUri,
        )
        assertNull(shadowOf(activity).nextStartedActivity)
        assertTrue(activity.isFinishing)
        assertNull(activity.intent.data)
        assertEquals(VaultKeyringFlowManager.FlowEvent.Idle, freshManagerAfterDeath.events.value)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `forged, wrong-host, wrong-path, wrong-scheme, expired, and replayed callbacks are all rejected`() =
        runBlocking {
            val manager = newFlowManager(hostedHost = "127.0.0.1", hostedOrigin = origin)
            manager.startNativeFlow(allowLoopbackHttp = true)
            val liveState = lastState

            val badCallbacks = listOf(
                // Forged state
                "$origin/auth/android/callback?code=c1&state=wrong-state",
                // Wrong host
                "https://evil.example.com/auth/android/callback?code=c1&state=$liveState",
                // Wrong path
                "$origin/auth/wrong/callback?code=c1&state=$liveState",
                // Wrong scheme when allowLoopbackHttp = false (production rule)
                "http://vault.krotri.app/auth/android/callback?code=c1&state=$liveState",
                // Custom scheme
                "krotri://vault.krotri.app/auth/android/callback?code=c1&state=$liveState",
            )
            for (badUri in badCallbacks) {
                assertFalse(
                    "Bad callback should be rejected: $badUri",
                    manager.deliverCallback(badUri, allowLoopbackHttp = false).await(),
                )
            }
            // Live pending flow must remain intact after rejected callback attempts.
            assertEquals(VaultKeyringFlowManager.FlowEvent.Idle, manager.events.value)

            // Now deliver a valid callback -> accepted once; replaying the exact same URI fails.
            val validUri = "$origin/auth/android/callback?code=live-code&state=$liveState"
            assertTrue(manager.deliverCallback(validUri, allowLoopbackHttp = true).await())
            assertTrue(
                manager.events.value is VaultKeyringFlowManager.FlowEvent.ReadyForTokenExchange,
            )

            // Replay must be rejected.
            assertFalse(manager.deliverCallback(validUri, allowLoopbackHttp = true).await())

            // Start a second flow and advance monotonic clock past 18-minute TTL -> rejected.
            manager.startNativeFlow(allowLoopbackHttp = true)
            val expiredState = lastState
            clockMs.addAndGet(VaultKeyringProtocol.SEED_TTL_MS + 1L)
            val expiredUri = "$origin/auth/android/callback?code=late&state=$expiredState"
            assertFalse(manager.deliverCallback(expiredUri, allowLoopbackHttp = true).await())
        }

    @Suppress("MaxLineLength")
    @Test
    fun `callback activity scrubs intent URI and only starts MainActivity when flow manager accepts`() {
        if (!BuildConfig.IS_HOSTED_BRAND) {
            // Non-hosted ky builds unconditionally refuse callbacks and never launch MainActivity.
            val manager = newFlowManager(
                hostedHost = "vault.krotri.app",
                hostedOrigin = "https://vault.krotri.app",
            )
            val activity = launchCallbackActivityWith(
                manager = manager,
                rawUri = "https://vault.krotri.app/auth/android/callback?code=x&state=y#kh=SECRET",
            )
            assertNull(shadowOf(activity).nextStartedActivity)
            assertNull(activity.intent.data)
            assertTrue(activity.isFinishing)
            return
        }

        // Unmatched callback -> does NOT start MainActivity, scrubs Intent data.
        val manager = newFlowManager(
            hostedHost = "vault.krotri.app",
            hostedOrigin = "https://vault.krotri.app",
        )
        val rejectedActivity = launchCallbackActivityWith(
            manager = manager,
            rawUri = "https://vault.krotri.app/auth/android/callback?code=x&state=forged#kh=SECRET",
        )
        assertNull(shadowOf(rejectedActivity).nextStartedActivity)
        assertNull(rejectedActivity.intent.data)
        assertTrue(rejectedActivity.isFinishing)
    }

    private fun launchCallbackActivityWith(
        manager: VaultKeyringFlowManager,
        rawUri: String,
    ): VaultKeyringCallbackActivity {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUri))
        val controller = Robolectric.buildActivity(VaultKeyringCallbackActivity::class.java, intent)
        val activity = controller.get()
        activity.keyringFlowManager = manager
        // Exercise onNewIntent path directly to avoid Hilt Application requirement in Robolectric.
        val method = VaultKeyringCallbackActivity::class.java.getDeclaredMethod(
            "handleIncomingIntent",
            Intent::class.java,
        )
        method.isAccessible = true
        method.invoke(activity, intent)
        // Drain Robolectric main looper so lifecycleScope.launch completes.
        shadowOf(android.os.Looper.getMainLooper()).idle()
        return activity
    }

    private fun newFlowManager(
        hostedHost: String,
        hostedOrigin: String,
    ): VaultKeyringFlowManager {
        val prefs = InMemoryPrefs()
        val accountStore = VaultKeyringAccountStore(
            prefs = prefs,
            packageName = "org.kysecurity.vault",
        )
        val userKeyStore = VaultUserKeyStore(
            recordDir = tempDir,
            isDeviceSecure = { true },
            keyStoreBackend = FakeBackend(),
        )
        return VaultKeyringFlowManager(
            lifecycleGate = VaultKeyringLifecycleGate(),
            apiClient = VaultKeyringApiClient(),
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            elapsedRealtimeMs = { clockMs.get() },
            isHostedBrand = true,
            hostedVaultOrigin = hostedOrigin,
            hostedVaultHost = hostedHost,
            hostedIssuerOrigin = issuerOrigin,
        )
    }

    private fun extractJsonString(json: String, key: String): String =
        Regex(""""$key"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.get(1) ?: ""

    private fun encodeUrl(raw: String): String =
        java.net.URLEncoder.encode(raw, StandardCharsets.UTF_8.name())

    private class FakeBackend : VaultUserKeyStore.KeyStoreBackend {
        private val keys = mutableMapOf<String, javax.crypto.SecretKey>()
        private val rnd = SecureRandom()
        override fun getKey(alias: String): javax.crypto.SecretKey? = keys[alias]
        override fun generateKey(alias: String): javax.crypto.SecretKey {
            val raw = ByteArray(32).also { rnd.nextBytes(it) }
            return javax.crypto.spec.SecretKeySpec(raw, "AES").also { keys[alias] = it }
        }
        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }
        override fun createEncryptCipher(key: javax.crypto.SecretKey): javax.crypto.Cipher {
            val iv = ByteArray(12).also { rnd.nextBytes(it) }
            return javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(
                    javax.crypto.Cipher.ENCRYPT_MODE,
                    key,
                    javax.crypto.spec.GCMParameterSpec(128, iv),
                )
            }
        }
        override fun createDecryptCipher(
            key: javax.crypto.SecretKey,
            iv: ByteArray,
        ): javax.crypto.Cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(
                javax.crypto.Cipher.DECRYPT_MODE,
                key,
                javax.crypto.spec.GCMParameterSpec(128, iv),
            )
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
