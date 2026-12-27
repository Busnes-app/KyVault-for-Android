package com.x8bit.bitwarden.ky.keyring

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.security.GeneralSecurityException

/**
 * Unit tests for Vault Android Wave 3 keyring protocol primitives:
 * - Spec §7.9 Test A4: refresh classifier table test (only `invalid_grant` is a refusal).
 * - Spec §2.2 / §7.3: 102-byte `keyring/1` user-key envelope round-trip & AAD binding.
 * - Spec §7.4: 98-byte cached Keystore record format & canonical AAD.
 */
class VaultKeyringPrimitivesTest {

    @Test
    fun `authorize URL is accepted only for a fresh sign-in`() {
        fun check(query: String) = VaultKeyringProtocol.assertNativeAuthorizeUrl(
            rawUrl = "https://id.example/oauth/authorize?client_id=kyvault" +
                "&redirect_uri=https%3A%2F%2Fvault.example%2Fauth%2Fandroid%2Fcallback" +
                "&state=state&code_challenge=challenge&code_challenge_method=S256" +
                "&keyring_pk=pk$query",
            expectedIssuerOrigin = "https://id.example",
            expectedRedirectUri = "https://vault.example/auth/android/callback",
            expectedKeyringPk = "pk",
            expectedCodeChallenge = "challenge",
            expectedState = "state",
        )

        check("&prompt=login&max_age=0")
        listOf(
            "",
            "&prompt=login",
            "&max_age=0",
            "&prompt=login&max_age=60",
            "&prompt=consent&max_age=0",
            "&prompt=login%20none&max_age=0",
            "&prompt=login&prompt=none&max_age=0",
            "&prompt=login&max_age=0&max_age=60",
        ).forEach { query ->
            val error = assertThrows(VaultKeyringException::class.java) { check(query) }
            assertEquals(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, error.code, query)
        }
    }

    @Test
    fun `A4 only an HTTP 400 invalid_grant is a refusal or an end and every other answer an outage`() {
        val refused = listOf(
            """{"error":"invalid_grant"}""",
            """{"error":"invalid_grant","ky_error":""}""",
            """{"error":"invalid_grant","ky_error":"signed_out"}""",
            """{"error":"invalid_grant","ky_error":"DEVICE_REVOKED"}""",
            """{"error":"invalid_grant","ky_error":"device_revoked "}""",
            """{"error":"invalid_grant","ky_error":["device_revoked"]}""",
            """{"error":"invalid_grant","ky_error":"SESSION_EXPIRED"}""",
            """{"error":"invalid_grant","ky_error":"session_expired "}""",
            """{"error":"invalid_grant","ky_error":"future_code"}""",
            """{"error":"invalid_grant","ky_error":123}""",
        )
        for (body in refused) {
            assertEquals(
                VaultRefreshTierClassifier.Tier.REFUSED,
                VaultRefreshTierClassifier.classify(400, body),
                "Body $body must be a refusal",
            )
        }
        assertEquals(
            VaultRefreshTierClassifier.Tier.SUSPENDED,
            VaultRefreshTierClassifier.classify(
                400,
                """{"error":"invalid_grant","ky_error":"org_not_active"}""",
            ),
        )
        assertEquals(
            VaultRefreshTierClassifier.Tier.ENDED,
            VaultRefreshTierClassifier.classify(
                400,
                """{"error":"invalid_grant","ky_error":"device_revoked"}""",
            ),
        )
        assertEquals(
            VaultRefreshTierClassifier.Tier.EXPIRED,
            VaultRefreshTierClassifier.classify(
                400,
                """{"error":"invalid_grant","ky_error":"session_expired"}""",
            ),
        )

        val unreadable = listOf(
            null,
            "",
            "not-json",
            "[]",
            "{}",
            """{"error":{"code":"invalid_grant"}}""",
            """{"error":"invalid_request","ky_error":"session_expired"}""",
            """{"error":"invalid_request","ky_error":"device_revoked"}""",
        )
        for (body in unreadable) {
            assertEquals(
                VaultRefreshTierClassifier.Tier.UNAVAILABLE,
                VaultRefreshTierClassifier.classify(400, body),
                "Body $body must be an outage",
            )
        }
        for (status in listOf(null) + (200..599).filter { it != 400 }) {
            assertEquals(
                VaultRefreshTierClassifier.Tier.UNAVAILABLE,
                VaultRefreshTierClassifier.classify(
                    status,
                    """{"error":"invalid_grant","ky_error":"device_revoked"}""",
                ),
                "HTTP $status must be an outage",
            )
        }
    }

    @Test
    fun `classifyParsed compares exact values only`() {
        val specialPairs = listOf(
            """invalid_grant","ky_error":"session_expired""" to null,
            """err\"\\☃""" to "session_expired",
        )
        for ((err, kyErr) in specialPairs) {
            assertEquals(
                VaultRefreshTierClassifier.Tier.UNAVAILABLE,
                VaultRefreshTierClassifier.classifyParsed(400, err, kyErr),
            )
        }
        for (kyErr in listOf("""session_expired\"\\é""", "session_expired\u0000")) {
            assertEquals(
                VaultRefreshTierClassifier.Tier.REFUSED,
                VaultRefreshTierClassifier.classifyParsed(400, "invalid_grant", kyErr),
            )
        }
    }

    @Test
    fun `keyring v1 envelope is 102 bytes and opens only under matching org, user, and version`() {
        val subkey = ByteArray(32) { (it + 1).toByte() }
        val userKey = ByteArray(69) { (0xA0 + it).toByte() }
        val envelope = KeyringUserKeyEnvelope.seal(
            subkey = subkey,
            userKey = userKey,
            orgId = "org-123",
            userId = "user-456",
            keyVersion = 2,
        )
        assertEquals(102, envelope.size)
        assertEquals(0x01.toByte(), envelope[0])
        assertEquals(0x00.toByte(), envelope[1])
        assertEquals(0x00.toByte(), envelope[2])
        assertEquals(0x00.toByte(), envelope[3])
        assertEquals(0x02.toByte(), envelope[4])
        assertEquals(
            "vault/keyring-wrap/v1\u0000org-123\u0000user-456\u0000user-key\u00002",
            KeyringUserKeyEnvelope.wrapInfo("org-123", "user-456", 2).decodeToString(),
        )

        val opened = KeyringUserKeyEnvelope.open(
            subkey = subkey,
            envelope = envelope,
            orgId = "org-123",
            userId = "user-456",
            keyVersion = 2,
        )
        assertArrayEquals(userKey, opened)

        // Wrong org_id, user_id, key_version, or subkey must fail authentication.
        assertThrows(GeneralSecurityException::class.java) {
            KeyringUserKeyEnvelope.open(subkey, envelope, "org-other", "user-456", 2)
        }
        assertThrows(GeneralSecurityException::class.java) {
            KeyringUserKeyEnvelope.open(subkey, envelope, "org-123", "user-other", 2)
        }
        assertThrows(GeneralSecurityException::class.java) {
            KeyringUserKeyEnvelope.open(subkey, envelope, "org-123", "user-456", 3)
        }
        val wrongSubkey = subkey.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertThrows(GeneralSecurityException::class.java) {
            KeyringUserKeyEnvelope.open(wrongSubkey, envelope, "org-123", "user-456", 2)
        }
    }

    @Test
    fun `cached user key record format is 98 bytes with exact canonical AAD`() {
        val scope = VaultUserKeyRecordFormat.Scope(
            packageName = "org.kysecurity.vault",
            issuer = "https://id.krotri.app",
            orgId = "org-1",
            userId = "sub-1",
            vaultUserUuid = "uuid-1",
            keyVersion = 1,
        )
        assertEquals(
            """["ky-android-vault-user-key/2","org.kysecurity.vault","https://id.krotri.app",""" +
                """"org-1","sub-1","uuid-1",1]""",
            scope.canonicalAad().decodeToString(),
        )
        val iv = ByteArray(12) { it.toByte() }
        val ctAndTag = ByteArray(85) { (it + 10).toByte() }
        val encoded = VaultUserKeyRecordFormat.encode(iv, ctAndTag)
        assertEquals(98, encoded.size)
        val parsed = VaultUserKeyRecordFormat.decode(encoded)
        assertNotNull(parsed)
        assertArrayEquals(iv, parsed!!.iv)
        assertArrayEquals(ctAndTag, parsed.ciphertextAndTag)
        assertNull(VaultUserKeyRecordFormat.decode(encoded.copyOf().also { it[0] = 0x01 }))
        // The record of the former 64-byte key.
        assertNull(VaultUserKeyRecordFormat.decode(ByteArray(93).also { it[0] = 0x01 }))
        assertNull(VaultUserKeyRecordFormat.decode(ByteArray(10)))
    }

    @Test
    fun `xwing private key wipe zeroes seed copy, drops keyPair, and rejects subsequent open`() {
        val seed = ByteArray(32) { (it + 1).toByte() }
        val privateKey = VaultXWing.fromSeed(seed)
        val seedRef = privateKey.seedRefForTest()
        assertEquals(32, seedRef.size)
        assertEquals(false, seedRef.all { it == 0.toByte() })
        assertNotNull(privateKey.keyPairForTest())

        val sealed = VaultXWing.seal(
            privateKey.publicKey,
            info = "info".toByteArray(),
            aad = "aad".toByteArray(),
            plaintext = ByteArray(32) { 0x42 },
        )

        privateKey.wipe()

        assertEquals(true, seedRef.all { it == 0.toByte() })
        assertNull(privateKey.keyPairForTest())
        assertThrows(IllegalStateException::class.java) {
            VaultXWing.open(
                privateKey = privateKey,
                info = "info".toByteArray(),
                aad = "aad".toByteArray(),
                sealed = sealed,
            )
        }
    }

    @Test
    fun `json guard enforces payload byte limit, depth limit, and duplicate key rejection`() {
        // Valid payload passes
        VaultKeyringJsonGuard.validateJsonPayload(
            """{"code":"abc","state":"xyz","nested":{"k":1}}""",
        )

        // Oversized payload (> 256 KiB) rejected before parsing
        val oversized = "{\"a\":\"" + "x".repeat(VaultKeyringJsonGuard.MAX_API_JSON_BYTES) + "\"}"
        val sizeEx = assertThrows(VaultKeyringException::class.java) {
            VaultKeyringJsonGuard.validateJsonPayload(oversized)
        }
        assertEquals(VaultKeyringErrorCode.INVALID_TRANSCRIPT, sizeEx.code)

        // Nesting depth > 32 rejected for objects and arrays without stack overflow
        val deepObjects = """{"a":""".repeat(33) + "1" + "}".repeat(33)
        assertThrows(VaultKeyringException::class.java) {
            VaultKeyringJsonGuard.validateJsonPayload(deepObjects)
        }
        val malformedDeepObjects = "{".repeat(33) + "}".repeat(33)
        assertThrows(VaultKeyringException::class.java) {
            VaultKeyringJsonGuard.validateJsonPayload(malformedDeepObjects)
        }
        val veryDeepArrays = "[".repeat(5_000) + "]".repeat(5_000)
        assertThrows(VaultKeyringException::class.java) {
            VaultKeyringJsonGuard.validateJsonPayload(veryDeepArrays)
        }

        // Duplicate keys rejected in both orders and with unicode escapes
        val dupSamples = listOf(
            """{"code":"c","state":"expected","state":"other"}""",
            """{"code":"c","state":"other","state":"expected"}""",
            """{"code":"c","state":"expected","\u0073tate":"other"}""",
            """{"outer":{"a":1,"a":2}}""",
        )
        for (sample in dupSamples) {
            val dupEx = assertThrows(VaultKeyringException::class.java) {
                VaultKeyringJsonGuard.validateJsonPayload(sample)
            }
            assertEquals(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                dupEx.code,
                "Must reject: $sample",
            )
        }
    }

    @Test
    fun `jwt subject extractor validates structure, size, depth, and duplicate sub claims`() {
        fun makeJwt(payloadJson: String): String {
            val enc = java.util.Base64.getUrlEncoder().withoutPadding()
            val header = enc.encodeToString("""{"alg":"none"}""".toByteArray())
            val payload = enc.encodeToString(payloadJson.toByteArray())
            return "$header.$payload.sig"
        }

        assertEquals(
            "33333333-3333-4333-8333-333333333333",
            VaultKeyringJsonGuard.extractJwtSubjectOrNull(
                makeJwt("""{"sub":"33333333-3333-4333-8333-333333333333","exp":9999999999}"""),
            ),
        )
        assertNull(VaultKeyringJsonGuard.extractJwtSubjectOrNull("not-a-jwt"))
        assertNull(VaultKeyringJsonGuard.extractJwtSubjectOrNull(makeJwt("""{"sub":""}""")))
        assertNull(VaultKeyringJsonGuard.extractJwtSubjectOrNull(makeJwt("""{"sub":123}""")))
        assertNull(
            VaultKeyringJsonGuard.extractJwtSubjectOrNull(
                makeJwt("""{"sub":"user-a","sub":"user-b"}"""),
            ),
        )
        val hugePayload = "{\"sub\":\"u\",\"pad\":\"" +
            "a".repeat(VaultKeyringJsonGuard.MAX_JWT_PAYLOAD_BYTES) + "\"}"
        assertNull(VaultKeyringJsonGuard.extractJwtSubjectOrNull(makeJwt(hugePayload)))
        val deepPayload = "{\"sub\":\"u\",\"d\":" + "[".repeat(33) + "]".repeat(33) + "}"
        assertNull(VaultKeyringJsonGuard.extractJwtSubjectOrNull(makeJwt(deepPayload)))
    }
}
