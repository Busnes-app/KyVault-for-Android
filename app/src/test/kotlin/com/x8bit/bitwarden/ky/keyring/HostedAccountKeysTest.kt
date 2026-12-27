package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.model.AccountKeysJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HostedAccountKeysTest {
    private val json = Json { ignoreUnknownKeys = true }

    private val complete: AccountKeysJson = json.decodeFromString(testAccountKeysJson("7.private"))

    @Test
    fun `account keys made by the real SDK are a complete V2 state`() {
        val raw = checkNotNull(javaClass.getResource("/v2_account_vectors.json")).readText()
        val vectors = json.parseToJsonElement(raw).jsonObject.getValue("accountKeys")
        val state = json
            .decodeFromJsonElement(AccountKeysJson.serializer(), vectors)
            .toCompleteV2StateOrNull()

        val keyPair = vectors.jsonObject.getValue("publicKeyEncryptionKeyPair").jsonObject
        assertEquals(keyPair.getValue("wrappedPrivateKey").jsonPrimitive.content, state?.privateKey)
        assertEquals(
            keyPair.getValue("signedPublicKey").jsonPrimitive.content,
            state?.signedPublicKey,
        )
    }

    @Test
    fun `complete account keys become the matching V2 state`() {
        assertEquals(testV2State("7.private"), complete.toCompleteV2StateOrNull())
    }

    @Test
    fun `missing or partial account keys are no state at all`() {
        val keyPair = complete.publicKeyEncryptionKeyPair
        val signature = checkNotNull(complete.signatureKeyPair)
        val security = checkNotNull(complete.securityState)
        listOf(
            null,
            complete.copy(signatureKeyPair = null),
            complete.copy(securityState = null),
            complete.copy(publicKeyEncryptionKeyPair = keyPair.copy(signedPublicKey = null)),
            complete.copy(publicKeyEncryptionKeyPair = keyPair.copy(signedPublicKey = "")),
            complete.copy(publicKeyEncryptionKeyPair = keyPair.copy(wrappedPrivateKey = "")),
            complete.copy(publicKeyEncryptionKeyPair = keyPair.copy(publicKey = " ")),
            complete.copy(signatureKeyPair = signature.copy(wrappedSigningKey = "")),
            complete.copy(signatureKeyPair = signature.copy(verifyingKey = "")),
            complete.copy(securityState = security.copy(securityState = "")),
            complete.copy(securityState = security.copy(securityVersion = 1)),
            complete.copy(securityState = security.copy(securityVersion = 3)),
        ).forEach { assertNull(it.toCompleteV2StateOrNull(), "$it") }
    }

    @Test
    fun `a keyring account requires V2 account keys and an unknown one does not`() {
        val authDiskSource = FakeAuthDiskSource()
        assertFalse(authDiskSource.requiresV2AccountKeys(userId = "user"))
        authDiskSource.storeKeyringAccountProvenance("user", true)
        assertTrue(authDiskSource.requiresV2AccountKeys(userId = "user"))
    }

    @Test
    fun `only the hosted server of the brand requires V2 account keys`() {
        assertFalse(
            Environment
                .SelfHosted(EnvironmentUrlDataJson(base = "https://vault.example.com"))
                .requiresV2AccountKeys(),
        )
        assertEquals(
            KyBrandConfig.isKrotriBrand,
            KyBrandConfig.defaultEnvironment().requiresV2AccountKeys(),
        )
    }
}
