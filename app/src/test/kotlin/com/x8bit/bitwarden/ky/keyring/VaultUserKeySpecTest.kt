package com.x8bit.bitwarden.ky.keyring

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Spec test A2: every use of the key asks the person again, by fingerprint or device lock. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], application = android.app.Application::class)
class VaultUserKeySpecTest {

    @Test
    fun `A2 the key asks for the fingerprint or the device lock on every use`() {
        listOf(true, false).forEach { strongBox ->
            val spec = VaultUserKeyStore.AndroidKeyStoreBackend.buildSpec("alias", strongBox)
            assertTrue(spec.isUserAuthenticationRequired)
            assertEquals(0, spec.userAuthenticationValidityDurationSeconds)
            assertEquals(
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                spec.userAuthenticationType,
            )
            assertTrue(spec.isUnlockedDeviceRequired)
            assertTrue(spec.isRandomizedEncryptionRequired)
            assertEquals(strongBox, spec.isStrongBoxBacked)
        }
    }
}
