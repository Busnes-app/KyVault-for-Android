package com.x8bit.bitwarden.ui.auth.feature.keyring

import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.bitwarden.ui.platform.manager.biometrics.BiometricsManager
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator
import com.x8bit.bitwarden.ui.platform.base.BitwardenComposeTest
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.slot
import io.mockk.verify
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.robolectric.shadows.ShadowToast
import javax.crypto.Cipher

class VaultKeyringBiometricCachePromptHostTest : BitwardenComposeTest() {
    private val cipher = mockk<Cipher>()
    private val state = MutableStateFlow<VaultKeyringSignInCoordinator.SignInState>(
        VaultKeyringSignInCoordinator.SignInState.Idle,
    )
    private val coordinator = mockk<VaultKeyringSignInCoordinator> {
        every { stateFlow } returns state
        every { skipBiometricCacheSave(any()) } just runs
        every { declineBiometricCacheSave(any()) } just runs
        every { commitBiometricCacheSave(any()) } returns true
    }
    private val success = slot<(cipher: Cipher) -> Unit>()
    private val cancel = slot<() -> Unit>()
    private val lockOut = slot<() -> Unit>()
    private val error = slot<() -> Unit>()
    private val biometricsManager = mockk<BiometricsManager> {
        // No fingerprint is enrolled; the PIN of the device is enough.
        every { isBiometricsSupported } returns false
        every { isUserVerificationSupported } returns true
        every {
            promptBiometrics(
                onSuccess = capture(success),
                onCancel = capture(cancel),
                onLockOut = capture(lockOut),
                onError = capture(error),
                cipher = cipher,
                isDeviceCredentialAllowed = true,
            )
        } just runs
    }

    @Before
    fun setUp() {
        setContent {
            VaultKeyringBiometricCachePromptHost(
                coordinator = coordinator,
                biometricsManager = biometricsManager,
            )
        }
    }

    @Test
    fun `not now caches nothing and is remembered`() {
        offer()
        composeTestRule.onNodeWithText("Not now").performClick()
        val shown = state.value as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
        verify(exactly = 1) { coordinator.declineBiometricCacheSave(shown) }
        assertNull(ShadowToast.getLatestToast())
        verify(exactly = 0) { coordinator.commitBiometricCacheSave(any()) }
    }

    @Test
    fun `a prompt that does not succeed caches nothing and says so`() {
        offer()
        composeTestRule.onNodeWithText("Enable").performClick()
        verify(exactly = 0) { coordinator.skipBiometricCacheSave(any()) }
        val shown = state.value as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
        cancel.captured()
        lockOut.captured()
        error.captured()
        verify(exactly = 3) { coordinator.skipBiometricCacheSave(shown) }
        verify(exactly = 0) { coordinator.declineBiometricCacheSave(any()) }
        assertEquals(3, ShadowToast.shownToastCount())
        assertEquals(DEVICE_UNLOCK_IS_OFF, ShadowToast.getTextOfLatestToast())
        verify(exactly = 0) { coordinator.commitBiometricCacheSave(any()) }
    }

    @Test
    fun `the device PIN is enough to save the key`() {
        offer()
        composeTestRule.onNodeWithText("Enable").performClick()
        val shown = state.value as VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
        success.captured(cipher)
        verify(exactly = 1) { coordinator.commitBiometricCacheSave(shown) }
        assertNull(ShadowToast.getLatestToast())
    }

    @Test
    fun `a key that could not be saved is reported`() {
        every { coordinator.commitBiometricCacheSave(any()) } returns false
        offer()
        composeTestRule.onNodeWithText("Enable").performClick()
        success.captured(cipher)
        assertEquals(DEVICE_UNLOCK_IS_OFF, ShadowToast.getTextOfLatestToast())
    }

    @Test
    fun `without a screen lock nothing is offered or cached`() {
        every { biometricsManager.isUserVerificationSupported } returns false
        offer()
        composeTestRule.onNodeWithText("Enable").assertDoesNotExist()
        verify { coordinator.skipBiometricCacheSave(any()) }
        verify(exactly = 0) { coordinator.commitBiometricCacheSave(any()) }
    }

    private fun offer() {
        state.value = VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave(
            userId = "user",
            cipher = cipher,
            sessionId = 1L,
        )
        composeTestRule.waitForIdle()
    }
}

private const val DEVICE_UNLOCK_IS_OFF =
    "Device unlock is off. You can switch it on in Account security."
