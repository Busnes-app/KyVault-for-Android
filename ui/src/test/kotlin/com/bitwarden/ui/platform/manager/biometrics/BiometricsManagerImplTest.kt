package com.bitwarden.ui.platform.manager.biometrics

import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.bitwarden.core.data.manager.biometrics.BiometricsSupportManager
import com.bitwarden.ui.platform.base.BaseRobolectricTest
import com.bitwarden.ui.platform.manager.biometrics.model.BiometricsConfig
import com.bitwarden.ui.platform.resource.BitwardenString
import io.mockk.EqMatcher
import io.mockk.FunctionMatcher
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkConstructor
import io.mockk.runs
import io.mockk.unmockkConstructor
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.robolectric.Robolectric
import java.util.concurrent.Executor
import javax.crypto.Cipher

class BiometricsManagerImplTest : BaseRobolectricTest() {
    private val activity = Robolectric.buildActivity(FragmentActivity::class.java).get()
    private val supportManager = mockk<BiometricsSupportManager> {
        every { getBiometricsAuthenticators(isDeviceCredentialAllowed = true) } returns
            (Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
        every { isUserVerificationSupported } returns true
    }
    private val manager = BiometricsManagerImpl(
        activity = activity,
        config = BiometricsConfig(
            promptTitleRes = BitwardenString.cancel,
            biometricsPromptDescriptionRes = BitwardenString.biometrics_direction,
            isDeviceCredentialAllowedForBiometrics = false,
        ),
        biometricsSupportManager = supportManager,
    )
    private val ends = mutableListOf<String>()
    private lateinit var callback: BiometricPrompt.AuthenticationCallback

    @Before
    fun setup() {
        mockkConstructor(BiometricPrompt::class)
        // One set of matchers, so that both stubs belong to the same prompt.
        val matchers = arrayOf(
            EqMatcher(activity),
            FunctionMatcher<Executor>({ true }, Executor::class),
            FunctionMatcher<BiometricPrompt.AuthenticationCallback>(
                { callback = it; true },
                BiometricPrompt.AuthenticationCallback::class,
            ),
        )
        every { constructedWith<BiometricPrompt>(*matchers).authenticate(any(), any()) } just runs
        every { constructedWith<BiometricPrompt>(*matchers).authenticate(any()) } just runs
    }

    @After
    fun tearDown() {
        unmockkConstructor(BiometricPrompt::class)
    }

    @Test
    fun `closing a prompt that accepts the device PIN is a cancel and not an error`() {
        manager.promptBiometrics(
            onSuccess = { ends += "success" },
            onCancel = { ends += "cancel" },
            onLockOut = { ends += "lockout" },
            onError = { ends += "error" },
            cipher = mockk<Cipher>(),
            isDeviceCredentialAllowed = true,
        )

        callback.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "")
        callback.onAuthenticationError(BiometricPrompt.ERROR_CANCELED, "")
        callback.onAuthenticationError(BiometricPrompt.ERROR_LOCKOUT, "")

        assertEquals(listOf("cancel", "error", "lockout"), ends)
    }

    @Test
    fun `closing a user verification is reported as before`() {
        manager.promptUserVerification(
            onSuccess = { ends += "success" },
            onCancel = { ends += "cancel" },
            onLockOut = { ends += "lockout" },
            onError = { ends += "error" },
            onNotSupported = { ends += "not supported" },
        )

        callback.onAuthenticationError(BiometricPrompt.ERROR_USER_CANCELED, "")

        assertEquals(listOf("error"), ends)
    }
}
