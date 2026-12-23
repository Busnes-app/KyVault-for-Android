package com.x8bit.bitwarden.ky.signin

import androidx.lifecycle.SavedStateHandle
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SignInEnvironmentTest {

    @Test
    fun `getOrSaveSignInEnvironment should restore the first environment with every field`() {
        listOf(
            Environment.Prod.Us,
            Environment.Prod.Eu,
            Environment.Prod.FedRamp,
            Environment.SelfHosted(
                environmentUrlData = EnvironmentUrlDataJson(
                    base = "https://started.example",
                    keyUri = "cert://ANDROID_KEY_STORE/alias",
                    api = "https://api.started.example",
                    identity = "https://identity.started.example",
                    icon = "https://icons.started.example",
                    notifications = "https://notifications.started.example",
                    webVault = "https://vault.started.example",
                    events = "https://events.started.example",
                ),
            ),
        )
            .forEach { environment ->
                val savedStateHandle = SavedStateHandle()
                assertEquals(
                    environment,
                    savedStateHandle.getOrSaveSignInEnvironment { environment },
                )

                assertEquals(
                    environment,
                    savedStateHandle.recreate().getOrSaveSignInEnvironment {
                        error("Must not read the selected environment again.")
                    },
                )
            }
    }
}

/**
 * Returns a new handle with only the saved values, as after the process was recreated.
 */
fun SavedStateHandle.recreate(): SavedStateHandle =
    SavedStateHandle(this.keys().associateWith { this.get<Any?>(it) })
