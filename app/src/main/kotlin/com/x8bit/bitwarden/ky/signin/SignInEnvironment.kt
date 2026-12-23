package com.x8bit.bitwarden.ky.signin

import androidx.lifecycle.SavedStateHandle
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.toEnvironmentUrls
import kotlinx.serialization.json.Json

private const val KEY_SIGN_IN_ENVIRONMENT = "signInEnvironment"

/**
 * Returns the server the sign-in on this screen started on.
 *
 * The first call saves the server returned by [selectedEnvironment]. Every later call, including
 * after the process was recreated, returns that saved server even if another one is selected.
 */
fun SavedStateHandle.getOrSaveSignInEnvironment(
    selectedEnvironment: () -> Environment,
): Environment = this
    .get<String>(KEY_SIGN_IN_ENVIRONMENT)
    ?.let { Json.decodeFromString<EnvironmentUrlDataJson>(it).toEnvironmentUrls() }
    ?: selectedEnvironment().also {
        this[KEY_SIGN_IN_ENVIRONMENT] = Json.encodeToString(it.environmentUrlData)
    }
