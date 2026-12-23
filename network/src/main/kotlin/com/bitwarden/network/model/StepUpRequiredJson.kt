package com.bitwarden.network.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * The part of an error response with which Krotri Vault's server asks for a second confirmation.
 */
@Serializable
internal data class StepUpRequiredJson(
    @SerialName("kyStepUp")
    val kyStepUp: JsonObject,
)
