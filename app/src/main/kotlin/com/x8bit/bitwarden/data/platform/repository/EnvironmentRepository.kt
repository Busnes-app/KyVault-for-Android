package com.x8bit.bitwarden.data.platform.repository

import com.bitwarden.data.repository.model.Environment
import kotlinx.coroutines.flow.StateFlow

/**
 * Provides an API for observing and modifying environment state.
 */
interface EnvironmentRepository {
    /**
     * The currently set environment.
     */
    var environment: Environment

    /**
     * The server stored for the active account, whatever is selected for adding another account.
     * Everything that belongs to the open vault uses this. Without an account it is [environment].
     */
    val activeAccountEnvironment: Environment

    /**
     * Emits updates that track [environment].
     */
    val environmentStateFlow: StateFlow<Environment>

    /**
     * Initializes the [EnvironmentRepository].
     */
    fun initialize()

    /**
     * Stores the [environment] a registration started on for the given [userEmail].
     */
    fun saveEnvironmentForEmail(userEmail: String, environment: Environment)

    /**
     * Loads the environment for the given [userEmail].
     * returns boolean indicates if the load was successful
     */
    fun loadEnvironmentForEmail(userEmail: String): Boolean
}
