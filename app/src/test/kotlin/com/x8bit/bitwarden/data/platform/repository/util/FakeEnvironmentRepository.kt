package com.x8bit.bitwarden.data.platform.repository.util

import com.bitwarden.data.repository.model.Environment
import com.x8bit.bitwarden.data.platform.repository.EnvironmentRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * A faked implementation of [EnvironmentRepository] based on in-memory caching.
 */
class FakeEnvironmentRepository : EnvironmentRepository {

    override fun initialize() = Unit

    override var environment: Environment
        get() = mutableEnvironmentStateFlow.value
        set(value) {
            mutableEnvironmentStateFlow.value = value
        }
    var storedAccountEnvironment: Environment? = null
    override val activeAccountEnvironment: Environment
        get() = storedAccountEnvironment ?: environment
    override val environmentStateFlow: StateFlow<Environment>
        get() = mutableEnvironmentStateFlow.asStateFlow()

    override fun saveEnvironmentForEmail(userEmail: String, environment: Environment) = Unit

    override fun loadEnvironmentForEmail(userEmail: String): Boolean = true

    private val mutableEnvironmentStateFlow = MutableStateFlow<Environment>(Environment.Prod.Us)
}
