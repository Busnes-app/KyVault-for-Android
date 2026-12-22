package com.bitwarden.network.interceptor

/**
 * OkHttp request tag identifying the account whose token is carried by the request so routing
 * always resolves against that account's server configuration.
 */
internal data class AuthenticatedUserIdTag(
    val userId: String,
)

/**
 * OkHttp request tag carrying an explicit service base URL captured for an in-progress sign-in
 * request before the account is persisted.
 */
internal data class ExplicitBaseUrlTag(
    val baseUrl: String,
)
