package com.bitwarden.network.interceptor

/**
 * OkHttp request tag identifying the account whose token is carried by the request so routing
 * always resolves against that account's server configuration. A request can also set it before it is
 * sent: it then uses that account's token, whichever account is active by that time.
 */
internal data class AuthenticatedUserIdTag(
    val userId: String,
)

/**
 * OkHttp request tag carrying an explicit service base URL captured for an in-progress sign-in
 * request before the account is persisted. A `null` [baseUrl] means that server has no URL for this
 * service, so the request fails instead of going to whichever server is currently selected.
 */
internal data class ExplicitBaseUrlTag(
    val baseUrl: String?,
)
