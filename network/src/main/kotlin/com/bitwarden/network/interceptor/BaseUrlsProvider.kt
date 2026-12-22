package com.bitwarden.network.interceptor

/**
 * Provides base URLs for different API groups.
 */
interface BaseUrlsProvider {
    /**
     * Gets the base URL for pre-sign-in "/api" calls, or null if not configured.
     */
    fun getBaseApiUrl(): String?

    /**
     * Gets the base URL for "/api" calls belonging to [userId], or null if the account is not
     * present or its environment does not configure an API URL.
     */
    fun getBaseApiUrl(userId: String): String?

    /**
     * Gets the base URL for pre-sign-in "/identity" calls, or null if not configured.
     */
    fun getBaseIdentityUrl(): String?

    /**
     * Gets the base URL for "/identity" calls belonging to [userId], or null if the account is not
     * present or its environment does not configure an identity URL.
     */
    fun getBaseIdentityUrl(userId: String): String?

    /**
     * Gets the base URL for pre-sign-in "/events" calls, or null if not configured.
     */
    fun getBaseEventsUrl(): String?

    /**
     * Gets the base URL for "/events" calls belonging to [userId], or null if the account is not
     * present or its environment does not configure an events URL.
     */
    fun getBaseEventsUrl(userId: String): String?

    /**
     * Gets the base URL for fill-assist calls, or null if the server does not provide
     * fill-assist targeting rules.
     */
    fun getBaseFillAssistUrl(): String?
}
