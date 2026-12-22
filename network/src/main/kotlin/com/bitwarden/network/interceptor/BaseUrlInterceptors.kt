package com.bitwarden.network.interceptor

import com.bitwarden.annotation.OmitFromCoverage
import com.bitwarden.network.util.HEADER_KEY_AUTHORIZATION
import com.bitwarden.network.util.HEADER_VALUE_BEARER_PREFIX
import com.bitwarden.network.util.parseJwtTokenDataOrNull
import okhttp3.Request

/**
 * An overall container for various [BaseUrlInterceptor] implementations for different API groups.
 *
 * Requests carrying an account token always route to that account's own server URL. Pre-sign-in
 * server settings are used only for requests without a token.
 */
@OmitFromCoverage
internal class BaseUrlInterceptors(
    private val baseUrlsProvider: BaseUrlsProvider,
) {
    /**
     * An interceptor for "/api" calls.
     */
    val apiInterceptor: BaseUrlInterceptor = BaseUrlInterceptor(requireBaseUrl = true) { request ->
        resolveRequestBaseUrl(
            request = request,
            accountUrl = baseUrlsProvider::getBaseApiUrl,
            preAuthUrl = baseUrlsProvider::getBaseApiUrl,
        )
    }

    /**
     * An interceptor for "/identity" calls.
     */
    val identityInterceptor: BaseUrlInterceptor = BaseUrlInterceptor(
        requireBaseUrl = true,
    ) { request ->
        resolveRequestBaseUrl(
            request = request,
            accountUrl = baseUrlsProvider::getBaseIdentityUrl,
            preAuthUrl = baseUrlsProvider::getBaseIdentityUrl,
        )
    }

    /**
     * An interceptor for "/events" calls.
     */
    val eventsInterceptor: BaseUrlInterceptor = BaseUrlInterceptor(
        requireBaseUrl = true,
    ) { request ->
        resolveRequestBaseUrl(
            request = request,
            accountUrl = baseUrlsProvider::getBaseEventsUrl,
            preAuthUrl = baseUrlsProvider::getBaseEventsUrl,
        )
    }

    /**
     * An interceptor for fill-assist calls.
     */
    val fillAssistInterceptor: BaseUrlInterceptor = BaseUrlInterceptor(requireBaseUrl = true) {
        baseUrlsProvider.getBaseFillAssistUrl()
    }

    private fun resolveRequestBaseUrl(
        request: Request,
        accountUrl: (userId: String) -> String?,
        preAuthUrl: () -> String?,
    ): String? {
        request.tag(ExplicitBaseUrlTag::class.java)?.let { explicitTag ->
            return explicitTag.baseUrl
        }
        request.tag(AuthenticatedUserIdTag::class.java)?.let { userTag ->
            return accountUrl(userTag.userId)
        }
        val authorizationHeader = request.header(HEADER_KEY_AUTHORIZATION)
        if (!authorizationHeader.isNullOrBlank()) {
            val bearerToken = authorizationHeader
                .takeIf { it.startsWith(HEADER_VALUE_BEARER_PREFIX, ignoreCase = true) }
                ?.substring(HEADER_VALUE_BEARER_PREFIX.length)
                ?.trim()
                ?: return null
            val userId = parseJwtTokenDataOrNull(bearerToken)?.userId ?: return null
            return accountUrl(userId)
        }
        return preAuthUrl()
    }
}
