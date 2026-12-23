package com.bitwarden.network.interceptor

import com.bitwarden.network.exception.MissingBaseUrlException
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response

/**
 * An [Interceptor] that takes the current base URL of a request and replaces it with the base URL
 * resolved by [baseUrlProvider]. When [requireBaseUrl] is true, a missing or invalid base URL fails
 * the request with [MissingBaseUrlException] instead of proceeding to the placeholder Retrofit host.
 */
internal class BaseUrlInterceptor(
    private val requireBaseUrl: Boolean = false,
    private val baseUrlProvider: (Request) -> String?,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()

        val base = baseUrlProvider(request)?.toHttpUrlOrNull()
        if (base == null) {
            if (requireBaseUrl) {
                throw MissingBaseUrlException(
                    message = "Server URL is not configured for this environment.",
                )
            }
            return chain.proceed(request = request)
        }

        // Update the base URL used.
        return chain.proceed(
            request = request
                .newBuilder()
                .url(url = request.url.replaceBaseUrlWith(baseUrl = base))
                .build(),
        )
    }
}

/**
 * Given a [HttpUrl], replaces the existing base URL with the given [baseUrl].
 */
private fun HttpUrl.replaceBaseUrlWith(
    baseUrl: HttpUrl,
) = baseUrl
    .newBuilder()
    .addEncodedPathSegments(
        this
            .encodedPathSegments
            .joinToString(separator = "/"),
    )
    .encodedQuery(this.encodedQuery)
    .build()
