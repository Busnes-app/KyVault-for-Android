package com.bitwarden.network.api

import com.bitwarden.network.interceptor.ExplicitBaseUrlTag
import com.bitwarden.network.model.AuthRequestRequestJson
import com.bitwarden.network.model.AuthRequestsResponseJson
import com.bitwarden.network.model.NetworkResult
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Path
import retrofit2.http.Query
import retrofit2.http.Tag

/**
 * Defines unauthenticated raw calls under the /auth-requests API.
 */
internal interface UnauthenticatedAuthRequestsApi {

    /**
     * Notifies the server of a new authentication request.
     */
    @POST("/auth-requests")
    suspend fun createAuthRequest(
        @Body body: AuthRequestRequestJson,
        @Tag baseUrlTag: ExplicitBaseUrlTag,
    ): NetworkResult<AuthRequestsResponseJson.AuthRequest>

    /**
     * Queries for updates to a given auth request.
     */
    @GET("/auth-requests/{requestId}/response")
    suspend fun getAuthRequestUpdate(
        @Path("requestId") requestId: String,
        @Query("code") accessCode: String,
        @Tag baseUrlTag: ExplicitBaseUrlTag,
    ): NetworkResult<AuthRequestsResponseJson.AuthRequest>
}
