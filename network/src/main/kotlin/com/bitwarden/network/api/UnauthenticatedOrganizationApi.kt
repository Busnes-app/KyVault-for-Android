package com.bitwarden.network.api

import com.bitwarden.network.interceptor.ExplicitBaseUrlTag
import com.bitwarden.network.model.NetworkResult
import com.bitwarden.network.model.VerifiedOrganizationDomainSsoDetailsRequest
import com.bitwarden.network.model.VerifiedOrganizationDomainSsoDetailsResponse
import retrofit2.http.Body
import retrofit2.http.POST
import retrofit2.http.Tag

/**
 * Defines raw calls under the /organizations API.
 */
internal interface UnauthenticatedOrganizationApi {

    /**
     * Checks for the verified organization domains of an email for SSO purposes.
     */
    @POST("/organizations/domain/sso/verified")
    suspend fun getVerifiedOrganizationDomainsByEmail(
        @Body body: VerifiedOrganizationDomainSsoDetailsRequest,
        @Tag baseUrlTag: ExplicitBaseUrlTag,
    ): NetworkResult<VerifiedOrganizationDomainSsoDetailsResponse>
}
