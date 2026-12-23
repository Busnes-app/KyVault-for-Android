package com.bitwarden.network.service

import com.bitwarden.network.model.GetTokenResponseJson
import com.bitwarden.network.model.IdentityTokenAuthModel
import com.bitwarden.network.model.PreLoginResponseJson
import com.bitwarden.network.model.PrevalidateSsoResponseJson
import com.bitwarden.network.model.RefreshTokenResponseJson
import com.bitwarden.network.model.RegisterFinishRequestJson
import com.bitwarden.network.model.RegisterResponseJson
import com.bitwarden.network.model.SendVerificationEmailRequestJson
import com.bitwarden.network.model.SendVerificationEmailResponseJson
import com.bitwarden.network.model.TwoFactorDataModel
import com.bitwarden.network.model.VerifyEmailTokenRequestJson
import com.bitwarden.network.model.VerifyEmailTokenResponseJson

/**
 * Provides an API for querying identity endpoints.
 */
interface IdentityService {

    /**
     * Make pre login request to get KDF params.
     *
     * @param email user's email address.
     * @param baseIdentityUrl identity server this sign-in started on, or `null` if it has none.
     */
    suspend fun preLogin(
        email: String,
        baseIdentityUrl: String?,
    ): Result<PreLoginResponseJson>

    /**
     * Make request to get an access token.
     *
     * @param uniqueAppId applications unique identifier.
     * @param deeplinkScheme deeplink scheme to use for duo two-factor logins.
     * @param email user's email address.
     * @param authModel information necessary to authenticate with any
     * of the available login methods.
     * @param baseIdentityUrl identity server this sign-in started on, or `null` if it has none.
     * @param twoFactorData the two-factor data, if applicable.
     */
    @Suppress("LongParameterList")
    suspend fun getToken(
        uniqueAppId: String,
        deeplinkScheme: String,
        email: String,
        authModel: IdentityTokenAuthModel,
        baseIdentityUrl: String?,
        twoFactorData: TwoFactorDataModel? = null,
        newDeviceOtp: String? = null,
    ): Result<GetTokenResponseJson>

    /**
     * Prevalidates the organization identifier used in an SSO request.
     *
     * @param organizationIdentifier The SSO organization identifier.
     * @param baseIdentityUrl identity server this sign-in started on, or `null` if it has none.
     */
    suspend fun prevalidateSso(
        organizationIdentifier: String,
        baseIdentityUrl: String?,
    ): Result<PrevalidateSsoResponseJson>

    /**
     * Synchronously makes a request to refresh the access token for [userId].
     *
     * @param userId The account ID whose server must receive the refresh request.
     * @param refreshToken The refresh token needed to obtain a new token.
     */
    fun refreshTokenSynchronously(
        userId: String,
        refreshToken: String,
    ): Result<RefreshTokenResponseJson>

    /**
     * Send a verification email from the identity server at [baseIdentityUrl].
     */
    suspend fun sendVerificationEmail(
        body: SendVerificationEmailRequestJson,
        baseIdentityUrl: String?,
    ): Result<SendVerificationEmailResponseJson>

    /**
     * Register a new account to Bitwarden using email verification flow, on the identity server at
     * [baseIdentityUrl].
     */
    suspend fun registerFinish(
        body: RegisterFinishRequestJson,
        baseIdentityUrl: String?,
    ): Result<RegisterResponseJson>

    /**
     * Makes request to verify email registration token. If the token provided is
     * still valid will return success. It is sent to the identity server at [baseIdentityUrl].
     */
    suspend fun verifyEmailRegistrationToken(
        body: VerifyEmailTokenRequestJson,
        baseIdentityUrl: String?,
    ): Result<VerifyEmailTokenResponseJson>
}
