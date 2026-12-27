package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.model.AccountKeysJson
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import com.x8bit.bitwarden.ky.branding.toAppEnvironmentOrDefault

/** The only security version the hosted server gives out. */
private const val HOSTED_SECURITY_VERSION: Int = 2

/**
 * The account keys as a [WrappedAccountCryptographicState.V2], or `null` unless every part is
 * there. There is no way back to [WrappedAccountCryptographicState.V1] from here.
 */
fun AccountKeysJson?.toCompleteV2StateOrNull(): WrappedAccountCryptographicState.V2? {
    val keyPair = this?.publicKeyEncryptionKeyPair ?: return null
    val signedPublicKey = keyPair.signedPublicKey ?: return null
    val signatureKeyPair = signatureKeyPair ?: return null
    val securityState = securityState ?: return null
    val isComplete = securityState.securityVersion == HOSTED_SECURITY_VERSION &&
        listOf(
            keyPair.wrappedPrivateKey,
            keyPair.publicKey,
            signedPublicKey,
            signatureKeyPair.wrappedSigningKey,
            signatureKeyPair.verifyingKey,
            securityState.securityState,
        ).all { it.isNotBlank() }
    if (!isComplete) return null
    return WrappedAccountCryptographicState.V2(
        privateKey = keyPair.wrappedPrivateKey,
        signedPublicKey = signedPublicKey,
        signingKey = signatureKeyPair.wrappedSigningKey,
        securityState = securityState.securityState,
    )
}

/**
 * Whether the account of [userId] only ever opens with complete V2 account keys: every keyring
 * account, and every other account on the brand's hosted server.
 */
fun AuthDiskSource.requiresV2AccountKeys(userId: String): Boolean =
    hasKeyringAccountProvenance(userId = userId) ||
        userState
            ?.accounts
            ?.get(userId)
            ?.let { it.settings.environmentUrlData.toAppEnvironmentOrDefault() }
            ?.requiresV2AccountKeys() == true

/** Whether accounts on this server only ever open with complete V2 account keys. */
fun Environment.requiresV2AccountKeys(): Boolean =
    KyBrandConfig.isDefaultHostedEnvironment(environment = this)
