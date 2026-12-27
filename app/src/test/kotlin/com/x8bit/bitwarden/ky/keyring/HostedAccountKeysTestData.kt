package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.WrappedAccountCryptographicState

/** Account keys as the server sends them. Different [privateKey]s stand for different accounts. */
internal fun testAccountKeysJson(privateKey: String): String =
    """{
        "publicKeyEncryptionKeyPair":{
            "wrappedPrivateKey":"$privateKey",
            "publicKey":"public-key",
            "signedPublicKey":"signed-public-key"
        },
        "signatureKeyPair":{
            "signatureAlgorithm":"mldsa44",
            "wrappedSigningKey":"wrapped-signing-key",
            "verifyingKey":"verifying-key"
        },
        "securityState":{"securityState":"security-state","securityVersion":2}
    }"""

/** The state that [testAccountKeysJson] stands for. */
internal fun testV2State(privateKey: String): WrappedAccountCryptographicState.V2 =
    WrappedAccountCryptographicState.V2(
        privateKey = privateKey,
        signedPublicKey = "signed-public-key",
        signingKey = "wrapped-signing-key",
        securityState = "security-state",
    )
