package com.bitwarden.data.datasource.disk

/** Encrypted preferences that can list what they hold without decrypting any value. */
interface KeyNamesSource {
    /** The name of every stored key. */
    val keyNames: Set<String>
}
