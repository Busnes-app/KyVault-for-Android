package com.x8bit.bitwarden.ky.keyring

import java.util.Locale

/**
 * Canonicalizes Bitwarden/Vault account UUIDs to a single case-normalized representation so
 * keyring policy checks, lock tracking, provenance markers, and cache ownership comparisons
 * cannot be bypassed or split by casing or surrounding whitespace differences.
 */
object VaultKeyringUuid {

    /**
     * Returns [uuid] trimmed and lowercased using [Locale.US].
     */
    fun canonicalize(uuid: String): String = uuid.trim().lowercase(Locale.US)

    /**
     * Returns `true` when [a] and [b] are both non-null and equal after [canonicalize].
     */
    fun equalsCanonical(a: String?, b: String?): Boolean =
        a != null && b != null && canonicalize(a) == canonicalize(b)
}
