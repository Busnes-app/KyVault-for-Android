package com.bitwarden.network.exception

import java.io.IOException

/**
 * Exception thrown when a network request cannot be routed because no valid server URL is
 * configured for the target environment or account.
 */
class MissingBaseUrlException(
    message: String = "Server URL is not configured for this environment.",
) : IOException(message)
