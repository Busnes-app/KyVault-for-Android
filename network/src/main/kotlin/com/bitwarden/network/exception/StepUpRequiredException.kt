package com.bitwarden.network.exception

import java.io.IOException

/**
 * The server asks the user to confirm this action with a second factor before it does it. Nothing
 * was changed.
 */
class StepUpRequiredException : IOException("The server requires a second confirmation")
