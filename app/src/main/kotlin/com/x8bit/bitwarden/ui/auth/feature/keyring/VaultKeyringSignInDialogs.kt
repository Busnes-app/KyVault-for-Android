package com.x8bit.bitwarden.ui.auth.feature.keyring

import android.content.Intent
import android.net.Uri
import android.os.Parcelable
import android.widget.Toast
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.bitwarden.ui.platform.components.button.BitwardenTextButton
import com.bitwarden.ui.platform.components.dialog.BitwardenSelectionDialog
import com.bitwarden.ui.platform.components.dialog.BitwardenTwoButtonDialog
import com.bitwarden.ui.platform.components.dialog.row.BitwardenSelectionRow
import com.bitwarden.ui.platform.composition.LocalBiometricsManager
import com.bitwarden.ui.platform.manager.biometrics.BiometricsManager
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.platform.theme.BitwardenTheme
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator
import kotlinx.collections.immutable.ImmutableList
import kotlinx.parcelize.Parcelize

/**
 * Parcelable browser choice displayed in the verified Custom Tabs browser picker dialog.
 */
@Parcelize
data class KeyringBrowserChoice(
    val packageName: String,
    val displayName: String,
) : Parcelable

/**
 * Parcelable install candidate displayed when no cert-pinned browser is installed.
 */
@Parcelize
data class KeyringBrowserInstallChoice(
    val packageName: String,
    val displayName: String,
    val installUrl: String,
) : Parcelable

/**
 * Shared dialogs for the Krotri keyring sign-in and unlock preflight / browser / progress stages.
 */
sealed class KeyringSignInDialog : Parcelable {
    /** App Links handling is disabled in Android system settings. */
    @Parcelize
    data object AppLinksDisabled : KeyringSignInDialog()

    /** The hosted Krotri Vault domain is not verified for Android App Links. */
    @Parcelize
    data class DomainUnverified(val host: String) : KeyringSignInDialog()

    /** Multiple cert-pinned browsers are installed and none is the default browser. */
    @Parcelize
    data class BrowserPicker(
        val choices: ImmutableList<KeyringBrowserChoice>,
        val isAnomalyRecovery: Boolean = false,
    ) : KeyringSignInDialog()

    /** No cert-pinned browser (Chrome/Firefox) is installed; prompt installation. */
    @Parcelize
    data class BrowserInstallRequired(
        val candidates: ImmutableList<KeyringBrowserInstallChoice>,
    ) : KeyringSignInDialog()

    /** Native start, Custom Tab authentication, or token exchange/unlock is active. */
    @Parcelize
    data object InProgress : KeyringSignInDialog()
}

/**
 * Renders the active [KeyringSignInDialog] if non-null.
 */
@Suppress("LongMethod")
@Composable
fun KeyringSignInDialogHost(
    dialog: KeyringSignInDialog?,
    onOpenAppLinksSettings: () -> Unit,
    onSelectBrowser: (packageName: String, isAnomalyRecovery: Boolean) -> Unit,
    onInstallBrowser: (installUrl: String) -> Unit,
    onCancelInProgress: () -> Unit,
    onDismiss: () -> Unit,
) {
    when (dialog) {
        KeyringSignInDialog.AppLinksDisabled -> {
            BitwardenTwoButtonDialog(
                title = "Enable App Links",
                message = "Android App Links handling is disabled for Krotri Vault. " +
                    "Enable \"Open supported links\" in app settings before signing in " +
                    "with Krotri.",
                confirmButtonText = "Open settings",
                dismissButtonText = stringResource(id = BitwardenString.cancel),
                onConfirmClick = onOpenAppLinksSettings,
                onDismissClick = onDismiss,
                onDismissRequest = onDismiss,
            )
        }

        is KeyringSignInDialog.DomainUnverified -> {
            BitwardenTwoButtonDialog(
                title = "Verify Krotri domain",
                message = "Android has not verified ${dialog.host} for Krotri Vault. " +
                    "Enable the verified link in app settings before signing in with Krotri.",
                confirmButtonText = "Open settings",
                dismissButtonText = stringResource(id = BitwardenString.cancel),
                onConfirmClick = onOpenAppLinksSettings,
                onDismissClick = onDismiss,
                onDismissRequest = onDismiss,
            )
        }

        is KeyringSignInDialog.BrowserPicker -> {
            BitwardenSelectionDialog(
                title = "Choose a verified browser",
                onDismissRequest = onDismiss,
            ) {
                dialog.choices.forEach { choice ->
                    BitwardenSelectionRow(
                        text = choice.displayName.asText(),
                        isSelected = false,
                        onClick = {
                            onSelectBrowser(choice.packageName, dialog.isAnomalyRecovery)
                        },
                    )
                }
            }
        }

        is KeyringSignInDialog.BrowserInstallRequired -> {
            BitwardenSelectionDialog(
                title = "Install a supported browser",
                onDismissRequest = onDismiss,
            ) {
                Text(
                    text = "Krotri sign-in requires Google Chrome or Mozilla Firefox for " +
                        "verified Custom Tabs.",
                    style = BitwardenTheme.typography.bodyMedium,
                    color = BitwardenTheme.colorScheme.text.secondary,
                )
                dialog.candidates.forEach { candidate ->
                    BitwardenSelectionRow(
                        text = "Install ${candidate.displayName}".asText(),
                        isSelected = false,
                        onClick = { onInstallBrowser(candidate.installUrl) },
                    )
                }
            }
        }

        KeyringSignInDialog.InProgress -> {
            AlertDialog(
                onDismissRequest = onCancelInProgress,
                title = {
                    Text(
                        text = "Signing in with Krotri",
                        style = BitwardenTheme.typography.headlineSmall,
                        color = BitwardenTheme.colorScheme.text.primary,
                    )
                },
                text = {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        CircularProgressIndicator()
                        Spacer(modifier = Modifier.height(16.dp))
                        Text(
                            text = "Complete sign-in in your browser to unlock your vault.",
                            style = BitwardenTheme.typography.bodyMedium,
                            color = BitwardenTheme.colorScheme.text.secondary,
                        )
                    }
                },
                confirmButton = {
                    BitwardenTextButton(
                        label = stringResource(id = BitwardenString.cancel),
                        onClick = onCancelInProgress,
                        modifier = Modifier.testTag("CancelKrotriSignInButton"),
                    )
                },
            )
        }

        null -> Unit
    }
}

/**
 * Opens an external install URL (`https://...`) for a supported browser without falling back to
 * an unlisted Custom Tab for authentication.
 */
fun launchBrowserInstallUrl(
    context: android.content.Context,
    installUrl: String,
) {
    runCatching {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(installUrl)))
    }
}

/**
 * Top-level host observing [VaultKeyringSignInCoordinator.stateFlow] for the optional unlock with
 * fingerprint or device PIN after the vault has been unlocked in memory.
 */
@Composable
fun VaultKeyringBiometricCachePromptHost(
    coordinator: VaultKeyringSignInCoordinator,
    biometricsManager: BiometricsManager = LocalBiometricsManager.current,
) {
    val signInState by coordinator.stateFlow.collectAsStateWithLifecycle()
    val offer = signInState as? VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave
        ?: return
    if (!biometricsManager.isUserVerificationSupported) {
        coordinator.skipBiometricCacheSave()
        return
    }
    val context = LocalContext.current
    val onNotEnabled = {
        Toast.makeText(context, DEVICE_UNLOCK_IS_OFF, Toast.LENGTH_LONG).show()
    }
    val onPromptEnded = {
        coordinator.skipBiometricCacheSave()
        onNotEnabled()
    }
    BitwardenTwoButtonDialog(
        title = "Unlock with fingerprint or device PIN?",
        message = "Next time you can open your vault with your fingerprint or the PIN, pattern " +
            "or password of this device. If you choose \"Not now\", your vault stays open now " +
            "and asks you to sign in with Krotri again after it locks. You can switch this on " +
            "later in Account security.",
        confirmButtonText = "Enable",
        dismissButtonText = "Not now",
        onConfirmClick = {
            biometricsManager.promptBiometrics(
                onSuccess = { authenticatedCipher ->
                    if (!coordinator.commitBiometricCacheSave(authenticatedCipher)) onNotEnabled()
                },
                onCancel = onPromptEnded,
                onError = onPromptEnded,
                onLockOut = onPromptEnded,
                cipher = offer.cipher,
                isDeviceCredentialAllowed = true,
            )
        },
        onDismissClick = { coordinator.declineBiometricCacheSave(offer) },
        onDismissRequest = { coordinator.skipBiometricCacheSave() },
    )
}

// Android cuts a toast after two lines.
private const val DEVICE_UNLOCK_IS_OFF =
    "Device unlock is off. You can switch it on in Account security."
