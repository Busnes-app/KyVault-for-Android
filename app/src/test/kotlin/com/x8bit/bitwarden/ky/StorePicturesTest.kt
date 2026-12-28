package com.x8bit.bitwarden.ky

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalView
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.ui.platform.components.account.model.AccountSummary
import com.bitwarden.ui.platform.components.icon.model.IconData
import com.bitwarden.ui.platform.feature.settings.appearance.model.AppTheme
import com.bitwarden.ui.platform.resource.BitwardenDrawable
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.ui.platform.base.BitwardenComposeTest
import com.x8bit.bitwarden.ui.platform.model.FeatureFlagsState
import com.x8bit.bitwarden.ui.tools.feature.generator.GeneratorScreen
import com.x8bit.bitwarden.ui.tools.feature.generator.GeneratorState
import com.x8bit.bitwarden.ui.tools.feature.generator.GeneratorViewModel
import com.x8bit.bitwarden.ui.vault.feature.item.VaultItemScreen
import com.x8bit.bitwarden.ui.vault.feature.item.VaultItemState
import com.x8bit.bitwarden.ui.vault.feature.item.VaultItemViewModel
import com.x8bit.bitwarden.ui.vault.feature.item.model.TotpCodeItemData
import com.x8bit.bitwarden.ui.vault.feature.vault.VaultScreen
import com.x8bit.bitwarden.ui.vault.feature.vault.VaultState
import com.x8bit.bitwarden.ui.vault.feature.vault.VaultViewModel
import com.x8bit.bitwarden.ui.vault.model.VaultItemCipherType
import io.mockk.every
import io.mockk.mockk
import kotlinx.collections.immutable.persistentListOf
import kotlinx.collections.immutable.persistentSetOf
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * Draws the phone pictures for the store listing, with invented entries only, into the folder named
 * by `KY_STORE_PICTURES`. Without that variable nothing runs.
 * To run it:
 * `KY_STORE_PICTURES=/tmp/pictures ./gradlew :app:testKrotriPlayDebugUnitTest --tests '*StorePicturesTest'`
 */
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h640dp-480dpi")
class StorePicturesTest : BitwardenComposeTest() {
    private val folder = System.getenv("KY_STORE_PICTURES")
    private lateinit var view: View

    @Before
    fun onlyWhenAskedFor() = assumeTrue(folder != null)

    @Test
    fun vault() = picture("01-vault", AppTheme.LIGHT) { Vault() }

    @Test
    fun vaultInTheDark() = picture("05-vault-dark", AppTheme.DARK) { Vault() }

    @Test
    fun login() = picture("02-login", AppTheme.LIGHT) {
        VaultItemScreen(
            viewModel = mockk<VaultItemViewModel>(relaxed = true) {
                every { eventFlow } returns bufferedMutableSharedFlow()
                every { stateFlow } returns MutableStateFlow(LOGIN)
            },
            onNavigateBack = {},
            onNavigateToVaultAddEditItem = {},
            onNavigateToMoveToOrganization = { _, _ -> },
            onNavigateToAttachments = {},
            onNavigateToPasswordHistory = {},
            onNavigateToPreviewAttachment = {},
            onNavigateToPlan = {},
        )
    }

    @Test
    fun password() = generator("03-password", GeneratorState.MainType.Password(length = 20, useSpecialChars = true), "v7Rk!q2TzP#9mWx4LdE@")

    @Test
    fun passphrase() =
        generator("04-passphrase", GeneratorState.MainType.Passphrase(numWords = 5), "copper-lantern-orbit-meadow-violin")

    private fun generator(name: String, type: GeneratorState.MainType, text: String) = picture(name, AppTheme.LIGHT) {
        GeneratorScreen(
            viewModel = mockk<GeneratorViewModel>(relaxed = true) {
                every { eventFlow } returns bufferedMutableSharedFlow()
                every { stateFlow } returns MutableStateFlow(
                    GeneratorState(
                        generatedText = text,
                        selectedType = type,
                        currentEmailAddress = "alex@example.com",
                        shouldShowCoachMarkTour = false,
                    ),
                )
            },
            navigateToVaultAddItem = {},
            onNavigateToPasswordHistory = {},
            onNavigateBack = {},
            onDimNavBarRequest = {},
        )
    }

    @Composable
    private fun Vault() = VaultScreen(
        viewModel = mockk<VaultViewModel>(relaxed = true) {
            every { eventFlow } returns bufferedMutableSharedFlow()
            every { stateFlow } returns MutableStateFlow(VAULT)
        },
        onNavigateToVaultAddItemScreen = {},
        onNavigateToVaultItemScreen = {},
        onNavigateToVaultEditItemScreen = {},
        onNavigateToVaultItemListingScreen = {},
        onDimBottomNavBarRequest = {},
        onNavigateToVerificationCodeScreen = {},
        onNavigateToSearchVault = {},
        onNavigateToImportLogins = {},
        onNavigateToAddFolderScreen = {},
        onNavigateToAboutScreen = {},
        onNavigateToAutofillScreen = {},
        onNavigateToPlan = {},
    )

    private fun picture(name: String, theme: AppTheme, screen: @Composable () -> Unit) {
        setContent(
            theme = theme,
            featureFlagsState = FeatureFlagsState(isVfo1FoundationEnabled = true),
            appResumeStateManager = mockk(relaxed = true),
            intentManager = mockk(relaxed = true),
        ) {
            view = LocalView.current
            screen()
        }
        composeTestRule.waitForIdle()
        composeTestRule.runOnIdle {
            // RGB_565 and ARGB_8888 are the only choices; the store wants no transparency, and every
            // screen paints its whole background.
            val bitmap = Bitmap.createBitmap(view.rootView.width, view.rootView.height, Bitmap.Config.ARGB_8888)
            view.rootView.draw(Canvas(bitmap))
            File(requireNotNull(folder)).apply { mkdirs() }.resolve("$name.png").outputStream().use {
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)
            }
        }
    }
}

private fun entry(name: String, username: String) = VaultState.ViewState.VaultItem.Login(
    id = name,
    name = name.asText(),
    username = username.asText(),
    overflowOptions = persistentListOf(),
    shouldShowMasterPasswordReprompt = false,
    hasDecryptionError = false,
)

private val VAULT = VaultState(
    appBarTitle = BitwardenString.my_vault.asText(),
    avatarColorString = "#7a5c99",
    initials = "AM",
    accountSummaries = persistentListOf(
        AccountSummary(
            userId = "alex",
            name = "Alex Morgan",
            email = "alex@example.com",
            avatarColorHex = "#7a5c99",
            environmentLabel = "example.com",
            isActive = true,
            isLoggedIn = true,
            isVaultUnlocked = true,
        ),
    ),
    viewState = VaultState.ViewState.Content(
        loginItemsCount = 24,
        cardItemsCount = 3,
        identityItemsCount = 1,
        secureNoteItemsCount = 6,
        favoriteItems = listOf(
            entry("Example Bank", "alex.morgan"),
            entry("Example Travel", "alex@example.com"),
        ),
        folderItems = emptyList(),
        noFolderItems = emptyList(),
        collectionItems = emptyList(),
        trashItemsCount = 0,
        totpItemsCount = 5,
        itemTypesCount = 4,
        sshKeyItemsCount = 0,
        bankAccountItemsCount = 0,
        licenseItemsCount = 0,
        passportItemsCount = 0,
        archivedItemsCount = 0,
        archiveSubText = null,
        archiveEndIcon = null,
        showCardGroup = true,
        showBankAccountGroup = false,
        showLicenseGroup = false,
        showPassportGroup = false,
    ),
    isPremium = true,
    isPullToRefreshSettingEnabled = false,
    baseIconUrl = "https://example.com/",
    isIconLoadingDisabled = true,
    hasMasterPassword = false,
    isRefreshing = false,
    showImportActionCard = false,
    flightRecorderSnackBar = null,
    cipherDecryptionFailureIds = persistentListOf(),
    hasShownDecryptionFailureAlert = false,
    restrictItemTypesPolicyOrgIds = emptyList(),
    isIntroducingArchiveActionCardDismissed = true,
    validTotpIds = persistentSetOf(),
    policyBanner = null,
)

private val LOGIN = VaultItemState(
    vaultItemId = "bank",
    cipherType = VaultItemCipherType.LOGIN,
    viewState = VaultItemState.ViewState.Content(
        common = VaultItemState.ViewState.Content.Common(
            name = "Example Bank",
            created = BitwardenString.created.asText("Mar 3, 2026, 9:12 AM"),
            lastUpdated = BitwardenString.last_edited.asText("Nov 18, 2026, 4:40 PM"),
            notes = null,
            customFields = persistentListOf(),
            requiresCloneConfirmation = false,
            attachments = persistentListOf(),
            canDelete = true,
            canRestore = false,
            canAssignToCollections = false,
            canEdit = true,
            favorite = true,
            archived = false,
            passwordHistoryCount = null,
            iconData = IconData.Local(iconRes = BitwardenDrawable.ic_globe),
            relatedLocations = persistentListOf(),
            hasOrganizations = false,
            isInAppUpgradeAvailable = false,
        ),
        type = VaultItemState.ViewState.Content.ItemType.Login(
            username = "alex.morgan",
            passwordData = VaultItemState.ViewState.Content.ItemType.Login.PasswordData(
                password = "invented password",
                isVisible = false,
                canViewPassword = true,
            ),
            uris = listOf(
                VaultItemState.ViewState.Content.ItemType.Login.UriData(
                    uri = "bank.example.com",
                    isCopyable = true,
                    isLaunchable = true,
                ),
            ),
            passwordRevisionDate = null,
            isPremiumUser = true,
            totpCodeItemData = TotpCodeItemData(
                periodSeconds = 30,
                timeLeftSeconds = 21,
                verificationCode = "482913",
            ),
            fido2CredentialCreationDateText = null,
            canViewTotpCode = true,
        ),
    ),
    dialog = null,
    baseIconUrl = "https://example.com/",
    isIconLoadingDisabled = true,
    hasPremium = true,
)
