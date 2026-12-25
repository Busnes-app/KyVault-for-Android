package com.x8bit.bitwarden.data.auth.datasource.disk

import android.content.SharedPreferences
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.core.data.serializer.SafeMapSerializer
import com.bitwarden.core.data.util.decodeFromStringOrNull
import com.bitwarden.data.datasource.disk.BaseEncryptedDiskSource
import com.bitwarden.data.datasource.disk.KeyNamesSource
import com.bitwarden.network.model.AccountKeysJson
import com.bitwarden.network.model.SyncResponseJson
import com.bitwarden.network.model.V2UpgradeTokenJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.OnboardingStatus
import com.x8bit.bitwarden.data.auth.datasource.disk.model.PendingAuthRequestJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.serializer.WrappedAccountCryptographicStateSerializer
import com.x8bit.bitwarden.data.auth.repository.util.toAccountCryptographicState
import com.x8bit.bitwarden.data.platform.datasource.disk.legacy.LegacySecureStorageMigrator
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringUuid
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.onSubscription
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import timber.log.Timber
import java.time.Instant
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

// These keys should be encrypted
private const val ACCOUNT_TOKENS_KEY = "accountTokens"
private const val AUTHENTICATOR_SYNC_SYMMETRIC_KEY = "authenticatorSyncSymmetric"
private const val AUTHENTICATOR_SYNC_UNLOCK_KEY = "authenticatorSyncUnlock"
private const val BIOMETRICS_INIT_VECTOR_KEY = "biometricInitializationVector"
private const val BIOMETRICS_UNLOCK_KEY = "userKeyBiometricUnlock"
private const val USER_AUTO_UNLOCK_KEY_KEY = "userKeyAutoUnlock"
private const val DEVICE_KEY_KEY = "deviceKey"
private const val PENDING_ADMIN_AUTH_REQUEST_KEY = "pendingAdminAuthRequest"
private const val ACCOUNT_CRYPTOGRAPHIC_STATE_KEY = "accountCryptographicState"

// These keys should not be encrypted
private const val UNIQUE_APP_ID_KEY = "appId"
private const val REMEMBERED_EMAIL_ADDRESS_KEY = "rememberedEmail"
private const val REMEMBERED_ORG_IDENTIFIER_KEY = "rememberedOrgIdentifier"
private const val STATE_KEY = "state"
private const val INVALID_UNLOCK_ATTEMPTS_KEY = "invalidUnlockAttempts"
private const val MASTER_KEY_ENCRYPTION_USER_KEY = "masterKeyEncryptedUserKey"
private const val LOCAL_USER_DATA_KEY = "localUserDataKey"
private const val MASTER_KEY_ENCRYPTION_PRIVATE_KEY = "encPrivateKey"
private const val PIN_PROTECTED_USER_KEY_KEY = "pinKeyEncryptedUserKey"
private const val PIN_PROTECTED_USER_KEY_KEY_ENVELOPE = "pinKeyEncryptedUserKeyEnvelope"
private const val ENCRYPTED_PIN_KEY = "protectedPin"
private const val PIN_LENGTH_KEY = "pinLength"
private const val ORGANIZATIONS_KEY = "organizations"
private const val ORGANIZATION_KEYS_KEY = "encOrgKeys"
private const val TWO_FACTOR_TOKEN_KEY = "twoFactorToken"
private const val MASTER_PASSWORD_HASH_KEY = "keyHash"
private const val POLICIES_KEY = "policies"
private const val SHOULD_TRUST_DEVICE_KEY = "shouldTrustDevice"
private const val TDE_LOGIN_COMPLETE = "tdeLoginComplete"
private const val USES_KEY_CONNECTOR = "usesKeyConnector"
private const val ONBOARDING_STATUS_KEY = "onboardingStatus"
private const val SHOW_IMPORT_LOGINS_KEY = "showImportLogins"
private const val LAST_LOCK_TIMESTAMP = "lastLockTimestamp"
private const val PROFILE_ACCOUNT_KEYS_KEY = "profileAccountKeys"
private const val V2_UPGRADE_TOKEN = "v2UpgradeToken"
private const val USER_KEY_ID_KEY = "userKeyId"
private const val KEYRING_ACCOUNT_PROVENANCE_KEY = "keyringAccountProvenance"
private const val V2_ENCRYPTED_MIGRATIONS_GRACE_PERIOD_START =
    "v2EncryptedMigrationsGracePeriodStart"

/** Every key with a user ID that the old encrypted preferences could hold. */
private val LEGACY_ENCRYPTED_KEYS = listOf(
    ACCOUNT_TOKENS_KEY,
    AUTHENTICATOR_SYNC_UNLOCK_KEY,
    BIOMETRICS_INIT_VECTOR_KEY,
    BIOMETRICS_UNLOCK_KEY,
    USER_AUTO_UNLOCK_KEY_KEY,
    DEVICE_KEY_KEY,
    PENDING_ADMIN_AUTH_REQUEST_KEY,
    ACCOUNT_CRYPTOGRAPHIC_STATE_KEY,
    PROFILE_ACCOUNT_KEYS_KEY,
)

/**
 * Primary implementation of [AuthDiskSource].
 */
@Suppress("TooManyFunctions", "LargeClass")
class AuthDiskSourceImpl(
    private val encryptedSharedPreferences: SharedPreferences,
    private val keystoreEncryptedPreferences: SharedPreferences,
    private val sharedPreferences: SharedPreferences,
    legacySecureStorageMigrator: LegacySecureStorageMigrator,
    private val json: Json,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore? = null,
) : BaseEncryptedDiskSource(
    encryptedSharedPreferences = encryptedSharedPreferences,
    keystoreEncryptedPreferences = keystoreEncryptedPreferences,
    sharedPreferences = sharedPreferences,
),
    AuthDiskSource {

    // Ephemeral in-memory values
    private val ephemeralPinProtectedUserKeys = mutableMapOf<String, String?>()
    private val ephemeralPinProtectedUserKeyEnvelopes = mutableMapOf<String, String?>()

    // Users whose stored tokens couldn't be opened, until getAccountTokensFlow has emitted them.
    private val userIdsWithUnreadTokens = ConcurrentHashMap.newKeySet<String>()

    // Shared flows for observing data changes
    private val mutableShouldUseKeyConnectorFlowMap =
        mutableMapOf<String, MutableSharedFlow<Boolean?>>()
    private val mutableOrganizationsFlowMap =
        mutableMapOf<String, MutableSharedFlow<List<SyncResponseJson.Profile.Organization>?>>()
    private val mutablePoliciesFlowMap =
        mutableMapOf<String, MutableSharedFlow<List<SyncResponseJson.Policy>?>>()
    private val mutableAccountTokensFlowMap =
        ConcurrentHashMap<String, MutableSharedFlow<AccountTokensJson?>>()
    private val mutableOnboardingStatusFlowMap =
        mutableMapOf<String, MutableSharedFlow<OnboardingStatus?>>()
    private val mutableShowImportLoginsFlowMap = mutableMapOf<String, MutableSharedFlow<Boolean?>>()
    private val mutableBiometricUnlockKeyFlowMap =
        mutableMapOf<String, MutableSharedFlow<String?>>()
    private val mutablePinProtectedUserKeyFlowMap =
        mutableMapOf<String, MutableSharedFlow<String?>>()
    private val mutableEphemeralPinProtectedUserKeyEnvelopeFlowMap =
        mutableMapOf<String, MutableSharedFlow<String?>>()
    private val mutablePersistentPinProtectedUserKeyEnvelopeFlowMap =
        mutableMapOf<String, MutableSharedFlow<String?>>()
    private val mutableUserStateFlow = bufferedMutableSharedFlow<UserStateJson?>(replay = 1)

    private val wrappedAccountCryptographicStateSerializer by lazy {
        WrappedAccountCryptographicStateSerializer()
    }

    override var userState: UserStateJson?
        get() = getString(key = STATE_KEY)?.let { json.decodeFromStringOrNull(it) }
        set(value) {
            putString(
                key = STATE_KEY,
                value = value?.let { json.encodeToString(value) },
            )
            mutableUserStateFlow.tryEmit(value)
        }

    init {
        // We must migrate if necessary before any of the migrated values would be initialized
        // and accessed.
        legacySecureStorageMigrator.migrateIfNecessary()

        // We must migrate the tokens from being stored in the UserState(shared preferences) to
        // being stored separately in encrypted shared preferences.
        migrateAccountTokens()

        // We want to make sure that any left over encrypted user keys are scrubbed from storage
        // Since it is no longer supported.
        removeLegacyUserKeys()

        // We must migrate the Private Key and Account Keys to use the Account Cryptographic state
        // from now on.
        migrateAccountKeys()

        // Migrate to the Keystore Encrypted SharedPreferences.
        migrateToKeystoreEncryption()

        // Remove any previously stored authenticator sync keys now that sync is disabled.
        clearAuthenticatorSyncKeys()
    }

    override var authenticatorSyncSymmetricKey: ByteArray?
        set(value) {
            if (value != null) return
            putEncryptedString(AUTHENTICATOR_SYNC_SYMMETRIC_KEY, null)
        }
        get() = getEncryptedString(AUTHENTICATOR_SYNC_SYMMETRIC_KEY)
            ?.toByteArray(Charsets.ISO_8859_1)

    override val uniqueAppId: String
        get() = getString(key = UNIQUE_APP_ID_KEY) ?: generateAndStoreUniqueAppId()

    override var rememberedEmailAddress: String?
        get() = getString(key = REMEMBERED_EMAIL_ADDRESS_KEY)
        set(value) {
            putString(
                key = REMEMBERED_EMAIL_ADDRESS_KEY,
                value = value,
            )
        }

    override var rememberedOrgIdentifier: String?
        get() = getString(key = REMEMBERED_ORG_IDENTIFIER_KEY)
        set(value) {
            putString(
                key = REMEMBERED_ORG_IDENTIFIER_KEY,
                value = value,
            )
        }

    override val userStateFlow: Flow<UserStateJson?>
        get() = mutableUserStateFlow
            .onSubscription { emit(userState) }

    override fun clearData(userId: String) {
        storeInvalidUnlockAttempts(userId = userId, invalidUnlockAttempts = null)
        storeLocalUserDataKey(userId = userId, wrappedKey = null)
        storeUserAutoUnlockKey(userId = userId, userAutoUnlockKey = null)
        storeAccountCryptographicState(userId = userId, accountCryptographicState = null)
        storeOrganizationKeys(userId = userId, organizationKeys = null)
        storeOrganizations(userId = userId, organizations = null)
        storeUserBiometricInitVector(userId = userId, iv = null)
        storeUserBiometricUnlockKey(userId = userId, biometricsKey = null)
        storeMasterPasswordHash(userId = userId, passwordHash = null)
        storePolicies(userId = userId, policies = null)
        storeAccountTokens(userId = userId, accountTokens = null)
        storeShouldUseKeyConnector(userId = userId, shouldUseKeyConnector = null)
        storeIsTdeLoginComplete(userId = userId, isTdeLoginComplete = null)
        storeAuthenticatorSyncUnlockKey(userId = userId, authenticatorSyncUnlockKey = null)
        storeShowImportLogins(userId = userId, showImportLogins = null)
        storeLastLockTimestamp(userId = userId, lastLockTimestamp = null)
        storeEncryptedPin(userId = userId, encryptedPin = null)
        storePinLength(userId = userId, pinLength = null)
        storePinProtectedUserKey(userId = userId, pinProtectedUserKey = null)
        storeEphemeralPinProtectedUserKeyEnvelope(
            userId = userId,
            pinProtectedUserKeyEnvelope = null,
        )
        storePersistentPinProtectedUserKeyEnvelope(
            userId = userId,
            pinProtectedUserKeyEnvelope = null,
        )
        storeV2UpgradeToken(userId = userId, v2UpgradeToken = null)
        if (hasKeyringAccountProvenance(userId = userId)) {
            storeKeyringAccountProvenance(userId = userId, isKeyring = false)
        }
        storeUserKeyId(userId = userId, userKeyId = null)

        // Certain values are never removed as required by the feature requirements:
        // * DeviceKey
        // * PendingAuthRequest
        // * OnboardingStatus
        // * V2EncryptedMigrationsGracePeriodStart
    }

    @Suppress("ReturnCount")
    override fun scrubOrdinaryCredentialsSynchronously(userId: String): Boolean {
        ephemeralPinProtectedUserKeys.remove(userId)
        ephemeralPinProtectedUserKeyEnvelopes.remove(userId)

        val plainKeys = listOf(
            SHOULD_TRUST_DEVICE_KEY,
            ENCRYPTED_PIN_KEY,
            PIN_LENGTH_KEY,
            PIN_PROTECTED_USER_KEY_KEY,
            PIN_PROTECTED_USER_KEY_KEY_ENVELOPE,
        )
        val plainEditor = sharedPreferences.edit()
        for (baseKey in plainKeys) {
            plainEditor.remove("bwPreferencesStorage:${baseKey.appendIdentifier(userId)}")
        }
        if (!plainEditor.commit()) return false

        val encryptedKeys = listOf(
            DEVICE_KEY_KEY,
            USER_AUTO_UNLOCK_KEY_KEY,
            BIOMETRICS_UNLOCK_KEY,
            BIOMETRICS_INIT_VECTOR_KEY,
        )
        val keystoreEditor = keystoreEncryptedPreferences.edit()
        for (baseKey in encryptedKeys) {
            keystoreEditor.remove(baseKey.appendIdentifier(userId))
        }
        if (!keystoreEditor.commit()) return false

        val legacyEditor = encryptedSharedPreferences.edit()
        for (baseKey in encryptedKeys) {
            legacyEditor.remove("bwSecureStorage:${baseKey.appendIdentifier(userId)}")
        }
        if (!legacyEditor.commit()) return false

        getMutableBiometricUnlockKeyFlow(userId = userId).tryEmit(null)
        getMutablePinProtectedUserKeyFlow(userId = userId).tryEmit(null)
        getMutableEphemeralPinProtectedUserKeyEnvelopeFlow(userId = userId).tryEmit(null)
        getMutablePersistentPinProtectedUserKeyEnvelopeFlow(userId = userId).tryEmit(null)
        return true
    }

    override fun verifySignedOutOnDisk(userId: String): Boolean {
        // A commit without changes writes whatever `apply()` hasn't written yet, or failed to.
        val isWritten = listOf(
            sharedPreferences,
            keystoreEncryptedPreferences,
            encryptedSharedPreferences,
        )
            .map { it.edit().commit() }
            .all { it }
        return isWritten &&
            userState?.accounts.orEmpty().keys.none { it.equals(userId, ignoreCase = true) } &&
            keystoreEncryptedPreferences.keyNames().none {
                it.equals(ACCOUNT_TOKENS_KEY.appendIdentifier(userId), ignoreCase = true)
            }
    }

    override fun deleteEndedAccountOnDisk(userId: String): Boolean {
        if (userId.isBlank()) return false
        storeDeviceKey(userId = userId, deviceKey = null)
        storePendingAuthRequest(userId = userId, pendingAuthRequest = null)
        // All features keep their settings in these files, with the user ID in the key.
        val files = listOf(sharedPreferences, keystoreEncryptedPreferences)
        val suffix = "_$userId"
        fun SharedPreferences.keysOfUser() = keyNames().filter {
            it.endsWith(suffix, ignoreCase = true) || it.contains("${suffix}_", ignoreCase = true)
        }
        files.forEach { file ->
            file.edit().apply { file.keysOfUser().forEach { remove(it) } }.commit()
        }
        // The old encrypted file can't list its keys without opening every value in it, also those
        // of other accounts. Nothing new is stored there, so the names are known.
        val oldKeys = setOf(userId, VaultKeyringUuid.canonicalize(userId))
            .flatMap { id ->
                LEGACY_ENCRYPTED_KEYS.map { "bwSecureStorage:${it.appendIdentifier(id)}" }
            }
        encryptedSharedPreferences.edit().apply { oldKeys.forEach { remove(it) } }.commit()
        return verifySignedOutOnDisk(userId = userId) &&
            files.all { it.keysOfUser().isEmpty() } &&
            oldKeys.none { encryptedSharedPreferences.contains(it) }
    }

    /** The names of all keys. Never opens a value: one that is damaged may belong to anyone. */
    private fun SharedPreferences.keyNames(): Set<String> =
        (this as? KeyNamesSource)?.keyNames ?: all.keys

    override fun getAuthenticatorSyncUnlockKey(userId: String): String? =
        getEncryptedString(AUTHENTICATOR_SYNC_UNLOCK_KEY.appendIdentifier(userId))

    override fun storeAuthenticatorSyncUnlockKey(
        userId: String,
        authenticatorSyncUnlockKey: String?,
    ) {
        if (authenticatorSyncUnlockKey != null) return
        putEncryptedString(
            key = AUTHENTICATOR_SYNC_UNLOCK_KEY.appendIdentifier(userId),
            value = null,
        )
    }

    override fun getShouldUseKeyConnectorFlow(userId: String): Flow<Boolean?> =
        getMutableShouldUseKeyConnectorFlowMap(userId = userId)
            .onSubscription { emit(getShouldUseKeyConnector(userId = userId)) }

    override fun getShouldUseKeyConnector(
        userId: String,
    ): Boolean? = getBoolean(key = USES_KEY_CONNECTOR.appendIdentifier(userId))

    override fun storeShouldUseKeyConnector(userId: String, shouldUseKeyConnector: Boolean?) {
        putBoolean(
            key = USES_KEY_CONNECTOR.appendIdentifier(userId),
            value = shouldUseKeyConnector,
        )
        getMutableShouldUseKeyConnectorFlowMap(userId = userId).tryEmit(shouldUseKeyConnector)
    }

    override fun getIsTdeLoginComplete(
        userId: String,
    ): Boolean? = getBoolean(key = TDE_LOGIN_COMPLETE.appendIdentifier(userId))

    override fun storeIsTdeLoginComplete(userId: String, isTdeLoginComplete: Boolean?) {
        putBoolean(TDE_LOGIN_COMPLETE.appendIdentifier(userId), isTdeLoginComplete)
    }

    override fun getShouldTrustDevice(
        userId: String,
    ): Boolean? = getBoolean(key = SHOULD_TRUST_DEVICE_KEY.appendIdentifier(userId))

    override fun storeShouldTrustDevice(userId: String, shouldTrustDevice: Boolean?) {
        if (shouldTrustDevice == true && isKeyringAccount(userId)) {
            Timber.w("Refusing shouldTrustDevice=true write for keyring account.")
            return
        }
        putBoolean(SHOULD_TRUST_DEVICE_KEY.appendIdentifier(userId), shouldTrustDevice)
    }

    override fun getInvalidUnlockAttempts(userId: String): Int? =
        getInt(key = INVALID_UNLOCK_ATTEMPTS_KEY.appendIdentifier(userId))

    override fun storeInvalidUnlockAttempts(
        userId: String,
        invalidUnlockAttempts: Int?,
    ) {
        putInt(
            key = INVALID_UNLOCK_ATTEMPTS_KEY.appendIdentifier(userId),
            value = invalidUnlockAttempts,
        )
    }

    override fun getLocalUserDataKey(userId: String): String? =
        getString(key = LOCAL_USER_DATA_KEY.appendIdentifier(userId))

    override fun storeLocalUserDataKey(userId: String, wrappedKey: String?) {
        putString(key = LOCAL_USER_DATA_KEY.appendIdentifier(userId), value = wrappedKey)
    }

    override fun getAccountCryptographicState(userId: String): WrappedAccountCryptographicState? =
        getEncryptedString(key = ACCOUNT_CRYPTOGRAPHIC_STATE_KEY.appendIdentifier(userId))?.let {
            json.decodeFromStringOrNull(wrappedAccountCryptographicStateSerializer, it)
        }

    override fun storeAccountCryptographicState(
        userId: String,
        accountCryptographicState: WrappedAccountCryptographicState?,
    ) {
        putEncryptedString(
            key = ACCOUNT_CRYPTOGRAPHIC_STATE_KEY.appendIdentifier(userId),
            value = accountCryptographicState?.let {
                json.encodeToString(wrappedAccountCryptographicStateSerializer, it)
            },
        )
    }

    override fun getUserKeyId(userId: String): String? =
        getString(key = USER_KEY_ID_KEY.appendIdentifier(userId))

    override fun storeUserKeyId(userId: String, userKeyId: String?) {
        putString(key = USER_KEY_ID_KEY.appendIdentifier(userId), value = userKeyId)
    }

    override fun getUserAutoUnlockKey(userId: String): String? =
        getEncryptedString(key = USER_AUTO_UNLOCK_KEY_KEY.appendIdentifier(userId))

    override fun storeUserAutoUnlockKey(
        userId: String,
        userAutoUnlockKey: String?,
    ) {
        if (userAutoUnlockKey != null && isKeyringAccount(userId)) {
            Timber.w("Refusing userAutoUnlockKey write for keyring account.")
            return
        }
        putEncryptedString(
            key = USER_AUTO_UNLOCK_KEY_KEY.appendIdentifier(userId),
            value = userAutoUnlockKey,
        )
    }

    override fun getDeviceKey(
        userId: String,
    ): String? = getEncryptedString(key = DEVICE_KEY_KEY.appendIdentifier(userId))

    override fun storeDeviceKey(
        userId: String,
        deviceKey: String?,
    ) {
        if (deviceKey != null && isKeyringAccount(userId)) {
            Timber.w("Refusing deviceKey write for keyring account.")
            return
        }
        putEncryptedString(key = DEVICE_KEY_KEY.appendIdentifier(userId), value = deviceKey)
    }

    override fun getPendingAuthRequest(
        userId: String,
    ): PendingAuthRequestJson? =
        getEncryptedString(key = PENDING_ADMIN_AUTH_REQUEST_KEY.appendIdentifier(userId))
            ?.let { json.decodeFromStringOrNull(it) }

    override fun storePendingAuthRequest(
        userId: String,
        pendingAuthRequest: PendingAuthRequestJson?,
    ) {
        putEncryptedString(
            key = PENDING_ADMIN_AUTH_REQUEST_KEY.appendIdentifier(userId),
            value = pendingAuthRequest?.let { json.encodeToString(it) },
        )
    }

    override fun getUserBiometricInitVector(userId: String): ByteArray? =
        getEncryptedString(key = BIOMETRICS_INIT_VECTOR_KEY.appendIdentifier(userId))
            ?.toByteArray(Charsets.ISO_8859_1)

    override fun storeUserBiometricInitVector(userId: String, iv: ByteArray?) {
        if (iv != null && isKeyringAccount(userId)) {
            Timber.w("Refusing userBiometricInitVector write for keyring account.")
            return
        }
        putEncryptedString(
            key = BIOMETRICS_INIT_VECTOR_KEY.appendIdentifier(userId),
            value = iv?.toString(Charsets.ISO_8859_1),
        )
    }

    override fun getUserBiometricUnlockKey(userId: String): String? =
        getEncryptedString(key = BIOMETRICS_UNLOCK_KEY.appendIdentifier(userId))

    override fun storeUserBiometricUnlockKey(
        userId: String,
        biometricsKey: String?,
    ) {
        if (biometricsKey != null && isKeyringAccount(userId)) {
            Timber.w("Refusing userBiometricUnlockKey write for keyring account.")
            return
        }
        putEncryptedString(
            key = BIOMETRICS_UNLOCK_KEY.appendIdentifier(userId),
            value = biometricsKey,
        )
        getMutableBiometricUnlockKeyFlow(userId).tryEmit(biometricsKey)
    }

    override fun getUserBiometricUnlockKeyFlow(userId: String): Flow<String?> =
        getMutableBiometricUnlockKeyFlow(userId)
            .onSubscription { emit(getUserBiometricUnlockKey(userId = userId)) }

    @Deprecated(
        "Use getEphemeralPinProtectedUserKeyEnvelope and " +
            "getPersistentPinProtectedUserKeyEnvelope instead.",
    )
    override fun getPinProtectedUserKey(userId: String): String? =
        ephemeralPinProtectedUserKeys[userId]
            ?: getString(key = PIN_PROTECTED_USER_KEY_KEY.appendIdentifier(userId))

    @Deprecated(
        "Use storeEphemeralPinProtectedUserKeyEnvelope and " +
            "storePersistentPinProtectedUserKeyEnvelope instead.",
    )
    override fun storePinProtectedUserKey(
        userId: String,
        pinProtectedUserKey: String?,
        inMemoryOnly: Boolean,
    ) {
        if (pinProtectedUserKey != null && isKeyringAccount(userId)) {
            Timber.w("Refusing pinProtectedUserKey write for keyring account.")
            return
        }
        ephemeralPinProtectedUserKeys[userId] = pinProtectedUserKey
        if (inMemoryOnly) return
        putString(
            key = PIN_PROTECTED_USER_KEY_KEY.appendIdentifier(userId),
            value = pinProtectedUserKey,
        )
        getMutablePinProtectedUserKeyFlow(userId).tryEmit(pinProtectedUserKey)
    }

    @Deprecated(
        "Use getEphemeralPinProtectedUserKeyEnvelopeFlow and " +
            "getPersistentPinProtectedUserKeyEnvelopeFlow instead.",
    )
    override fun getPinProtectedUserKeyFlow(userId: String): Flow<String?> =
        getMutablePinProtectedUserKeyFlow(userId)
            .onSubscription { emit(getPinProtectedUserKey(userId = userId)) }

    override fun getPinProtectedUserKeyEnvelope(
        userId: String,
    ): String? = getEphemeralPinProtectedUserKeyEnvelope(userId = userId)
        ?: getPersistentPinProtectedUserKeyEnvelope(userId = userId)

    override fun getEphemeralPinProtectedUserKeyEnvelope(
        userId: String,
    ): String? = ephemeralPinProtectedUserKeyEnvelopes[userId]

    override fun getPersistentPinProtectedUserKeyEnvelope(
        userId: String,
    ): String? = getString(key = PIN_PROTECTED_USER_KEY_KEY_ENVELOPE.appendIdentifier(userId))

    override fun storeEphemeralPinProtectedUserKeyEnvelope(
        userId: String,
        pinProtectedUserKeyEnvelope: String?,
    ) {
        if (pinProtectedUserKeyEnvelope != null && isKeyringAccount(userId)) {
            Timber.w("Refusing ephemeralPinProtectedUserKeyEnvelope write for keyring account.")
            return
        }
        ephemeralPinProtectedUserKeyEnvelopes[userId] = pinProtectedUserKeyEnvelope
        getMutableEphemeralPinProtectedUserKeyEnvelopeFlow(userId = userId)
            .tryEmit(pinProtectedUserKeyEnvelope)
    }

    override fun storePersistentPinProtectedUserKeyEnvelope(
        userId: String,
        pinProtectedUserKeyEnvelope: String?,
    ) {
        if (pinProtectedUserKeyEnvelope != null && isKeyringAccount(userId)) {
            Timber.w("Refusing persistentPinProtectedUserKeyEnvelope write for keyring account.")
            return
        }
        putString(
            key = PIN_PROTECTED_USER_KEY_KEY_ENVELOPE.appendIdentifier(userId),
            value = pinProtectedUserKeyEnvelope,
        )
        getMutablePersistentPinProtectedUserKeyEnvelopeFlow(userId = userId)
            .tryEmit(pinProtectedUserKeyEnvelope)
    }

    override fun getEphemeralPinProtectedUserKeyEnvelopeFlow(
        userId: String,
    ): Flow<String?> = getMutableEphemeralPinProtectedUserKeyEnvelopeFlow(userId = userId)
        .onSubscription { emit(getEphemeralPinProtectedUserKeyEnvelope(userId = userId)) }

    override fun getPersistentPinProtectedUserKeyEnvelopeFlow(
        userId: String,
    ): Flow<String?> = getMutablePersistentPinProtectedUserKeyEnvelopeFlow(userId = userId)
        .onSubscription { emit(getPersistentPinProtectedUserKeyEnvelope(userId = userId)) }

    /**
     * A remembered token is only valid on the server that gave it out, so it is kept per server.
     */
    private fun twoFactorTokenKey(email: String, identityUrl: String): String =
        TWO_FACTOR_TOKEN_KEY.appendIdentifier("${email}_$identityUrl")

    override fun getTwoFactorToken(email: String, identityUrl: String): String? {
        // An earlier build stored a token without its server. It is never used, only removed.
        putString(key = TWO_FACTOR_TOKEN_KEY.appendIdentifier(email), value = null)
        return getString(key = twoFactorTokenKey(email = email, identityUrl = identityUrl))
    }

    override fun storeTwoFactorToken(
        email: String,
        identityUrl: String,
        twoFactorToken: String?,
    ) {
        putString(
            key = twoFactorTokenKey(email = email, identityUrl = identityUrl),
            value = twoFactorToken,
        )
    }

    override fun getEncryptedPin(userId: String): String? =
        getString(key = ENCRYPTED_PIN_KEY.appendIdentifier(userId))

    override fun storeEncryptedPin(
        userId: String,
        encryptedPin: String?,
    ) {
        if (encryptedPin != null && isKeyringAccount(userId)) {
            Timber.w("Refusing encryptedPin write for keyring account.")
            return
        }
        putString(
            key = ENCRYPTED_PIN_KEY.appendIdentifier(userId),
            value = encryptedPin,
        )
    }

    override fun getPinLength(userId: String): Int? =
        getInt(key = PIN_LENGTH_KEY.appendIdentifier(userId))

    override fun storePinLength(userId: String, pinLength: Int?) {
        if (pinLength != null && isKeyringAccount(userId)) {
            Timber.w("Refusing pinLength write for keyring account.")
            return
        }
        putInt(
            key = PIN_LENGTH_KEY.appendIdentifier(userId),
            value = pinLength,
        )
    }

    override fun hasKeyringAccountProvenance(userId: String): Boolean = runCatching {
        val canonicalKey = provenancePrefKey(userId)
        if (sharedPreferences.getBoolean(canonicalKey, false)) {
            return@runCatching true
        }
        val legacyExactKey =
            "bwPreferencesStorage:${KEYRING_ACCOUNT_PROVENANCE_KEY.appendIdentifier(userId)}"
        if (legacyExactKey != canonicalKey &&
            sharedPreferences.getBoolean(legacyExactKey, false)
        ) {
            return@runCatching true
        }
        findLegacyProvenanceKeys(userId).any { key ->
            sharedPreferences.getBoolean(key, false)
        }
    }.getOrDefault(false)

    override fun storeKeyringAccountProvenance(
        userId: String,
        isKeyring: Boolean,
    ): Boolean {
        val canonicalKey = provenancePrefKey(userId)
        val legacyExactKey =
            "bwPreferencesStorage:${KEYRING_ACCOUNT_PROVENANCE_KEY.appendIdentifier(userId)}"
        val legacyKeys = runCatching { findLegacyProvenanceKeys(userId) }.getOrDefault(emptyList())
        return sharedPreferences
            .edit()
            .apply {
                if (isKeyring) {
                    putBoolean(canonicalKey, true)
                } else {
                    remove(canonicalKey)
                }
                if (legacyExactKey != canonicalKey) {
                    remove(legacyExactKey)
                }
                for (legacyKey in legacyKeys) {
                    if (legacyKey != canonicalKey) {
                        remove(legacyKey)
                    }
                }
            }
            .commit()
    }

    private fun findLegacyProvenanceKeys(userId: String): List<String> {
        val prefix = "bwPreferencesStorage:${KEYRING_ACCOUNT_PROVENANCE_KEY}_"
        val canonicalKey = provenancePrefKey(userId)
        return sharedPreferences.all.keys.filter { prefKey ->
            prefKey != canonicalKey &&
                prefKey.startsWith(prefix) &&
                VaultKeyringUuid.equalsCanonical(prefKey.removePrefix(prefix), userId)
        }
    }

    private fun provenancePrefKey(userId: String): String =
        "bwPreferencesStorage:" +
            KEYRING_ACCOUNT_PROVENANCE_KEY.appendIdentifier(
                VaultKeyringUuid.canonicalize(userId),
            )

    private fun isKeyringAccount(userId: String): Boolean =
        vaultKeyringAccountStore?.isKeyringAccount(userId) == true ||
            hasKeyringAccountProvenance(userId)

    override fun getOrganizationKeys(userId: String): Map<String, String>? =
        getString(key = ORGANIZATION_KEYS_KEY.appendIdentifier(userId))
            ?.let { json.decodeFromStringOrNull(it) }

    override fun storeOrganizationKeys(
        userId: String,
        organizationKeys: Map<String, String>?,
    ) {
        putString(
            key = ORGANIZATION_KEYS_KEY.appendIdentifier(userId),
            value = organizationKeys?.let { json.encodeToString(it) },
        )
    }

    override fun getOrganizations(
        userId: String,
    ): List<SyncResponseJson.Profile.Organization>? =
        getString(key = ORGANIZATIONS_KEY.appendIdentifier(userId))
            ?.let {
                // The organizations are stored as a map
                val organizationMap: Map<String, SyncResponseJson.Profile.Organization>? =
                    json.decodeFromStringOrNull(it)
                organizationMap?.values?.toList()
            }

    override fun getOrganizationsFlow(
        userId: String,
    ): Flow<List<SyncResponseJson.Profile.Organization>?> =
        getMutableOrganizationsFlow(userId = userId)
            .onSubscription { emit(getOrganizations(userId = userId)) }

    override fun storeOrganizations(
        userId: String,
        organizations: List<SyncResponseJson.Profile.Organization>?,
    ) {
        putString(
            key = ORGANIZATIONS_KEY.appendIdentifier(userId),
            value = organizations?.let { nonNullOrganizations ->
                // The organizations are stored as a map
                val organizationsMap = nonNullOrganizations.associateBy { it.id }
                json.encodeToString(organizationsMap)
            },
        )
        getMutableOrganizationsFlow(userId = userId).tryEmit(organizations)
    }

    override fun getMasterPasswordHash(userId: String): String? =
        getString(key = MASTER_PASSWORD_HASH_KEY.appendIdentifier(userId))

    override fun storeMasterPasswordHash(userId: String, passwordHash: String?) {
        putString(key = MASTER_PASSWORD_HASH_KEY.appendIdentifier(userId), value = passwordHash)
    }

    override fun getPolicies(userId: String): List<SyncResponseJson.Policy>? =
        getString(key = POLICIES_KEY.appendIdentifier(userId))
            ?.let {
                // The policies are stored as a map.
                val policiesMap = json.decodeFromStringOrNull(
                    deserializer = SafeMapSerializer(
                        keySerializer = String.serializer(),
                        valueSerializer = SyncResponseJson.Policy.serializer(),
                    ),
                    string = it,
                )
                policiesMap?.values?.toList()
            }

    override fun getPoliciesFlow(
        userId: String,
    ): Flow<List<SyncResponseJson.Policy>?> =
        getMutablePoliciesFlow(userId = userId)
            .onSubscription { emit(getPolicies(userId = userId)) }

    override fun storePolicies(userId: String, policies: List<SyncResponseJson.Policy>?) {
        putString(
            key = POLICIES_KEY.appendIdentifier(userId),
            value = policies?.let { nonNullPolicies ->
                // The policies are stored as a map.
                val policiesMap = nonNullPolicies.associateBy { it.id }
                json.encodeToString(policiesMap)
            },
        )
        getMutablePoliciesFlow(userId = userId).tryEmit(policies)
    }

    override fun getAccountTokens(userId: String): AccountTokensJson? =
        getEncryptedString(key = ACCOUNT_TOKENS_KEY.appendIdentifier(userId))
            ?.let { json.decodeFromStringOrNull<AccountTokensJson>(it) }
            .also { tokens ->
                if (tokens == null && hasStoredAccountTokens(userId = userId)) {
                    userIdsWithUnreadTokens += userId
                }
            }

    override fun hasStoredAccountTokens(userId: String): Boolean =
        keystoreEncryptedPreferences.contains(ACCOUNT_TOKENS_KEY.appendIdentifier(userId))

    override fun rereadAccountTokens() {
        userIdsWithUnreadTokens.toList().forEach { userId ->
            userIdsWithUnreadTokens -= userId
            var tokens = getAccountTokens(userId = userId) ?: return@forEach
            val flow = getMutableAccountTokensFlow(userId = userId)
            flow.tryEmit(tokens)
            // Others may store or remove tokens meanwhile: what is on the disk has the last word.
            while (true) {
                val current = getAccountTokens(userId = userId)
                if (current == tokens) break
                // Stored, but not to be opened just now: no sign-out. The next call goes on.
                if (current == null && hasStoredAccountTokens(userId = userId)) break
                flow.tryEmit(current)
                tokens = current ?: break
            }
        }
    }

    override fun getAccountTokensFlow(userId: String): Flow<AccountTokensJson?> =
        getMutableAccountTokensFlow(userId = userId)
            .onSubscription { emit(getAccountTokens(userId = userId)) }

    override fun storeAccountTokens(userId: String, accountTokens: AccountTokensJson?) {
        if (accountTokens != null && isKeyringAccount(userId)) {
            val committed = storeKeyringAccountProvenance(userId = userId, isKeyring = true)
            if (!committed) {
                Timber.w("Refusing keyring token write because provenance commit failed.")
                return
            }
        }
        putEncryptedString(
            key = ACCOUNT_TOKENS_KEY.appendIdentifier(userId),
            value = accountTokens?.let { json.encodeToString(it) },
        )
        userIdsWithUnreadTokens -= userId
        getMutableAccountTokensFlow(userId = userId).tryEmit(accountTokens)
    }

    override fun getOnboardingStatus(userId: String): OnboardingStatus? {
        return getString(key = ONBOARDING_STATUS_KEY.appendIdentifier(userId))?.let {
            json.decodeFromStringOrNull(it)
        }
    }

    override fun storeOnboardingStatus(userId: String, onboardingStatus: OnboardingStatus?) {
        putString(
            key = ONBOARDING_STATUS_KEY.appendIdentifier(userId),
            value = onboardingStatus?.let { json.encodeToString(it) },
        )
        getMutableOnboardingStatusFlow(userId = userId).tryEmit(onboardingStatus)
    }

    override fun getOnboardingStatusFlow(userId: String): Flow<OnboardingStatus?> {
        return getMutableOnboardingStatusFlow(userId = userId)
            .onSubscription { emit(getOnboardingStatus(userId = userId)) }
    }

    override fun getShowImportLogins(userId: String): Boolean? {
        return getBoolean(SHOW_IMPORT_LOGINS_KEY.appendIdentifier(userId))
    }

    override fun storeShowImportLogins(userId: String, showImportLogins: Boolean?) {
        putBoolean(
            key = SHOW_IMPORT_LOGINS_KEY.appendIdentifier(userId),
            value = showImportLogins,
        )
        getMutableShowImportLoginsFlow(userId = userId).tryEmit(showImportLogins)
    }

    override fun getShowImportLoginsFlow(userId: String): Flow<Boolean?> =
        getMutableShowImportLoginsFlow(userId)
            .onSubscription { emit(getShowImportLogins(userId)) }

    override fun getLastLockTimestamp(userId: String): Instant? {
        return getLong(key = LAST_LOCK_TIMESTAMP.appendIdentifier(userId))?.let {
            Instant.ofEpochMilli(it)
        }
    }

    override fun storeLastLockTimestamp(userId: String, lastLockTimestamp: Instant?) {
        putLong(
            key = LAST_LOCK_TIMESTAMP.appendIdentifier(userId),
            value = lastLockTimestamp?.toEpochMilli(),
        )
    }

    override fun getV2UpgradeToken(
        userId: String,
    ): V2UpgradeTokenJson? =
        getString(key = V2_UPGRADE_TOKEN.appendIdentifier(identifier = userId))?.let {
            json.decodeFromStringOrNull<V2UpgradeTokenJson>(string = it)
        }

    override fun storeV2UpgradeToken(userId: String, v2UpgradeToken: V2UpgradeTokenJson?) {
        putString(
            key = V2_UPGRADE_TOKEN.appendIdentifier(identifier = userId),
            value = v2UpgradeToken?.let { json.encodeToString(value = it) },
        )
    }

    override fun getV2EncryptedMigrationsGracePeriodStart(userId: String): Instant? =
        getLong(key = V2_ENCRYPTED_MIGRATIONS_GRACE_PERIOD_START.appendIdentifier(userId))
            ?.let { Instant.ofEpochMilli(it) }

    override fun storeV2EncryptedMigrationsGracePeriodStart(
        userId: String,
        gracePeriodStart: Instant?,
    ) {
        putLong(
            key = V2_ENCRYPTED_MIGRATIONS_GRACE_PERIOD_START.appendIdentifier(userId),
            value = gracePeriodStart?.toEpochMilli(),
        )
    }

    private fun generateAndStoreUniqueAppId(): String =
        UUID
            .randomUUID()
            .toString()
            .also {
                putString(key = UNIQUE_APP_ID_KEY, value = it)
            }

    private fun getMutableOnboardingStatusFlow(
        userId: String,
    ): MutableSharedFlow<OnboardingStatus?> =
        mutableOnboardingStatusFlowMap.getOrPut(userId) {
            bufferedMutableSharedFlow(replay = 1)
        }

    private fun getMutableShouldUseKeyConnectorFlowMap(
        userId: String,
    ): MutableSharedFlow<Boolean?> =
        mutableShouldUseKeyConnectorFlowMap.getOrPut(userId) {
            bufferedMutableSharedFlow(replay = 1)
        }

    private fun getMutableOrganizationsFlow(
        userId: String,
    ): MutableSharedFlow<List<SyncResponseJson.Profile.Organization>?> =
        mutableOrganizationsFlowMap.getOrPut(userId) {
            bufferedMutableSharedFlow(replay = 1)
        }

    private fun getMutablePoliciesFlow(
        userId: String,
    ): MutableSharedFlow<List<SyncResponseJson.Policy>?> =
        mutablePoliciesFlowMap.getOrPut(userId) {
            bufferedMutableSharedFlow(replay = 1)
        }

    private fun getMutableAccountTokensFlow(
        userId: String,
    ): MutableSharedFlow<AccountTokensJson?> =
        mutableAccountTokensFlowMap.getOrPut(userId) {
            bufferedMutableSharedFlow(replay = 1)
        }

    private fun getMutableShowImportLoginsFlow(
        userId: String,
    ): MutableSharedFlow<Boolean?> = mutableShowImportLoginsFlowMap.getOrPut(userId) {
        bufferedMutableSharedFlow(replay = 1)
    }

    private fun getMutableBiometricUnlockKeyFlow(
        userId: String,
    ): MutableSharedFlow<String?> = mutableBiometricUnlockKeyFlowMap.getOrPut(userId) {
        bufferedMutableSharedFlow(replay = 1)
    }

    private fun getMutablePinProtectedUserKeyFlow(
        userId: String,
    ): MutableSharedFlow<String?> = mutablePinProtectedUserKeyFlowMap.getOrPut(userId) {
        bufferedMutableSharedFlow(replay = 1)
    }

    private fun getMutableEphemeralPinProtectedUserKeyEnvelopeFlow(
        userId: String,
    ): MutableSharedFlow<String?> = mutableEphemeralPinProtectedUserKeyEnvelopeFlowMap.getOrPut(
        key = userId,
    ) { bufferedMutableSharedFlow(replay = 1) }

    private fun getMutablePersistentPinProtectedUserKeyEnvelopeFlow(
        userId: String,
    ): MutableSharedFlow<String?> = mutablePersistentPinProtectedUserKeyEnvelopeFlowMap.getOrPut(
        key = userId,
    ) { bufferedMutableSharedFlow(replay = 1) }

    private fun migrateAccountTokens() {
        userState
            ?.accounts
            .orEmpty()
            .values
            .forEach { accountJson ->
                @Suppress("DEPRECATION")
                accountJson.tokens?.let { storeAccountTokens(accountJson.profile.userId, it) }
            }
        userState = userState?.copy(
            accounts = userState
                ?.accounts
                ?.mapValues { (_, accountJson) -> accountJson.copy(tokens = null) }
                .orEmpty(),
        )
    }

    private fun removeLegacyUserKeys() {
        removeWithPrefix(prefix = MASTER_KEY_ENCRYPTION_USER_KEY)
    }

    private fun migrateAccountKeys() {
        userState
            ?.accounts
            .orEmpty()
            .values
            .forEach { account ->
                val userId = account.profile.userId
                val accountKeysKey = PROFILE_ACCOUNT_KEYS_KEY.appendIdentifier(userId)
                val privateKeyKey = MASTER_KEY_ENCRYPTION_PRIVATE_KEY.appendIdentifier(userId)
                val accountKeys = getLegacyEncryptedString(key = accountKeysKey)
                    ?.let { json.decodeFromStringOrNull<AccountKeysJson>(it) }
                val privateKey = accountKeys
                    ?.publicKeyEncryptionKeyPair
                    ?.wrappedPrivateKey
                    ?: getString(key = privateKeyKey)
                privateKey?.let {
                    storeAccountCryptographicState(
                        userId = userId,
                        accountCryptographicState = accountKeys.toAccountCryptographicState(it),
                    )
                    // Remove the Account Keys and Private Key
                    clearLegacyEncryptedString(key = accountKeysKey)
                    putString(key = privateKeyKey, value = null)
                }
            }
    }

    private fun migrateToKeystoreEncryption() {
        var isMigrated = false
        isMigrated = migrateKeyByPrefix(keyPrefix = AUTHENTICATOR_SYNC_SYMMETRIC_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = AUTHENTICATOR_SYNC_UNLOCK_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = ACCOUNT_CRYPTOGRAPHIC_STATE_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = USER_AUTO_UNLOCK_KEY_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = DEVICE_KEY_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = PENDING_ADMIN_AUTH_REQUEST_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = BIOMETRICS_INIT_VECTOR_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = BIOMETRICS_UNLOCK_KEY) || isMigrated
        isMigrated = migrateKeyByPrefix(keyPrefix = ACCOUNT_TOKENS_KEY) || isMigrated
        if (isMigrated) {
            Timber.d("AuthDiskSource has been migrated to keystore encrypted shared preferences")
        }
    }

    private fun clearAuthenticatorSyncKeys() {
        val accountIds = userState?.accounts.orEmpty().keys.flatMap { userId ->
            listOf(userId, VaultKeyringUuid.canonicalize(userId))
        }.toSet()

        val keystoreKeys = buildSet {
            add(AUTHENTICATOR_SYNC_SYMMETRIC_KEY)
            keystoreEncryptedPreferences
                .keyNames()
                .filterTo(this) {
                    it == AUTHENTICATOR_SYNC_SYMMETRIC_KEY ||
                        it.startsWith("${AUTHENTICATOR_SYNC_UNLOCK_KEY}_")
                }
            accountIds.forEach { id ->
                add(AUTHENTICATOR_SYNC_UNLOCK_KEY.appendIdentifier(id))
            }
        }
        val presentKeystoreKeys = keystoreKeys.filter { keystoreEncryptedPreferences.contains(it) }
        if (presentKeystoreKeys.isNotEmpty()) {
            keystoreEncryptedPreferences.edit().apply {
                presentKeystoreKeys.forEach { remove(it) }
            }.commit()
        }

        val legacyKeys = buildSet {
            add("bwSecureStorage:$AUTHENTICATOR_SYNC_SYMMETRIC_KEY")
            accountIds.forEach { id ->
                add("bwSecureStorage:${AUTHENTICATOR_SYNC_UNLOCK_KEY.appendIdentifier(id)}")
            }
        }
        val presentLegacyKeys = legacyKeys.filter { encryptedSharedPreferences.contains(it) }
        if (presentLegacyKeys.isNotEmpty()) {
            encryptedSharedPreferences.edit().apply {
                presentLegacyKeys.forEach { remove(it) }
            }.commit()
        }
    }
}
