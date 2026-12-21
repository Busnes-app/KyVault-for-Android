# Google Play Data Safety — Krotri Vault (`org.kysecurity.vault`)

- **Does the app collect or share required user data?**
  - **Collected (for app functionality & account management only):**
    - Account info (email address / user ID): encrypted in transit, used solely to authenticate against the user's Krotri Vault server (`vault.krotri.app`).
    - App content (encrypted vault items, attachments): end-to-end encrypted on device before upload; server stores ciphertext only.
  - **Shared with third parties:** None.
  - **Analytics / Crash reporting / Advertising SDKs:** None (Firebase, Crashlytics, Google Play Billing, ML Kit, and Play In-App Review are stripped from every flavor).
- **Security practices:**
  - Data is encrypted in transit (HTTPS/TLS 1.3).
  - End-to-end encryption for vault contents.
  - Users can request account & data deletion via their Krotri Account (`https://id.krotri.app`).
