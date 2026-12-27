# Changelog

All notable changes to Krotri Vault / Ky Vault for Android are documented here.

## [Unreleased]

### Added
- Initial GPL-3.0-only fork baseline from `bitwarden/android` (`v2026.12.0-bwpm`, `ea356b94`).
- Stripped all six proprietary Google/Firebase/Play libraries from every flavor.
- Source-built `bitwarden-uniffi` SDK build script (`scripts/build-sdk.sh`) enforcing `--cfg bitwarden_ensure_non_commercial`.
- Raised `minSdk` to 31 (Android 12+) per D10 / A9 with automated compliance tests.
- Added `brand` (`krotri`, `ky`) × `channel` (`play`, `github`, `fdroid`) product flavors, release `signingConfigs`, CI/release workflows, and Google Play store documentation.
- Krotri accounts: unlock with fingerprint or device PIN, and a fresh sign-in in the browser each time you sign in with Krotri.
- Krotri accounts: a switch in Account security turns unlocking with fingerprint or device PIN on and off. "Not now" is remembered until you use that switch or log out.
- "Delete your Krotri account" in Account security opens the account page in the browser for accounts on the hosted server. That page deletes the account and everything in all Krotri apps.

- Krotri accounts: deleting an item for good and deleting an attachment ask for a second confirmation that this app can't give yet. The app now says so and points to the browser.
- Krotri Vault signs in to Krotri's own server only and no longer offers "Self-hosted". Ky Vault keeps the choice.
- Krotri accounts: the first screen shows only the Krotri sign-in, and Sends are off. An existing Send can still be deleted.
- Krotri keyring accounts keep their key, sign-in and vault on the device when the server refuses a refresh or cannot be reached. A refusal, a restart of the phone or 24 hours since the server last accepted the sign-in only pauses access. A refusal ends with a new sign-in; the other two end as soon as the server answers. So connect to the internet once after restarting the phone.
- A Krotri keyring sign-out that cannot delete everything now says so and is finished at the next start. One that cannot be saved deletes nothing and says so.
- Krotri keyring accounts: a sync keeps the local data that the server's answer leaves out.
- New Krotri vaults use Bitwarden's V2 account keys, the same as the Krotri web app, and Krotri accounts only open with a complete set of them. If a new vault cannot be set up, nothing is saved and the app says so. Ky Vault is unchanged.
- A cached key that the Android Keystore cannot read for a moment is kept, and signing in again replaces one it can no longer use.

### Fixed
- An account without a password field on the lock screen now reads "Vault is locked" there.
- Account security: deleting the account has a card of its own, away from "Log out".
- Krotri accounts: a "Not now" that comes after a log out or a newer choice isn't stored, a late answer to an earlier prompt changes nothing about a newer one, and the app deletes an unused key in the background.
- Krotri accounts: the offer to unlock with fingerprint or device PIN and messages about a sign-in appear only for the account they belong to. If you cancel the prompt after "Enable", the app says that device unlock is off.
- Krotri accounts: a new personal item can be saved.
- Krotri accounts: the app no longer closes when the browser hands the sign-in back to it.
- If the Android Keystore can't be read for a moment, the app tries again instead of showing the account as signed out. If it takes longer, the account is back once you return to the app.
- Krotri accounts: the app asks the server once an hour, also in the background, whether the account still has access.
- An account whose key settings this app can't use (Argon2id: 16 to 1024 MB of memory, 2 to 10 iterations and a parallelism of 1 to 16 are supported; PBKDF2: 5,000 to 2,000,000 iterations) gets a message that says what to change in the web vault. It doesn't count as a wrong password.
- The app tells the server which Bitwarden client version it is built from, so the server also sends SSH key items. The Krotri sign-in names that version too.
- Each sign-in uses one server from start to finish, and each account uses its own server settings for requests, device approval, push registration and the password hint.
- "Remember me" for two-factor sign-in is kept per email address and server. A choice saved by an earlier build isn't used, so the code is asked for once more.
- Sharing a Send is off, with an explanation, when the server has no web vault address.
- Send links, website icons and links to the web vault, also the one under About, use the server of the open account, also while another server is selected for adding an account.
- An account that is already on the device can't be signed in on another server. Remove it from the device first.
- A sign-in that fails or is cancelled leaves an account that is already on the device signed in and open.
- A device approval is answered by the account it was sent to, also after switching accounts.
