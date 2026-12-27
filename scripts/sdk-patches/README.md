# Patch for `bitwarden/sdk-internal`

`scripts/build-sdk.sh` applies `ky-v2-keys.patch` to the pinned SDK source before it builds the
Kotlin bindings. The patch adds one function, `CryptoClient.make_account_keys()`. It returns the V2
account keys which the SDK already knows how to make, without sending them anywhere, so that a new
hosted vault can store them together with the keyring envelope in one request. The patch contains
no encryption code of its own.

- **SDK commit here:** `569e77563934bc7ad4a2d685c5bce2ed0e95c398`.
- **SDK commit in KyVault-web:** `4a9eb239fa7f63132ad7a32cce9aeb5fae252243`. The patch was written
  for that one, so it is applied here with less context (`git apply -C2`).
- **One patch for both repositories.** Both check it against the same SHA-256 (`SHA256SUMS`;
  `vendor/sdk-internal` in KyVault-web). Change it in both at once.
- **Check:** `scripts/check-sdk-patch.sh`, which every SDK build runs first, and
  `scripts/test_release_verify.py` in CI.
- **Version:** a build with the patch ends in `-ky.1`. Raise the number when the patch changes.

Drop the patch once the SDK offers such a function itself.
