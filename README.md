# idbat

idbat is an Open Source passkey credential provider for macOS.
Unlike the passkey mechanism built into macOS the created passkeys are tied to the secure enclave on the local machine.

This means that if the hardware is lost or broken, your passkeys will also be lost. Please do not depend on passkeys
managed by idbat if you don't have a different way to restore access.

## Build and try it

1. Open `idbat.xcodeproj` in Xcode 27 or later.
2. Choose your Apple Developer team for **both** the `idbat` and `IdbatProvider` targets under Signing & Capabilities. Change the bundle IDs if `re.noa.idbat` and `re.noa.idbat.provider` do not belong to your team. Keep the provider ID under the app ID. Both targets use Keychain Sharing with the group `$(AppIdentifierPrefix)re.noa.idbat.provider`; if you change the provider's bundle ID, update that group in both entitlements files to match.
3. Build and run the `idbat` scheme on your Mac.
4. Enable **idbat Passkeys** in System Settings → General → AutoFill & Passwords (the exact location varies by macOS version). The app has a button to open credential provider settings.
5. In Safari, visit [webauthn.io](https://webauthn.io), enter a test username, and choose **Register**. Select idbat as the passkey provider, then approve the local authentication prompt.
6. Try **Authenticate** with the same username. Safari should offer the idbat credential.
7. Open idbat to see saved credentials. The list refreshes when the app becomes active, or when you click **Refresh**. Use the trash button to delete a credential's local key and AutoFill entry. This does not remove the passkey registration from the website; manage that separately in the website's account settings.

You can verify the project compiles without signing with:

```sh
xcodebuild -project idbat.xcodeproj -scheme idbat \
  -derivedDataPath /tmp/idbat-derived CODE_SIGNING_ALLOWED=NO build
```

## Current design

- Registration uses the first supported algorithm offered by the website. idbat supports ES256 (P-256 with SHA-256) and, on macOS 26 or later, experimental ML-DSA-65 (COSE `-49`). Assertions use the algorithm saved with the credential. Older credentials without algorithm metadata use ES256.
- Private keys are generated and used in the Secure Enclave. The local, device-only Keychain stores their encrypted representations, not raw private keys. Registration and authentication require a Mac with an available Secure Enclave; there is no software-key fallback.
- The extension asks macOS to verify the user before it creates or uses a key. Touch ID or the Mac password may be used. Secure Enclave keys also require user presence through their access-control policy. Sign-in starts verification automatically when the provider interface appears.
- Credentials use `none` attestation and a zero signature counter.
- The provider saves credential metadata in `ASCredentialIdentityStore` so Safari can find the passkey again.
- The app and extension share a Keychain access group. Website, account, user handle, and creation date are saved as attributes alongside each encrypted key representation. Listing credentials reads attributes only. AutoFill entries with missing keys are also shown so they can be removed. Existing keys without saved metadata use AutoFill names when available on macOS 14.4 or later; otherwise they appear with an unknown website/account.
- When a sign-in request reaches idbat without a matching local key, the provider shows **Passkey not found**. Closing that message returns a credential-not-found error to macOS. If Safari does not invoke idbat, the browser and website control the failure indication.

## Important prototype limitations

This is for testing with disposable accounts. There is no migration, recovery, security review, or protection against orphaned keys if a website rejects a registration after the extension finishes. Deletion is permanent; keep another way to sign in.

Apple's credential provider flow currently appears to require the WebAuthn backup eligibility and backup state flags to be set. This prototype sets both flags, even though its device-bound keys have no backup. **The flags therefore do not accurately describe the key's storage.** Resolving that platform limitation is required before presenting this as a trustworthy device-bound passkey provider.

Building and running the extension requires a configured developer team. To check the complete flow, use a signed build and verify both registration and authentication in Safari.

## Test ML-DSA-65 in Chrome and Safari

1. Build and run the signed app and enable its AutoFill provider on macOS 26 or later.
2. Run `node Tests/mldsa65-test-site.mjs` with Node.js 24.22 or later, then open [the local test site](http://localhost:8765) in Chrome.
3. Click **Register** and choose idbat. The server accepts only the ML-DSA-65 COSE key produced by idbat. Confirm the passkey appears in the app with the **ML-DSA-65** label.
4. Open the same URL in Safari and click **Sign in**. The page reports success after the server verifies the ML-DSA-65 assertion signature. Keep the server running between the two steps, since it stores the test registration in memory.

On the tested Safari setup, registration delivered ES256 to idbat even though the website offered only ML-DSA-65. Registering in Chrome and signing in with that credential in Safari worked.

If the site reports ES256, check which COSE IDs macOS delivered to the provider and which one idbat selected:

```sh
/usr/bin/log show --last 5m --style compact --predicate 'subsystem == "re.noa.idbat.provider" AND category == "registration"'
```
