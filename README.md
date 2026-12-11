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

- Registration uses the first supported algorithm offered by the website. idbat supports ES256 (P-256 with SHA-256), experimental ML-DSA-65 (COSE `-49`) and ML-DSA-87 (COSE `-50`) on macOS 26 or later, and experimental ES384 (P-384 with SHA-384, COSE `-35`) on macOS 26.6 or later with Secure Enclave P-384 support. Assertions use the algorithm saved with the credential. Older credentials without algorithm metadata use ES256.
- Private keys are generated and used in the Secure Enclave. The local, device-only Keychain stores encrypted representations for ES256 and ML-DSA and holds the ES384 key as a Secure Enclave `SecKey` item. Registration and authentication require a Mac with an available Secure Enclave; there is no software-key fallback.
- The extension asks macOS to verify the user before it creates or uses a key. Touch ID or the Mac password may be used. Secure Enclave keys also require user presence through their access-control policy. Sign-in starts verification automatically when the provider interface appears.
- Credentials use `none` attestation and a zero signature counter.
- The provider saves credential metadata in `ASCredentialIdentityStore` so Safari can find the passkey again.
- The app and extension share a Keychain access group. Website, account, user handle, and creation date are saved as attributes alongside each encrypted key representation. Listing credentials reads attributes only. AutoFill entries with missing keys are also shown so they can be removed. Existing keys without saved metadata use AutoFill names when available on macOS 14.4 or later; otherwise they appear with an unknown website/account.
- When a sign-in request reaches idbat without a matching local key, the provider shows **Passkey not found**. Closing that message returns a credential-not-found error to macOS. If Safari does not invoke idbat, the browser and website control the failure indication.

## Important prototype limitations

This is for testing with disposable accounts. There is no migration, recovery, security review, or protection against orphaned keys if a website rejects a registration after the extension finishes. Deletion is permanent; keep another way to sign in.

Apple's credential provider flow currently appears to require the WebAuthn backup eligibility and backup state flags to be set. This prototype sets both flags, even though its device-bound keys have no backup. **The flags therefore do not accurately describe the key's storage.** Resolving that platform limitation is required before presenting this as a trustworthy device-bound passkey provider.

Building and running the extension requires a configured developer team. Use a signed build and the browser test below to verify registration and sign-in.

## Verify passkey signatures with the local test server

Build and run the signed app and enable **idbat Passkeys** in AutoFill settings. From the repository root, start the test server with Node.js 24.22 or later. Each instance offers exactly one algorithm.

| Algorithm | Command | URL |
| --- | --- | --- |
| ML-DSA-65 (COSE `-49`) | `node Tests/mldsa65-test-site.mjs` | [localhost:8765](http://localhost:8765) |
| ES384 (COSE `-35`) | `IDBAT_TEST_PORT=8766 node Tests/mldsa65-test-site.mjs --es384` | [localhost:8766](http://localhost:8766) |
| ML-DSA-87 (COSE `-50`) | `IDBAT_TEST_PORT=8767 node Tests/mldsa65-test-site.mjs --mldsa87` | [localhost:8767](http://localhost:8767) |

1. Open the URL in **Chrome**, click **Register**, and choose idbat. Check that the page reports the expected algorithm and that the same algorithm appears in idbat’s passkey list.
2. Open the **same URL**, including the port, in **Safari**. Click **Sign in** and use the registered passkey. The server reports success with the algorithm name, for example **Signed in. ES384 signature verified.**
3. Keep the same server process running between registration and sign-in. Each process saves one test credential in memory. A restart clears the server’s registration, so register again before signing in.

The server checks the challenge, origin, relying-party ID hash, and user presence and verification flags. At registration it checks the credential ID and imports the COSE public key for the offered algorithm. At sign-in it checks the credential ID and verifies the assertion signature over `authenticatorData || SHA-256(clientDataJSON)` using that stored public key.

Chrome registration followed by Safari sign-in was verified for all three algorithms. On the tested Safari setup, an ML-DSA-65-only or ES384-only registration request reached idbat as ES256. If registration fails, check the received and selected COSE IDs in the provider log.

```sh
/usr/bin/log show --last 5m --style compact --predicate 'subsystem == "re.noa.idbat.provider" AND category == "registration"'
```
