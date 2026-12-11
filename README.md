# idbat

idbat is an Open Source passkey credential provider for macOS.
Unlike the passkey mechanism built into macOS, the created passkeys are tied to the secure enclave on the local machine.

## Using the software

If you have downloaded idbat.app from https://github.com/nresare/idbat/releases use the following steps:

1. Copy the idbat application to your Applications folder
2. Start the application
3. Click the `Open AutoFill settings` button to access the System Settings AutoFill & Passwords pane
4. Under `AutoFill from` enable idbat

## Things to be aware of

- There is no backup. I can not stress this enough. If your mac breaks or is lost, your keys are gone.
  Please do not depend on passkeys managed by idbat if you don't have a different way to authenticate as well.
- My testing indicates that latest Safari has a bug that that makes it such that when registering a key, its algorithm will be
  ES256, regardless of the preferences of the Relying Party. If you register your keys using another web browser, Safari will
  happily use them. If you start the idbat application, you can see the algorithm for each key.

## Building 

1. These steps require an active Apple developer license, as autocomplete extensions are required to be signed by an Apple
   issued identity. 
2. Open `idbat.xcodeproj` in Xcode 27 or later.
3. Choose your Apple Developer team for **both** the `idbat` and `IdbatProvider` targets under Signing & Capabilities. Change
   the bundle IDs if `re.noa.idbat` and `re.noa.idbat.provider` do not belong to your team. Keep the provider ID under the
   app ID. Both targets use Keychain Sharing with the group `$(AppIdentifierPrefix)re.noa.idbat.provider`; if you change the
   provider's bundle ID, update that group in both entitlements files to match.
4. Build and run the `idbat` scheme on your Mac.
5. Enable AutoFill from idbat in System settings as descibed above

You can verify the project compiles without signing with:

```sh
xcodebuild -project idbat.xcodeproj -scheme idbat \
  -derivedDataPath /tmp/idbat-derived CODE_SIGNING_ALLOWED=NO build
```

## Some details on the design

- Registration uses the first supported algorithm offered by the website. idbat supports ES256 (P-256 with SHA-256), ML-DSA-65 (COSE `-49`) and ML-DSA-87 (COSE `-50`), and ES384 (P-384 with SHA-384, COSE `-35`) on macOS 26.6 or later.
- Private keys are generated and used in the Secure Enclave. Registration and authentication require a Mac with an available Secure Enclave; there is no software-key fallback. The key material is encrypted by the secure enclave and stored in the macOS keychain. When a signature is required from a private key, the secure enclave decrypts the key into its own memory and generates the signature. This way, sensitive key material is never accessible outside of the secure enclave but the number of credentials stored is limited by the capacity of the macOS keychain, so storage should not become an issue.
- The extension asks macOS to verify the user before it creates or uses a key. Touch ID or the Mac password may be used. Secure Enclave keys also require user presence through their access-control policy. Sign-in starts verification automatically when the provider interface appears.
- This app don't use the signature counter mechanism in the Passkey standard, as it is a bit fiddly to get right and the 
  probability that has extracted key material from your secure enclave is pretty low anyway.
- The authenticator attestation mechanism in the Passkey standard is not used
- The provider saves credential metadata in `ASCredentialIdentityStore` so Safari can find the passkey again.
- The app and extension share a Keychain access group. Website, account, user handle, and creation date are saved as attributes alongside each encrypted key representation. Listing credentials reads attributes only. AutoFill entries with missing keys are also shown so they can be removed. Existing keys without saved metadata use AutoFill names when available on macOS 14.4 or later; otherwise they appear with an unknown website/account.
- When a sign-in request reaches idbat without a matching local key, the provider shows **Passkey not found**. Closing that message returns a credential-not-found error to macOS. If Safari does not invoke idbat, the browser and website control the failure indication.

Apple's credential provider flow requires the WebAuthn backup eligibility and backup state flags to be set, so from the point of view of a Relying Party the Passkey is being described as backed up and not device-bound, even though any idbat key is device-bound and have no backup. If anyone at Apple would like to address this, please be my guest :)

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
