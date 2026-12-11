import AuthenticationServices
import Foundation
import Security

@main
enum CredentialStoreTests {
    static func main() throws {
        let es256 = try PasskeyAlgorithm.select(from: [-7])
        let legacy = try PasskeyAlgorithm.stored(nil)
        precondition(es256 == .es256 && legacy == .es256)
        if #available(macOS 26.6, *) {
            let es384 = try PasskeyAlgorithm.select(from: [-35])
            let saved = try PasskeyAlgorithm.stored("ES384")
            precondition(es384 == .es384 && saved == .es384)
        }
        if #available(macOS 26.0, *) {
            let mlDSA65 = try PasskeyAlgorithm.select(from: [-49])
            let mlDSA87 = try PasskeyAlgorithm.select(from: [-50])
            let mixed = try PasskeyAlgorithm.select(from: [-7, -49])
            let saved = try PasskeyAlgorithm.stored("ML-DSA-65")
            precondition(mlDSA65 == .mlDSA65 && mixed == .es256 && saved == .mlDSA65)
            precondition(mlDSA87 == .mlDSA87)
        }
        let keyID = Data([1, 2, 3])
        let staleID = Data([4, 5, 6])
        let unknownID = Data([7, 8, 9])
        let metadata = CredentialMetadata(
            relyingParty: "example.com", userName: "alice",
            userHandle: Data([42]), createdAt: Date(timeIntervalSince1970: 1234), backupEligible: nil
        )
        let encoded = try JSONEncoder().encode(metadata)
        let identity = metadata.identity(credentialID: keyID)
        let staleIdentity = metadata.identity(credentialID: staleID)
        let attributes: [[String: Any]] = [
            [kSecAttrAccount as String: keyID.base64EncodedString(), kSecAttrGeneric as String: encoded],
            [kSecAttrAccount as String: unknownID.base64EncodedString(), kSecAttrGeneric as String: Data("invalid json".utf8)],
        ]

        // Metadata survives even when AutoFill is disabled and its index is empty.
        let withoutAutoFill = CredentialStore.merge(attributes: attributes, identities: [])
        precondition(withoutAutoFill.count == 2)
        let stored = withoutAutoFill.first { $0.credentialID == keyID }!
        precondition(stored.metadata == metadata)
        precondition(stored.identity?.userHandle == metadata.userHandle)
        precondition(stored.hasKey)
        precondition(stored.algorithm == "ES256")

        // The catalog preserves explicitly recorded algorithms.
        var metadataWithAlgorithm = metadata
        metadataWithAlgorithm.algorithm = "EdDSA"
        let encodedWithAlgorithm = try JSONEncoder().encode(metadataWithAlgorithm)
        let recordsWithAlgorithm = CredentialStore.merge(attributes: [[
            kSecAttrAccount as String: keyID.base64EncodedString(),
            kSecAttrGeneric as String: encodedWithAlgorithm,
        ]], identities: [])
        precondition(recordsWithAlgorithm.first?.algorithm == "EdDSA")

        // Existing keys without metadata get their names from the AutoFill index.
        let oldAttributes = [[kSecAttrAccount as String: keyID.base64EncodedString()]]
        let oldKey = CredentialStore.merge(attributes: oldAttributes, identities: [identity])
        precondition(oldKey.count == 1)
        precondition(oldKey[0].userName == "alice" && oldKey[0].hasKey)
        precondition(oldKey[0].algorithm == "ES256")

        // A stale AutoFill entry must remain visible for a deletion retry.
        let combined = CredentialStore.merge(attributes: attributes, identities: [identity, staleIdentity])
        precondition(combined.count == 3)
        precondition(combined.first { $0.credentialID == staleID }?.hasKey == false)
        precondition(combined.first { $0.credentialID == staleID }?.algorithm == nil)
        precondition(combined.first { $0.credentialID == keyID }?.metadata == metadata)

        // Missing or malformed metadata must not hide a deletable key.
        let unknown = combined.first { $0.credentialID == unknownID }!
        precondition(unknown.hasKey && unknown.metadata == nil)
        precondition(unknown.relyingParty == "Unknown website")
        precondition(Set(combined.map(\.id)).count == combined.count)
        precondition(CredentialStore.merge(attributes: [], identities: []).isEmpty)

        // Website requests must never match another RP or an unavailable key.
        let matches = CredentialStore.matchingPasskeys(in: combined, relyingParty: "example.com", allowedCredentials: [])
        precondition(matches.map(\.credentialID) == [keyID])
        precondition(CredentialStore.matchingPasskeys(in: combined, relyingParty: "other.example.com", allowedCredentials: []).isEmpty)

        // An explicit allow-list containing a deleted key must report no match,
        // even if a different credential for the same website still exists.
        precondition(CredentialStore.matchingPasskeys(in: combined, relyingParty: "example.com", allowedCredentials: [staleID]).isEmpty)
        precondition(CredentialStore.matchingPasskeys(in: combined, relyingParty: "example.com", allowedCredentials: [keyID]).count == 1)

        // Isolate the AAGUID experiment while preserving the backup flags
        // required by macOS. These flags do not describe our physical storage.
        precondition(Passkey.registrationFlags == 0x5d)
        precondition(Passkey.registrationFlags & 0x18 == 0x18)
        precondition(Passkey.aaguid.count == 16)
        precondition(Passkey.aaguid.map { String(format: "%02x", $0) }.joined() == "b43e6a34f345407f9ba21ae73907faca")
        let deviceBound = CredentialMetadata(
            relyingParty: metadata.relyingParty, userName: metadata.userName,
            userHandle: metadata.userHandle, createdAt: metadata.createdAt,
            backupEligible: false
        )
        let decodedDeviceBound = try JSONDecoder().decode(CredentialMetadata.self, from: JSONEncoder().encode(deviceBound))
        precondition(Passkey.assertionFlags(for: decodedDeviceBound) == 0x05)
        let newRegistration = CredentialMetadata(
            relyingParty: metadata.relyingParty, userName: metadata.userName,
            userHandle: metadata.userHandle, createdAt: metadata.createdAt,
            backupEligible: Passkey.registrationFlags & 0x08 != 0
        )
        precondition(Passkey.registrationFlags & 0xbf == Passkey.assertionFlags(for: newRegistration))

        // Older JSON does not contain the new field. Its assertion flags must
        // still match what was sent when those credentials were registered.
        let oldJSON = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        precondition(oldJSON["backupEligible"] == nil)
        let decodedOld = try JSONDecoder().decode(CredentialMetadata.self, from: encoded)
        precondition(decodedOld.backupEligible == nil)
        precondition(Passkey.assertionFlags(for: decodedOld) == 0x1d)
        precondition(Passkey.assertionFlags(for: nil) == 0x1d)

        // Website-supplied account names cannot add lines or reorder text.
        precondition(displayName("alice") == "alice")
        precondition(displayName("alice\n\nVerified by your bank") == "aliceVerified by your bank")
        precondition(displayName("a\u{202E}b\u{2028}c\u{0}") == "abc")
        let long = displayName(String(repeating: "x", count: 100))
        precondition(long.count == 64 && long.hasSuffix("…"))
        let spoofed = CredentialMetadata(
            relyingParty: "example.com", userName: "eve\nbank.example",
            userHandle: Data([1]), createdAt: Date(), backupEligible: false
        )
        let spoofedRecord = CredentialStore.merge(
            attributes: [[kSecAttrAccount as String: unknownID.base64EncodedString(), kSecAttrGeneric as String: try JSONEncoder().encode(spoofed)]],
            identities: []
        )
        precondition(spoofedRecord[0].userName == "evebank.example")

        // A key must only sign for the website it was registered for.
        try Passkey.checkRelyingParty("example.com", for: metadata)
        try Passkey.checkRelyingParty("other.example.com", for: nil)
        do {
            try Passkey.checkRelyingParty("other.example.com", for: metadata)
            preconditionFailure("Signed for the wrong relying party")
        } catch PasskeyError.relyingPartyMismatch {}
        print("Credential catalog checks passed")
    }
}
