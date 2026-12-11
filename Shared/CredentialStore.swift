import AuthenticationServices
import Foundation
import LocalAuthentication
import Security

enum CredentialStoreError: LocalizedError {
    case keychain(OSStatus)
    case missingKey

    var errorDescription: String? {
        switch self {
        case .keychain(let status): "Keychain error: \(status)."
        case .missingKey: "The passkey could not be found in the Keychain."
        }
    }
}

struct CredentialMetadata: Codable, Equatable {
    let relyingParty: String
    let userName: String
    let userHandle: Data
    let createdAt: Date
    // Missing on older credentials, which registered with both backup flags set.
    let backupEligible: Bool?
    // Older credentials were all registered with ES256.
    var algorithm: String? = nil

    func identity(credentialID: Data) -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: relyingParty,
            userName: userName,
            credentialID: credentialID,
            userHandle: userHandle,
            recordIdentifier: credentialID.base64EncodedString()
        )
    }
}

struct StoredCredential: Identifiable {
    let credentialID: Data
    let metadata: CredentialMetadata?
    let identity: ASPasskeyCredentialIdentity?
    let hasKey: Bool

    var id: String { credentialID.base64EncodedString() }
    var relyingParty: String { metadata?.relyingParty ?? identity?.relyingPartyIdentifier ?? "Unknown website" }
    var userName: String { displayName(metadata?.userName ?? identity?.userName ?? "Unknown account") }
    var algorithm: String? { metadata?.algorithm ?? (hasKey ? "ES256" : nil) }
}

/// Account names come from websites. Remove control, formatting and line
/// break characters and cap the length so a name cannot rearrange the text
/// it is shown in.
func displayName(_ userName: String) -> String {
    let hidden = CharacterSet.controlCharacters.union(.newlines)
    let cleaned = String(String.UnicodeScalarView(userName.unicodeScalars.filter { !hidden.contains($0) }))
    return cleaned.count > 64 ? cleaned.prefix(63) + "…" : cleaned
}

/// Both targets use the provider's Keychain access group. Listing requests only
/// attributes; it never loads the encrypted key representations.
enum CredentialStore {
    private static let service = "is.idbat.passkeys.secure-enclave"
    private static let es384TagPrefix = Data("is.idbat.passkeys.es384.".utf8)

    private static func es384KeyQuery(credentialID: Data) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: es384TagPrefix + credentialID,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func createES384Key(
        credentialID: Data, accessControl: SecAccessControl, authenticationContext: LAContext
    ) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain as String: true,
            kSecUseAuthenticationContext as String: authenticationContext,
            kSecPrivateKeyAttrs as String: [
                kSecAttrApplicationTag as String: es384TagPrefix + credentialID,
                kSecAttrIsPermanent as String: true,
                kSecAttrAccessControl as String: accessControl,
            ],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            if let error { throw error.takeRetainedValue() as Error }
            throw CredentialStoreError.missingKey
        }
        return key
    }

    static func loadES384Key(credentialID: Data, authenticationContext: LAContext) throws -> SecKey {
        var query = es384KeyQuery(credentialID: credentialID)
        query[kSecUseAuthenticationContext as String] = authenticationContext
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw CredentialStoreError.missingKey }
        guard status == errSecSuccess else { throw CredentialStoreError.keychain(status) }
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else {
            throw CredentialStoreError.missingKey
        }
        return result as! SecKey
    }

    static func deleteES384Key(credentialID: Data) throws {
        let status = SecItemDelete(es384KeyQuery(credentialID: credentialID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialStoreError.keychain(status)
        }
    }

    private static var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func save(_ representation: Data, credentialID: Data, metadata: CredentialMetadata) throws {
        var query = baseQuery
        query[kSecAttrAccount as String] = credentialID.base64EncodedString()
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        query[kSecAttrGeneric as String] = try JSONEncoder().encode(metadata)
        query[kSecAttrLabel as String] = "\(metadata.relyingParty) — \(displayName(metadata.userName))"
        query[kSecValueData as String] = representation
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw CredentialStoreError.keychain(status) }
    }

    static func load(credentialID: Data) throws -> (representation: Data, metadata: CredentialMetadata?) {
        var query = baseQuery
        query[kSecAttrAccount as String] = credentialID.base64EncodedString()
        query[kSecReturnData as String] = true
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw CredentialStoreError.missingKey }
        guard status == errSecSuccess else { throw CredentialStoreError.keychain(status) }
        guard let attributes = result as? [String: Any],
              let data = attributes[kSecValueData as String] as? Data else { throw CredentialStoreError.missingKey }
        let metadata: CredentialMetadata?
        if let encoded = attributes[kSecAttrGeneric as String] as? Data {
            metadata = try JSONDecoder().decode(CredentialMetadata.self, from: encoded)
        } else {
            metadata = nil
        }
        return (data, metadata)
    }

    static func contains(credentialID: Data) throws -> Bool {
        var query = baseQuery
        query[kSecAttrAccount as String] = credentialID.base64EncodedString()
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else { throw CredentialStoreError.keychain(status) }
        return true
    }

    static func matchingPasskeys(in credentials: [StoredCredential], relyingParty: String, allowedCredentials: [Data]) -> [StoredCredential] {
        credentials.filter {
            $0.hasKey && $0.identity != nil && $0.relyingParty == relyingParty
                && (allowedCredentials.isEmpty || allowedCredentials.contains($0.credentialID))
        }
    }

    static func deleteKey(credentialID: Data) throws {
        // Remove a separately stored ES384 key before removing its catalog entry.
        try deleteES384Key(credentialID: credentialID)
        var query = baseQuery
        query[kSecAttrAccount as String] = credentialID.base64EncodedString()
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialStoreError.keychain(status)
        }
    }

    static func list() async throws -> [StoredCredential] {
        let identities: [ASPasskeyCredentialIdentity]
        if #available(macOS 14.4, *) {
            identities = await ASCredentialIdentityStore.shared.credentialIdentities(
                forService: nil, credentialIdentityTypes: .passkey
            ).compactMap { $0 as? ASPasskeyCredentialIdentity }
        } else {
            identities = []
        }
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialStoreError.keychain(status)
        }
        let attributes = result as? [[String: Any]] ?? []
        return merge(attributes: attributes, identities: identities)
    }

    static func merge(attributes: [[String: Any]], identities: [ASPasskeyCredentialIdentity]) -> [StoredCredential] {
        var records: [String: StoredCredential] = [:]
        for identity in identities {
            let record = StoredCredential(credentialID: identity.credentialID, metadata: nil, identity: identity, hasKey: false)
            records[record.id] = record
        }
        for item in attributes {
            guard let account = item[kSecAttrAccount as String] as? String,
                  let credentialID = Data(base64Encoded: account) else { continue }
            // Older items have no metadata. AutoFill identities can supply their names.
            let metadata = (item[kSecAttrGeneric as String] as? Data).flatMap {
                try? JSONDecoder().decode(CredentialMetadata.self, from: $0)
            }
            let identity = records[account]?.identity ?? metadata?.identity(credentialID: credentialID)
            records[account] = StoredCredential(credentialID: credentialID, metadata: metadata, identity: identity, hasKey: true)
        }
        return records.values.sorted {
            if $0.relyingParty != $1.relyingParty { return $0.relyingParty < $1.relyingParty }
            if $0.userName != $1.userName { return $0.userName < $1.userName }
            return $0.id < $1.id
        }
    }

    static func delete(_ credential: StoredCredential) async throws {
        // Delete the key first. If removing the AutoFill entry fails, list() still
        // shows that entry without a key, so the user can retry its removal.
        try deleteKey(credentialID: credential.credentialID)
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        if state.isEnabled, let identity = credential.identity {
            try await store.removeCredentialIdentities([identity])
        }
    }
}
