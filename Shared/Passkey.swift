import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication
import OSLog
import Security

enum PasskeyError: LocalizedError {
    case unsupportedAlgorithm
    case invalidPublicKey
    case signingFailed
    case invalidIdentity
    case secureEnclaveUnavailable
    case accessControlCreationFailed
    case relyingPartyMismatch

    var errorDescription: String? {
        switch self {
        case .unsupportedAlgorithm: "No supported passkey algorithm is available for this request."
        case .invalidPublicKey: "The generated public key has an unexpected format."
        case .signingFailed: "The Secure Enclave could not sign the passkey request."
        case .invalidIdentity: "The system did not provide a passkey identity."
        case .secureEnclaveUnavailable: "This Mac does not have an available Secure Enclave."
        case .accessControlCreationFailed: "Could not configure Secure Enclave key protection."
        case .relyingPartyMismatch: "This passkey belongs to a different website."
        }
    }
}

enum PasskeyAlgorithm: String {
    case es256 = "ES256"
    case es384 = "ES384"
    case mlDSA65 = "ML-DSA-65"
    case mlDSA87 = "ML-DSA-87"

    var coseID: Int {
        switch self {
        case .es256: -7
        case .es384: -35
        case .mlDSA65: -49
        case .mlDSA87: -50
        }
    }

    static func select(from offered: [Int]) throws -> Self {
        for id in offered {
            if id == Self.es256.coseID { return .es256 }
            if #available(macOS 26.6, *), id == Self.es384.coseID { return .es384 }
            if #available(macOS 26.0, *), id == Self.mlDSA65.coseID { return .mlDSA65 }
            if #available(macOS 26.0, *), id == Self.mlDSA87.coseID { return .mlDSA87 }
        }
        throw PasskeyError.unsupportedAlgorithm
    }

    static func stored(_ name: String?) throws -> Self {
        guard let name else { return .es256 }
        guard let algorithm = Self(rawValue: name) else { throw PasskeyError.unsupportedAlgorithm }
        return algorithm
    }
}

/// New keys are generated and used inside the Secure Enclave. The Keychain
/// stores an encrypted representation or a reference to a Secure Enclave key.
enum Passkey {
    private static let logger = Logger(subsystem: "re.noa.idbat.provider", category: "registration")
    // UP, UV, BE, BS, AT. Clearing the backup flags causes macOS to reject
    // registration with "AuthData is missing a required flag."
    static let registrationFlags: UInt8 = 0x5d
    // Stable identifier for the idbat Secure Enclave authenticator model.
    // B43E6A34-F345-407F-9BA2-1AE73907FACA
    static let aaguid = Data([
        0xb4, 0x3e, 0x6a, 0x34, 0xf3, 0x45, 0x40, 0x7f,
        0x9b, 0xa2, 0x1a, 0xe7, 0x39, 0x07, 0xfa, 0xca,
    ])

    static func assertionFlags(for metadata: CredentialMetadata?) -> UInt8 {
        // Backup eligibility cannot change after registration. Keep each
        // credential's original protocol flags, including the compatibility flags.
        metadata?.backupEligible == false ? 0x05 : 0x1d
    }

    static func register(_ request: ASPasskeyCredentialRequest, authenticationContext: LAContext) throws -> (ASPasskeyRegistrationCredential, ASPasskeyCredentialIdentity) {
        guard SecureEnclave.isAvailable else {
            throw PasskeyError.secureEnclaveUnavailable
        }
        let offered = request.supportedAlgorithms.map(\.rawValue)
        logger.notice("Registration received COSE algorithms: \(String(describing: offered), privacy: .public)")
        let algorithm = try PasskeyAlgorithm.select(from: offered)
        logger.notice("Registration selected COSE algorithm: \(algorithm.coseID, privacy: .public)")

        guard let requestedIdentity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            throw PasskeyError.invalidIdentity
        }
        let rpID = requestedIdentity.relyingPartyIdentifier
        let credentialID = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        var accessControlError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &accessControlError
        ) else {
            if let accessControlError {
                throw accessControlError.takeRetainedValue() as Error
            }
            throw PasskeyError.accessControlCreationFailed
        }
        let key = try makeKey(
            algorithm, credentialID: credentialID, accessControl: accessControl,
            authenticationContext: authenticationContext
        )

        var authData = Data(SHA256.hash(data: Data(rpID.utf8)))
        authData.append(registrationFlags)
        authData.append(contentsOf: [0, 0, 0, 0]) // No signature counter.
        authData.append(aaguid)
        authData.append(UInt8(credentialID.count >> 8))
        authData.append(UInt8(credentialID.count & 0xff))
        authData.append(credentialID)
        authData.append(key.publicCOSEKey)

        let attestation = CBOR.map([
            (CBOR.text("fmt"), CBOR.text("none")),
            (CBOR.text("attStmt"), CBOR.map([])),
            (CBOR.text("authData"), CBOR.bytes(authData)),
        ])
        let metadata = CredentialMetadata(
            relyingParty: rpID,
            userName: requestedIdentity.userName,
            userHandle: requestedIdentity.userHandle,
            createdAt: Date(),
            backupEligible: registrationFlags & 0x08 != 0,
            algorithm: algorithm.rawValue
        )
        do {
            try CredentialStore.save(key.representation, credentialID: credentialID, metadata: metadata)
        } catch {
            if algorithm == .es384 { try CredentialStore.deleteES384Key(credentialID: credentialID) }
            throw error
        }

        let identity = ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: rpID,
            userName: requestedIdentity.userName,
            credentialID: credentialID,
            userHandle: requestedIdentity.userHandle,
            recordIdentifier: credentialID.base64EncodedString()
        )
        let credential = ASPasskeyRegistrationCredential(
            relyingParty: rpID,
            clientDataHash: request.clientDataHash,
            credentialID: credentialID,
            attestationObject: attestation
        )
        return (credential, identity)
    }

    static func assert(_ request: ASPasskeyCredentialRequest, authenticationContext: LAContext) throws -> ASPasskeyAssertionCredential {
        guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            throw PasskeyError.invalidIdentity
        }
        let key = try CredentialStore.load(credentialID: identity.credentialID)
        try checkRelyingParty(identity.relyingPartyIdentifier, for: key.metadata)
        var authData = Data(SHA256.hash(data: Data(identity.relyingPartyIdentifier.utf8)))
        authData.append(assertionFlags(for: key.metadata))
        authData.append(contentsOf: [0, 0, 0, 0])
        let algorithm = try PasskeyAlgorithm.stored(key.metadata?.algorithm)
        let signature = try sign(authData + request.clientDataHash, algorithm: algorithm, keyRepresentation: key.representation, authenticationContext: authenticationContext)
        return ASPasskeyAssertionCredential(
            userHandle: identity.userHandle,
            relyingParty: identity.relyingPartyIdentifier,
            signature: signature,
            clientDataHash: request.clientDataHash,
            authenticatorData: authData,
            credentialID: identity.credentialID
        )
    }

    /// Never sign for a website other than the one the key was registered for,
    /// whatever identity the request carries. Older keys without metadata
    /// cannot be checked.
    static func checkRelyingParty(_ relyingParty: String, for metadata: CredentialMetadata?) throws {
        if let metadata, metadata.relyingParty != relyingParty {
            throw PasskeyError.relyingPartyMismatch
        }
    }

    private static func makeKey(
        _ algorithm: PasskeyAlgorithm, credentialID: Data, accessControl: SecAccessControl,
        authenticationContext: LAContext
    ) throws -> (representation: Data, publicCOSEKey: Data) {
        switch algorithm {
        case .es256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: accessControl, authenticationContext: authenticationContext
            )
            return (key.dataRepresentation, try ecPublicCOSEKey(
                key.publicKey.x963Representation, algorithm: algorithm, curve: 1, coordinateSize: 32
            ))
        case .es384:
            let key = try CredentialStore.createES384Key(
                credentialID: credentialID, accessControl: accessControl, authenticationContext: authenticationContext
            )
            do {
                guard let publicKey = SecKeyCopyPublicKey(key),
                      let bytes = SecKeyCopyExternalRepresentation(publicKey, nil) else {
                    throw PasskeyError.invalidPublicKey
                }
                return (credentialID, try ecPublicCOSEKey(
                    bytes as Data, algorithm: algorithm, curve: 2, coordinateSize: 48
                ))
            } catch {
                try CredentialStore.deleteES384Key(credentialID: credentialID)
                throw error
            }
        case .mlDSA65:
            guard #available(macOS 26.0, *) else { throw PasskeyError.unsupportedAlgorithm }
            let key = try SecureEnclave.MLDSA65.PrivateKey(
                accessControl: accessControl, authenticationContext: authenticationContext
            )
            return (key.dataRepresentation, akpPublicCOSEKey(key.publicKey.rawRepresentation, algorithm: algorithm))
        case .mlDSA87:
            guard #available(macOS 26.0, *) else { throw PasskeyError.unsupportedAlgorithm }
            let key = try SecureEnclave.MLDSA87.PrivateKey(
                accessControl: accessControl, authenticationContext: authenticationContext
            )
            return (key.dataRepresentation, akpPublicCOSEKey(key.publicKey.rawRepresentation, algorithm: algorithm))
        }
    }

    private static func akpPublicCOSEKey(_ bytes: Data, algorithm: PasskeyAlgorithm) -> Data {
        CBOR.map([
            (CBOR.int(1), CBOR.int(7)), // AKP key type (RFC 9964)
            (CBOR.int(3), CBOR.int(algorithm.coseID)),
            (CBOR.int(-1), CBOR.bytes(bytes)),
        ])
    }

    private static func ecPublicCOSEKey(
        _ bytes: Data, algorithm: PasskeyAlgorithm, curve: Int, coordinateSize: Int
    ) throws -> Data {
        let yStart = 1 + coordinateSize
        guard bytes.count == yStart + coordinateSize, bytes.first == 0x04 else {
            throw PasskeyError.invalidPublicKey
        }
        return CBOR.map([
            (CBOR.int(1), CBOR.int(2)), // EC2 key type
            (CBOR.int(3), CBOR.int(algorithm.coseID)),
            (CBOR.int(-1), CBOR.int(curve)),
            (CBOR.int(-2), CBOR.bytes(Data(bytes[1..<yStart]))),
            (CBOR.int(-3), CBOR.bytes(Data(bytes[yStart...]))),
        ])
    }

    private static func sign(
        _ data: Data, algorithm: PasskeyAlgorithm, keyRepresentation: Data, authenticationContext: LAContext
    ) throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw PasskeyError.secureEnclaveUnavailable
        }
        switch algorithm {
        case .es256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: keyRepresentation, authenticationContext: authenticationContext
            )
            return try key.signature(for: data).derRepresentation
        case .es384:
            let key = try CredentialStore.loadES384Key(
                credentialID: keyRepresentation, authenticationContext: authenticationContext
            )
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                key, .ecdsaSignatureMessageX962SHA384, data as CFData, &error
            ) else {
                if let error { throw error.takeRetainedValue() as Error }
                throw PasskeyError.signingFailed
            }
            return signature as Data
        case .mlDSA65:
            guard #available(macOS 26.0, *) else { throw PasskeyError.unsupportedAlgorithm }
            let key = try SecureEnclave.MLDSA65.PrivateKey(
                dataRepresentation: keyRepresentation, authenticationContext: authenticationContext
            )
            return try key.signature(for: data)
        case .mlDSA87:
            guard #available(macOS 26.0, *) else { throw PasskeyError.unsupportedAlgorithm }
            let key = try SecureEnclave.MLDSA87.PrivateKey(
                dataRepresentation: keyRepresentation, authenticationContext: authenticationContext
            )
            return try key.signature(for: data)
        }
    }
}

/// Small CBOR encoder for the exact WebAuthn structures above.
private enum CBOR {
    static func int(_ value: Int) -> Data {
        if value >= 0 { return header(major: 0, value: UInt64(value)) }
        return header(major: 1, value: UInt64(-1 - value))
    }

    static func bytes(_ value: Data) -> Data { header(major: 2, value: UInt64(value.count)) + value }
    static func text(_ value: String) -> Data {
        let utf8 = Data(value.utf8)
        return header(major: 3, value: UInt64(utf8.count)) + utf8
    }

    static func map(_ entries: [(Data, Data)]) -> Data {
        entries.reduce(into: header(major: 5, value: UInt64(entries.count))) { result, entry in
            result.append(entry.0)
            result.append(entry.1)
        }
    }

    private static func header(major: UInt8, value: UInt64) -> Data {
        if value < 24 { return Data([major << 5 | UInt8(value)]) }
        if value <= 0xff { return Data([major << 5 | 24, UInt8(value)]) }
        if value <= 0xffff { return Data([major << 5 | 25, UInt8(value >> 8), UInt8(value & 0xff)]) }
        return Data([major << 5 | 26, UInt8((value >> 24) & 0xff), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
    }
}
