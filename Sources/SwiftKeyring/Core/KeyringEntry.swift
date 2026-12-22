import Foundation
import CryptoKit

/// One named identity in the keyring: an id, a description (for example
/// "Work laptop") and its private keys.
///
/// In production the keys are a `SecureEnclaveKeyPair`, so the private keys
/// are only ever usable inside the Secure Enclave.
public struct KeyringEntryMetadata: Codable, Identifiable, Equatable, Hashable {
    public let id: UUID
    public let description: String
    public let createdAt: Date

    public init(id: UUID, description: String, createdAt: Date) {
        self.id = id
        self.description = description
        self.createdAt = createdAt
    }
}

/// Both public keys of an identity: P-256 and ML-KEM-768. Encrypting to an
/// identity always needs both, so they always travel together.
public struct KeyringPublicKey: Codable, Equatable, Hashable, Sendable {
    /// P-256 key-agreement public key, ANSI X9.63 uncompressed (65 bytes).
    public let p256: Data
    /// ML-KEM-768 public key (1,184 bytes).
    public let mlkem768: Data

    public init(p256: Data, mlkem768: Data) {
        self.p256 = p256
        self.mlkem768 = mlkem768
    }

    /// Parses and validates both halves. Throws `invalidPeerPublicKey` if
    /// either isn't a well-formed key of its type.
    public func parsed() throws -> (p256: P256.KeyAgreement.PublicKey, mlkem768: MLKEM768.PublicKey) {
        guard
            let classical = try? P256.KeyAgreement.PublicKey(x963Representation: p256),
            let postQuantum = try? MLKEM768.PublicKey(rawRepresentation: mlkem768)
        else {
            throw KeyringError.invalidPeerPublicKey
        }
        return (classical, postQuantum)
    }
}

/// One named identity in the user's keyring: an id, a description (e.g.
/// "Work laptop") and its private keys — in production a
/// `SecureEnclaveKeyPair`, so the private keys themselves never leave the
/// Secure Enclave.
public struct KeyringEntry {
    public let id: UUID
    public let description: String
    public let createdAt: Date
    public let keys: KeyringPrivateKeys

    /// P-256 public key, X9.63 (65 bytes).
    public var publicKeyData: Data {
        keys.classicalPublicKey.x963Representation
    }

    /// ML-KEM-768 public key (1,184 bytes).
    public var postQuantumPublicKeyData: Data {
        keys.postQuantumPublicKey.rawRepresentation
    }

    /// Both public halves together — hand this out so others can encrypt
    /// to this identity.
    public var publicKeys: KeyringPublicKey {
        KeyringPublicKey(p256: publicKeyData, mlkem768: postQuantumPublicKeyData)
    }

    public var metadata: KeyringEntryMetadata {
        KeyringEntryMetadata(id: id, description: description, createdAt: createdAt)
    }

    public init(
        description: String = "",
        keys: KeyringPrivateKeys,
        id: UUID = UUID(),
        createdAt: Date = Date()
    ) {
        self.id = id
        self.description = description
        self.keys = keys
        self.createdAt = createdAt
    }
}
