import Foundation
import CryptoKit
#if canImport(Security)
import Security
#endif
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// The private side of one identity, exposed only as the operations
/// encryption needs: P-256 key agreement and ML-KEM-768 decapsulation.
/// Callers never see private key bytes.
///
/// `classicalPersistentRepresentation` and
/// `postQuantumPersistentRepresentation` are what `KeyringStore` writes to
/// the Keychain. For Secure Enclave keys these are wrapped blobs that only
/// this device's Secure Enclave can use, so any code that reads the
/// Keychain item, including third-party SDKs in the same process, gets
/// nothing usable.
public protocol KeyringPrivateKeys {
    /// Classical half: P-256 key agreement.
    var classicalPublicKey: P256.KeyAgreement.PublicKey { get }
    /// Post-quantum half: ML-KEM-768.
    var postQuantumPublicKey: MLKEM768.PublicKey { get }

    /// ECDH with a peer's P-256 public key.
    func classicalSharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret
    /// ML-KEM-768 decapsulation of a ciphertext addressed to this identity.
    func decapsulate(_ encapsulated: Data) throws -> SymmetricKey

    /// What `KeyringStore` persists for each half. For Secure Enclave keys
    /// this is the enclave-wrapped blob, never raw key material.
    var classicalPersistentRepresentation: Data { get }
    var postQuantumPersistentRepresentation: Data { get }
}

/// Creates and restores `KeyringPrivateKeys`. `KeyringStore` takes one, so
/// tests can use software keys where there's no Secure Enclave.
public protocol KeyringKeyFactory {
    func generate() throws -> KeyringPrivateKeys
    func restore(classical: Data, postQuantum: Data) throws -> KeyringPrivateKeys
}

/// When a Secure Enclave key may be used.
public enum KeyAccessPolicy: Sendable {
    /// Usable while the device is unlocked. No prompt.
    case whenUnlocked
    /// Usable while unlocked **and** after Face ID / Touch ID / passcode,
    /// on every private-key operation (each decrypt, and each encrypt,
    /// since encrypting also uses the sender's private key).
    case whenUnlockedWithUserPresence
}

// MARK: - Secure Enclave (production)

/// An identity whose two private keys live in the Secure Enclave:
///
/// - P-256 key agreement for the classical half (the Secure Enclave doesn't
///   support X25519).
/// - ML-KEM-768 for the post-quantum half.
///
/// The keys can't be exported, synced, backed up or restored on another
/// device, so each device is its own identity.
public struct SecureEnclaveKeyPair: KeyringPrivateKeys {
    let classical: SecureEnclave.P256.KeyAgreement.PrivateKey
    let postQuantum: SecureEnclave.MLKEM768.PrivateKey

    public var classicalPublicKey: P256.KeyAgreement.PublicKey { classical.publicKey }
    public var postQuantumPublicKey: MLKEM768.PublicKey { postQuantum.publicKey }

    public func classicalSharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try classical.sharedSecretFromKeyAgreement(with: peer)
    }

    public func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
        try postQuantum.decapsulate(encapsulated)
    }

    public var classicalPersistentRepresentation: Data { classical.dataRepresentation }
    public var postQuantumPersistentRepresentation: Data { postQuantum.dataRepresentation }
}

/// Creates `SecureEnclaveKeyPair`s and restores them from their stored
/// blobs. Keys are usable only while the device is unlocked, and optionally
/// only after Face ID, Touch ID or passcode (see `KeyAccessPolicy`).
public struct SecureEnclaveKeyFactory: KeyringKeyFactory {
    public let policy: KeyAccessPolicy

    public init(policy: KeyAccessPolicy = .whenUnlocked) {
        self.policy = policy
    }

    public func generate() throws -> KeyringPrivateKeys {
        guard SecureEnclave.isAvailable else { throw KeyringError.secureEnclaveUnavailable }
        do {
            let classical = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                compactRepresentable: true,
                accessControl: try accessControl(extraFlags: [.privateKeyUsage]),
                authenticationContext: nil
            )
            let postQuantum = try SecureEnclave.MLKEM768.PrivateKey(
                accessControl: try accessControl(extraFlags: []),
                authenticationContext: nil
            )
            return SecureEnclaveKeyPair(classical: classical, postQuantum: postQuantum)
        } catch let error as KeyringError {
            throw error
        } catch {
            throw KeyringError.secureEnclaveKeyGenerationFailed(error.localizedDescription)
        }
    }

    public func restore(classical: Data, postQuantum: Data) throws -> KeyringPrivateKeys {
        guard SecureEnclave.isAvailable else { throw KeyringError.secureEnclaveUnavailable }
        // Fails if the blob came from another device's Secure Enclave, or
        // the enclave key was invalidated (e.g. device wiped).
        guard
            let classicalKey = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: classical, authenticationContext: nil),
            let postQuantumKey = try? SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: postQuantum, authenticationContext: nil)
        else {
            throw KeyringError.corruptStoredIdentity
        }
        return SecureEnclaveKeyPair(classical: classicalKey, postQuantum: postQuantumKey)
    }

    /// Device-only, usable only while unlocked; optionally gated on user
    /// presence for every private-key operation.
    private func accessControl(extraFlags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        var flags = extraFlags
        if policy == .whenUnlockedWithUserPresence {
            flags.insert(.userPresence)
        }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &error
        ) else {
            let reason = error.map { ($0.takeRetainedValue() as Error).localizedDescription } ?? "unknown"
            throw KeyringError.secureEnclaveKeyGenerationFailed(reason)
        }
        return control
    }
}

// MARK: - Software keys (unit tests only)

/// In-memory keys with no hardware protection, for unit tests where there's
/// no Secure Enclave. Internal on purpose: apps must never ship with these.
struct SoftwareKeyPair: KeyringPrivateKeys {
    let classical: P256.KeyAgreement.PrivateKey
    let postQuantum: MLKEM768.PrivateKey

    static func generate() throws -> SoftwareKeyPair {
        SoftwareKeyPair(classical: P256.KeyAgreement.PrivateKey(), postQuantum: try MLKEM768.PrivateKey())
    }

    var classicalPublicKey: P256.KeyAgreement.PublicKey { classical.publicKey }
    var postQuantumPublicKey: MLKEM768.PublicKey { postQuantum.publicKey }

    func classicalSharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
        try classical.sharedSecretFromKeyAgreement(with: peer)
    }

    func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
        try postQuantum.decapsulate(encapsulated)
    }

    var classicalPersistentRepresentation: Data { classical.rawRepresentation }
    var postQuantumPersistentRepresentation: Data { postQuantum.integrityCheckedRepresentation }
}

/// Creates and restores `SoftwareKeyPair`s. Tests only.
struct SoftwareKeyFactory: KeyringKeyFactory {
    func generate() throws -> KeyringPrivateKeys {
        try SoftwareKeyPair.generate()
    }

    func restore(classical: Data, postQuantum: Data) throws -> KeyringPrivateKeys {
        guard
            let classicalKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: classical),
            let postQuantumKey = try? MLKEM768.PrivateKey(integrityCheckedRepresentation: postQuantum)
        else {
            throw KeyringError.corruptStoredIdentity
        }
        return SoftwareKeyPair(classical: classicalKey, postQuantum: postQuantumKey)
    }
}
