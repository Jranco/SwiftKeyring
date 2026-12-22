import Foundation

/// Errors thrown by SwiftKeyring.
public enum KeyringError: Error, LocalizedError, Equatable {
    // Core / Keychain
    case identityNotFound
    case keychainWrite(status: OSStatus)
    case keychainRead(status: OSStatus)
    case keychainDelete(status: OSStatus)
    case corruptStoredIdentity
    case corruptStoredPeerKey
    case secureEnclaveUnavailable
    case secureEnclaveKeyGenerationFailed(String)

    // Sharing (CloudKit)
    case cloudKitUnavailable
    case shareCreationFailed(String)
    case shareAcceptanceFailed(String)
    case malformedSharedRecord
    case sharedKeyPinMismatch
    case invalidContactMessage

    // Crypto
    case encryptionFailed
    case decryptionFailed
    case invalidPeerPublicKey

    // Auth
    case signInWithAppleFailed(String)
    case appAttestUnsupported
    case appAttestFailed(String)
    case invalidNonce

    // AuthBundle / QR
    case bundleEncodingFailed
    case bundleDecodingFailed
    case qrCodeGenerationFailed

    // Sharing (QR key share)
    case qrShareEncodingFailed
    case qrShareDecodingFailed
    case invalidQRSharePublicKey

    public var errorDescription: String? {
        switch self {
        case .identityNotFound:
            return "No key with that id exists in this keyring."
        case .keychainWrite(let status):
            return "Keychain write failed (OSStatus \(status))."
        case .keychainRead(let status):
            return "Keychain read failed (OSStatus \(status))."
        case .keychainDelete(let status):
            return "Keychain delete failed (OSStatus \(status))."
        case .corruptStoredIdentity:
            return "The identity stored in the Keychain could not be restored (missing, corrupt, or from another device's Secure Enclave)."
        case .secureEnclaveUnavailable:
            return "This device has no Secure Enclave (e.g. Simulator), so keyring keys can't be created or used here."
        case .secureEnclaveKeyGenerationFailed(let reason):
            return "The Secure Enclave couldn't create a key: \(reason)"
        case .corruptStoredPeerKey:
            return "A peer key imported via QR or a live channel could not be decoded from the Keychain."
        case .cloudKitUnavailable:
            return "No iCloud account is available on this device, so keys can't be shared right now."
        case .shareCreationFailed(let reason):
            return "Failed to create a CloudKit share for this key: \(reason)"
        case .shareAcceptanceFailed(let reason):
            return "Failed to accept the shared key: \(reason)"
        case .malformedSharedRecord:
            return "The shared CloudKit record is missing the fields SwiftKeyring expects."
        case .sharedKeyPinMismatch:
            return "The key shared through CloudKit doesn't match the key received in person for the same id. Repeat the in-person exchange to re-pin it."
        case .invalidContactMessage:
            return "The contact's CloudKit exchange message over the live channel couldn't be decoded."
        case .encryptionFailed:
            return "Encryption failed."
        case .decryptionFailed:
            return "Decryption failed — the envelope may be corrupted, re-addressed, or from an unknown sender."
        case .invalidPeerPublicKey:
            return "The peer's public key bytes are not a valid P-256 + ML-KEM-768 key pair."
        case .signInWithAppleFailed(let reason):
            return "Sign in with Apple failed: \(reason)"
        case .appAttestUnsupported:
            return "DCAppAttestService is not supported on this device (e.g. Simulator or no Secure Enclave)."
        case .appAttestFailed(let reason):
            return "App Attest failed: \(reason)"
        case .invalidNonce:
            return "Nonce generation or hashing failed."
        case .bundleEncodingFailed:
            return "Failed to encode the AuthBundle to canonical JSON."
        case .bundleDecodingFailed:
            return "Failed to decode an AuthBundle from JSON."
        case .qrCodeGenerationFailed:
            return "Failed to render a QR code image."
        case .qrShareEncodingFailed:
            return "Failed to encode the public-key QR share payload to canonical JSON."
        case .qrShareDecodingFailed:
            return "Failed to decode a public-key QR share payload from JSON."
        case .invalidQRSharePublicKey:
            return "The shared payload's public key bytes are not a valid P-256 + ML-KEM-768 key pair."
        }
    }
}
