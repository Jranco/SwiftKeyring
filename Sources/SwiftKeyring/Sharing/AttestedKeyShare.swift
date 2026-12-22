import Foundation
import CryptoKit

/// A key-share payload with an identity proof: both public keys of one
/// identity plus an `AuthBundle` (Sign in with Apple identity token and,
/// where supported, App Attest attestation).
///
/// Used by the attested QR code and the attested live-channel exchange. The
/// receiver gets a `SharedKeyringEntry` and the `AuthBundle`; SwiftKeyring
/// checks the keys, and the receiver's backend must verify the token and
/// attestation with Apple.
///
/// When App Attest is available, its `clientDataHash` is
/// `keyBindingHash(identityToken:publicKeys:)`, so a verifier can tell that
/// neither public key was swapped after attestation. Without App Attest
/// nothing binds the keys to the identity token.
///
/// With an attestation included the payload is usually too large for one QR
/// code; `buildAttestedKeyShareQRCode(using:)` then throws
/// `qrCodeGenerationFailed`. Use
/// `exchangeAttestedKeyOverChannel(using:channel:)` instead.
public struct AttestedKeyShareBundle: Codable, Equatable {
    public let keyId: UUID
    public let description: String
    public let postQuantumPublicKey: String    // base64 ML-KEM-768 public key
    public let auth: AuthBundle                // .publicKey here is the classical P-256 public key
    public let issuedAt: Date

    public init(
        keyId: UUID,
        description: String,
        postQuantumPublicKey: Data,
        auth: AuthBundle,
        issuedAt: Date = Date()
    ) {
        self.keyId = keyId
        self.description = description
        self.postQuantumPublicKey = postQuantumPublicKey.base64EncodedString()
        self.auth = auth
        // Whole seconds: the canonical JSON encodes ISO 8601 without
        // fractional seconds, so keeping sub-second precision here would
        // make a decoded value differ from the one that was encoded.
        self.issuedAt = Date(timeIntervalSince1970: issuedAt.timeIntervalSince1970.rounded(.down))
    }

    public var postQuantumPublicKeyData: Data? {
        Data(base64Encoded: postQuantumPublicKey)
    }

    /// The value bound into App Attest's `clientDataHash` for an attested
    /// key share: SHA-256(identityToken ‖ P-256 pk ‖ ML-KEM-768 pk). A
    /// backend verifying the attestation recomputes this from the bundle.
    public static func keyBindingHash(identityToken: Data, publicKeys: KeyringPublicKey) -> Data {
        Data(SHA256.hash(data: identityToken + publicKeys.p256 + publicKeys.mlkem768))
    }

    /// Canonical JSON (sorted keys), so the bytes are the same every time.
    public func canonicalJSONData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        do {
            return try encoder.encode(self)
        } catch {
            throw KeyringError.qrShareEncodingFailed
        }
    }

    /// The string to feed straight into `QRCodeGenerator`.
    public func qrPayloadString() throws -> String {
        guard let string = String(data: try canonicalJSONData(), encoding: .utf8) else {
            throw KeyringError.qrShareEncodingFailed
        }
        return string
    }

    public static func decode(from data: Data) throws -> AttestedKeyShareBundle {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(AttestedKeyShareBundle.self, from: data)
        } catch {
            throw KeyringError.qrShareDecodingFailed
        }
    }
}
