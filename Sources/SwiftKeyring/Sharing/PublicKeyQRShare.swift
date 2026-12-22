import Foundation

/// The payload for sharing an identity's public keys by QR code or over a
/// live channel: id, description, P-256 and ML-KEM-768 public keys. No
/// identity proof; trust comes from being face to face with the person
/// showing it. For an identity proof, use `AttestedKeyShareBundle`.
///
/// Encoded as canonical JSON (sorted keys), so the bytes are the same every
/// time.
///
/// The JSON is about 1.8 KB, close to the largest QR code size. Show it
/// large on screen and keep descriptions short.
public struct PublicKeyQRPayload: Codable, Equatable {
    public let keyId: UUID
    public let description: String
    public let publicKey: String              // base64 P-256 public key (X9.63)
    public let postQuantumPublicKey: String    // base64 ML-KEM-768 public key
    public let issuedAt: Date

    public init(
        keyId: UUID,
        description: String,
        publicKey: Data,
        postQuantumPublicKey: Data,
        issuedAt: Date = Date()
    ) {
        self.keyId = keyId
        self.description = description
        self.publicKey = publicKey.base64EncodedString()
        self.postQuantumPublicKey = postQuantumPublicKey.base64EncodedString()
        // Whole seconds: the canonical JSON encodes ISO 8601 without
        // fractional seconds, so keeping sub-second precision here would
        // make a decoded value differ from the one that was encoded.
        self.issuedAt = Date(timeIntervalSince1970: issuedAt.timeIntervalSince1970.rounded(.down))
    }

    /// The P-256 public key bytes. `nil` only if the payload was tampered
    /// with or built by hand with invalid base64.
    public var publicKeyData: Data? {
        Data(base64Encoded: publicKey)
    }

    public var postQuantumPublicKeyData: Data? {
        Data(base64Encoded: postQuantumPublicKey)
    }

    /// Canonical JSON (sorted keys, no pretty-printing).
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

    public static func decode(from data: Data) throws -> PublicKeyQRPayload {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(PublicKeyQRPayload.self, from: data)
        } catch {
            throw KeyringError.qrShareDecodingFailed
        }
    }
}
