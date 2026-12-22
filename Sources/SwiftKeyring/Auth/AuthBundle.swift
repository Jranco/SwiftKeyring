import Foundation

/// The Sign in with Apple QR payload: an identity token, an optional App
/// Attest attestation and the identity's P-256 public key, tied together by
/// one nonce so a relying party can check them in one scan.
///
/// Encoded as canonical JSON (sorted keys), because the relying party
/// hashes the same bytes and key order must match on both sides.
public struct AuthBundle: Codable, Equatable {
    public let publicKey: String          // base64 P-256 public key (X9.63)
    public let identityToken: String      // base64 SIWA identity token
    public let rawNonce: String
    public let userIdentifier: String
    public let appAttestKeyId: String?
    public let appAttestObject: String?   // base64, first sign-in per device only
    public let issuedAt: Date

    public init(
        publicKey: Data,
        identityToken: Data,
        rawNonce: String,
        userIdentifier: String,
        appAttestKeyId: String? = nil,
        appAttestObject: Data? = nil,
        issuedAt: Date = Date()
    ) {
        self.publicKey = publicKey.base64EncodedString()
        self.identityToken = identityToken.base64EncodedString()
        self.rawNonce = rawNonce
        self.userIdentifier = userIdentifier
        self.appAttestKeyId = appAttestKeyId
        self.appAttestObject = appAttestObject?.base64EncodedString()
        // Whole seconds: the canonical JSON encodes ISO 8601 without
        // fractional seconds, so keeping sub-second precision here would
        // make a decoded value differ from the one that was encoded.
        self.issuedAt = Date(timeIntervalSince1970: issuedAt.timeIntervalSince1970.rounded(.down))
    }

    /// Canonical JSON (sorted keys, no pretty-printing) — the exact bytes a
    /// relying party's backend re-derives its hash from.
    public func canonicalJSONData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        do {
            return try encoder.encode(self)
        } catch {
            throw KeyringError.bundleEncodingFailed
        }
    }

    /// The string to feed straight into `QRCodeGenerator`.
    public func qrPayloadString() throws -> String {
        guard let string = String(data: try canonicalJSONData(), encoding: .utf8) else {
            throw KeyringError.bundleEncodingFailed
        }
        return string
    }

    public static func decode(from data: Data) throws -> AuthBundle {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(AuthBundle.self, from: data)
        } catch {
            throw KeyringError.bundleDecodingFailed
        }
    }
}
