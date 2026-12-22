import Foundation
import CryptoKit
#if canImport(Security)
import Security
#endif

/// Generates the raw and hashed nonce pair Sign in with Apple needs. The
/// relying party checks `sha256(rawNonce) == token.nonce`.
public enum NonceGenerator {
    /// A cryptographically random nonce plus its SHA-256 hash.
    public struct NoncePair {
        /// Pass to `ASAuthorizationAppleIDRequest.nonce` (hashed).
        public let hashed: String
        /// Keep locally; send to your backend alongside the identity token
        /// so it can verify `sha256(raw) == token.nonce`.
        public let raw: String
    }

    /// Generates a random nonce of `length` characters and its SHA-256 hash,
    /// both hex-encoded.
    public static func generate(length: Int = 32) throws -> NoncePair {
        guard length > 0 else { throw KeyringError.invalidNonce }

        var bytes = [UInt8](repeating: 0, count: length)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else { throw KeyringError.invalidNonce }

        let raw = bytes.map { String(format: "%02x", $0) }.joined()
        let hashed = sha256Hex(raw)
        return NoncePair(hashed: hashed, raw: raw)
    }

    /// Re-derives the hash a backend would check against the identity
    /// token's nonce claim, exposed here so both sides use one definition.
    public static func sha256Hex(_ input: String) -> String {
        let digest = SHA256.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
