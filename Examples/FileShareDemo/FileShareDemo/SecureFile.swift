import Foundation
import SwiftKeyring

/// What gets encrypted: the file's name and contents together, so the name
/// isn't visible to anyone who only sees the encrypted file.
struct SecureFilePayload: Codable {
    let fileName: String
    let contents: Data
}

/// What gets sent: a versioned wrapper around SwiftKeyring's encrypted
/// envelope. Saved with the `.skfile` extension.
struct SecureFileContainer: Codable {
    static let currentVersion = 1
    static let fileExtension = "skfile"

    let version: Int
    let envelope: KeyringEncryption.Envelope
}

enum SecureFileError: LocalizedError {
    case unsupportedVersion(Int)

    var errorDescription: String? {
        switch self {
        case .unsupportedVersion(let version):
            return "This file uses format version \(version), which this app can't open."
        }
    }
}

/// Encrypts a file for one recipient and opens files encrypted to you.
///
/// Demo limits: the whole file is held in memory, it's encrypted to a
/// single device's keys, and it isn't signed by the sender.
@MainActor
enum SecureFile {
    /// Reads the file at `url` and encrypts its name and contents to
    /// `recipient`, using the sender's identity `senderKeyID`. Returns the
    /// bytes of the `.skfile` to send.
    static func seal(
        fileAt url: URL,
        from keyring: SwiftKeyring,
        senderKeyID: UUID,
        to recipient: KeyringPublicKey
    ) throws -> Data {
        let payload = SecureFilePayload(fileName: url.lastPathComponent, contents: try Data(contentsOf: url))
        let plaintext = try encoder.encode(payload)

        // The one SwiftKeyring call that does the cryptography:
        // P-256 + ML-KEM-768 → HKDF → AES-256-GCM.
        let envelope = try keyring.encrypt(plaintext, using: senderKeyID, to: recipient)

        return try encoder.encode(SecureFileContainer(version: SecureFileContainer.currentVersion, envelope: envelope))
    }

    /// Decrypts an `.skfile` with the recipient's identity `recipientKeyID`.
    /// Throws `KeyringError.decryptionFailed` if the file wasn't encrypted
    /// to that identity or was altered.
    static func open(
        _ data: Data,
        with keyring: SwiftKeyring,
        recipientKeyID: UUID
    ) throws -> SecureFilePayload {
        let container = try decoder.decode(SecureFileContainer.self, from: data)
        guard container.version == SecureFileContainer.currentVersion else {
            throw SecureFileError.unsupportedVersion(container.version)
        }

        let plaintext = try keyring.decrypt(container.envelope, using: recipientKeyID)
        return try decoder.decode(SecureFilePayload.self, from: plaintext)
    }

    // Binary property lists store `Data` as raw bytes, unlike JSON, which
    // would base64 the file (+33%) before encrypting it.
    private static var encoder: PropertyListEncoder {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return encoder
    }

    private static var decoder: PropertyListDecoder { PropertyListDecoder() }
}
