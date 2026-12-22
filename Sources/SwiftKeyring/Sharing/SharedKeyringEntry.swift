import Foundation

/// Someone else's identity: its two public keys, the id and description it
/// was shared under, and how it arrived. Contains no private keys.
public struct SharedKeyringEntry: Codable, Equatable, Sendable {
    /// Which sharing mechanism produced this entry.
    public enum Source: String, Codable, Sendable {
        /// Accepted CloudKit invite. Works at any distance; the sender
        /// chose the recipient from their contacts.
        case cloudKit
        /// Scanned QR code (`PublicKeyQRPayload`). No identity check: trust
        /// comes from who showed the code.
        case qrShare
        /// Scanned attested QR code (`AttestedKeyShareBundle`). Carries a
        /// Sign in with Apple and App Attest proof that SwiftKeyring does
        /// not verify; the receiver's backend must.
        case qrShareAttested
        /// Exchanged over a live channel
        /// (`exchangeKeyOverChannel(using:channel:)`). Same trust as
        /// `.qrShare`, but the payload went to one device only.
        case nearbyChannel
        /// Exchanged over a live channel with an identity proof
        /// (`exchangeAttestedKeyOverChannel(using:channel:)`). As with
        /// `.qrShareAttested`, the receiver's backend must verify the
        /// proof.
        case nearbyChannelAttested
    }

    public let id: UUID
    public let description: String
    /// P-256 key-agreement public key, X9.63 (65 bytes).
    public let publicKey: Data
    /// Raw ML-KEM-768 public key. Required — every keyring identity is
    /// hybrid, so every sharing path carries both halves.
    public let postQuantumPublicKey: Data
    /// The sharer's name, if CloudKit provided one. Only set for
    /// `.cloudKit` entries.
    public let ownerName: String?
    /// The sharer's CloudKit user record name. Only set for `.cloudKit`
    /// entries returned by `acceptShare`; use it to link the share to a
    /// contact. Missing in entries stored before this field existed.
    public let ownerRecordName: String?
    public let source: Source

    public init(
        id: UUID,
        description: String,
        publicKey: Data,
        postQuantumPublicKey: Data,
        ownerName: String? = nil,
        ownerRecordName: String? = nil,
        source: Source = .cloudKit
    ) {
        self.id = id
        self.description = description
        self.publicKey = publicKey
        self.postQuantumPublicKey = postQuantumPublicKey
        self.ownerName = ownerName
        self.ownerRecordName = ownerRecordName
        self.source = source
    }

    /// Both public halves, ready for `SwiftKeyring.encrypt(_:using:to:)`.
    public var publicKeys: KeyringPublicKey {
        KeyringPublicKey(p256: publicKey, mlkem768: postQuantumPublicKey)
    }
}
