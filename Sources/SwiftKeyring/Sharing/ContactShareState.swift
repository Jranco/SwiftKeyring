import Foundation

/// How a contact is found in CloudKit when they're added to my share.
public enum CloudKitContactIdentity: Equatable, Hashable, Sendable {
    /// Their CloudKit user record name, e.g. swapped over the BLE channel.
    case userRecordName(String)
    /// An email address tied to their Apple ID, e.g. from the contacts picker.
    case emailAddress(String)
    /// A phone number tied to their Apple ID, e.g. from the contacts picker.
    case phoneNumber(String)
}

/// Where a two-sided CloudKit key exchange with one contact stands.
///
/// Each side shares **its own** public key in its own `CKShare`, so a
/// contact has two independent halves: my key going to them (`outgoing`)
/// and their key coming to me (`incoming`). Neither side owns the whole
/// relationship. Pure value type, no CloudKit dependency, so it can be
/// tested without an iCloud account.
public struct ContactShareState: Equatable, Sendable {

    /// My key → them. Read from the participant entry on my share.
    public enum Outgoing: Equatable, Sendable {
        /// I have no share for this contact (never shared, or revoked
        /// with `revokeShare(withContact:)`).
        case notShared
        /// My share exists and lists them, but they haven't accepted.
        case invited
        /// They accepted my share and can read my public key.
        case accepted
        /// They left my share, or are no longer listed on it.
        case removed
    }

    /// Their key → me. Read from my shared database.
    public enum Incoming: Equatable, Sendable {
        /// No accepted share from them in my shared database. This also
        /// covers "they shared, but I haven't accepted the invite yet":
        /// CloudKit doesn't list unaccepted shares, and the package doesn't
        /// track invite URLs it hasn't accepted.
        case none
        /// I accepted their share and can read their public key.
        case accepted
    }

    /// One-line summary of both halves, for UI.
    public enum Status: Equatable, Sendable {
        /// Neither side has shared.
        case notStarted
        /// They shared with me; I haven't shared back.
        case actionNeeded
        /// I've shared; they still have to accept mine and/or share theirs.
        case waitingForThem
        /// Both halves accepted.
        case active
        /// They left my share.
        case removed
    }

    public let outgoing: Outgoing
    public let incoming: Incoming
    /// The contact's CloudKit user record name, if known: the one passed in,
    /// or the one CloudKit attached to their participant entry on my share
    /// once they accepted. Store it with the contact; it's what links their
    /// share to me (`incoming`) to this contact.
    public let contactRecordName: String?

    public init(outgoing: Outgoing, incoming: Incoming, contactRecordName: String? = nil) {
        self.outgoing = outgoing
        self.incoming = incoming
        self.contactRecordName = contactRecordName
    }

    public var status: Status {
        switch (outgoing, incoming) {
        case (.removed, _):
            return .removed
        case (.notShared, .none):
            return .notStarted
        case (.notShared, .accepted):
            return .actionNeeded
        case (.accepted, .accepted):
            return .active
        case (.invited, _), (.accepted, .none):
            return .waitingForThem
        }
    }
}

/// How far a key fetched from CloudKit can be trusted.
public enum ContactKeyVerification: Equatable, Sendable {
    /// Matches the key received out of band for the same key id (QR code or
    /// live channel, e.g. the BLE exchange). Authenticity does not rest on
    /// CloudKit.
    case pinned
    /// No out-of-band key exists for this key id, so the only source is
    /// CloudKit. Treat as unverified.
    case unpinned

    /// Compares a key fetched from CloudKit with the out-of-band key stored
    /// for the same key id. Throws `sharedKeyPinMismatch` if they differ:
    /// the key changed (rotation) or CloudKit served something else. Either
    /// way the user has to repeat the out-of-band exchange to re-pin.
    public static func verify(fetched: KeyringPublicKey, pinned: KeyringPublicKey?) throws -> ContactKeyVerification {
        guard let pinned else { return .unpinned }
        guard pinned == fetched else { throw KeyringError.sharedKeyPinMismatch }
        return .pinned
    }
}
