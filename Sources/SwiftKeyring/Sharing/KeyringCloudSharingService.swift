import Foundation
import CryptoKit
#if canImport(CloudKit)
import CloudKit

/// Two-sided, per-contact CloudKit key sharing.
///
/// Each side shares **its own** public keys (P-256 and ML-KEM-768) with one
/// contact, so a contact relationship is two independent shares: A → B and
/// B → A. Private keys never leave the Secure Enclave and are never part of
/// a record.
///
/// Layout, per contact, in the sharer's **private** database:
/// - a zone `SwiftKeyringContact_<hash of the contact id>`
/// - one record `publicKey` (type `SharedKeyringKey`) with both public keys
/// - a zone-wide `CKShare`, `publicPermission = .none`, with exactly one
///   read-only participant: that contact.
///
/// One zone per contact keeps contacts from seeing each other (a share with
/// several participants shows every participant to all of them). The cost
/// is that changing the shared key means one write per contact.
///
/// Each contact has a **contact id** chosen by the caller (the app's own
/// contact id, or the contact's CloudKit user record name). The id names the
/// zone; how the contact is found in CloudKit is a separate
/// `CloudKitContactIdentity`: their user record name (e.g. swapped over the
/// BLE channel), or an email address / phone number tied to their Apple ID
/// (e.g. from the contacts picker). No system share sheet.
///
/// The app needs the iCloud → CloudKit capability and a container.
public actor KeyringCloudSharingService {
    public static let recordType = "SharedKeyringKey"
    static let contactZonePrefix = "SwiftKeyringContact_"
    static let publicKeyRecordName = "publicKey"

    private static let keyIdField = "keyId"
    private static let descriptionField = "keyDescription"
    private static let publicKeyField = "publicKey"
    private static let postQuantumPublicKeyField = "postQuantumPublicKey"
    private static let privateUpdatesSubscriptionID = "SwiftKeyringShareUpdates"
    private static let sharedUpdatesSubscriptionID = "SwiftKeyringSharedDBUpdates"

    private let containerIdentifier: String?

    /// Created on first use rather than in `init`: `CKContainer.default()`
    /// crashes in an app without the iCloud capability, and apps that never
    /// use CloudKit sharing shouldn't need it.
    private lazy var container: CKContainer =
        containerIdentifier.map(CKContainer.init(identifier:)) ?? CKContainer.default()

    private var privateDatabase: CKDatabase { container.privateCloudDatabase }
    private var sharedDatabase: CKDatabase { container.sharedCloudDatabase }

    /// - Parameter containerIdentifier: pass the app's explicit CloudKit
    ///   container id (e.g. `"iCloud.com.example.MyApp"`) if it doesn't
    ///   match the default container inferred from the app's entitlements.
    public init(containerIdentifier: String? = nil) {
        self.containerIdentifier = containerIdentifier
    }

    // MARK: Identity

    /// This iCloud account's user record name in the container. Send it to a
    /// contact (e.g. over the BLE channel) so they can share their key with
    /// you. It's container-scoped and reveals no email or phone number.
    public func currentUserRecordName() async throws -> String {
        do {
            return try await container.userRecordID().recordName
        } catch {
            throw KeyringError.cloudKitUnavailable
        }
    }

    // MARK: Outgoing half (my key → contact)

    /// Shares `entry`'s public keys with a contact identified by their user
    /// record name, which is also used as the contact id.
    public func share(entry: KeyringEntry, withContact contactRecordName: String) async throws -> URL {
        try await share(entry: entry, withContact: contactRecordName, identifiedBy: .userRecordName(contactRecordName))
    }

    /// Shares `entry`'s public keys with one contact and returns the share
    /// URL. Send the URL to the contact; only they can accept it. Adding a
    /// participant doesn't notify anyone by itself.
    ///
    /// - Parameters:
    ///   - contactID: the caller's id for this contact; names the zone.
    ///   - identity: how CloudKit finds the contact. Used only when the
    ///     share has no participant yet.
    ///
    /// Idempotent: calling it again overwrites the record (e.g. after the
    /// key changed) and adds the contact if the share has no participant.
    public func share(
        entry: KeyringEntry,
        withContact contactID: String,
        identifiedBy identity: CloudKitContactIdentity
    ) async throws -> URL {
        let zoneID = Self.contactZoneID(for: contactID)
        try await ensureZoneExists(zoneID)

        let share: CKShare
        if let existing = try await existingShare(in: zoneID) {
            share = existing
        } else {
            share = CKShare(recordZoneID: zoneID)
            share[CKShare.SystemFieldKey.title] = entry.description as CKRecordValue
        }
        // Invite-only: never readable by anyone holding the URL.
        share.publicPermission = .none

        if Self.contactParticipant(in: share) == nil {
            let participant: CKShare.Participant
            do {
                switch identity {
                case .userRecordName(let recordName):
                    participant = try await container.shareParticipant(forUserRecordID: CKRecord.ID(recordName: recordName))
                case .emailAddress(let email):
                    participant = try await container.shareParticipant(forEmailAddress: email)
                case .phoneNumber(let phone):
                    participant = try await container.shareParticipant(forPhoneNumber: phone)
                }
            } catch {
                throw KeyringError.shareCreationFailed(error.localizedDescription)
            }
            participant.permission = .readOnly
            share.addParticipant(participant)
        }

        let record = Self.publicKeyRecord(for: entry, in: zoneID)
        let saveResults: [CKRecord.ID: Result<CKRecord, Error>]
        do {
            // `.allKeys`: the key record is built fresh each time, so it has
            // no change tag; overwrite whatever the server holds.
            (saveResults, _) = try await privateDatabase.modifyRecords(
                saving: [record, share],
                deleting: [],
                savePolicy: .allKeys,
                atomically: true
            )
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }

        guard case .success(let savedRecord)? = saveResults[share.recordID] else {
            if case .failure(let error)? = saveResults[share.recordID] {
                throw KeyringError.shareCreationFailed(error.localizedDescription)
            }
            throw KeyringError.shareCreationFailed("CloudKit didn't save the share.")
        }
        guard let url = (savedRecord as? CKShare)?.url else {
            throw KeyringError.shareCreationFailed("CloudKit returned no share URL.")
        }
        return url
    }

    /// Stops sharing with one contact: deletes that contact's zone, which
    /// removes the record and the share. Doesn't touch the key or other
    /// contacts. Not retroactive — a copy the contact already fetched stays
    /// on their device.
    public func revokeShare(withContact contactID: String) async throws {
        do {
            _ = try await privateDatabase.deleteRecordZone(withID: Self.contactZoneID(for: contactID))
        } catch let error as CKError where error.code == .zoneNotFound || error.code == .userDeletedZone {
            return
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }
    }

    // MARK: Incoming half (contact's key → me)

    /// Accepts a share URL a contact sent (e.g. over the BLE channel).
    public func acceptShare(url: URL) async throws -> SharedKeyringEntry {
        let metadata: CKShare.Metadata
        do {
            metadata = try await container.shareMetadata(for: url)
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }
        return try await acceptShare(metadata: metadata)
    }

    /// Accepts an invite. Also call it from the app's share-acceptance
    /// callback, such as `windowScene(_:userDidAcceptCloudKitShareWith:)`.
    public func acceptShare(metadata: CKShare.Metadata) async throws -> SharedKeyringEntry {
        let operation = CKAcceptSharesOperation(shareMetadatas: [metadata])
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                operation.acceptSharesResultBlock = { result in
                    switch result {
                    case .success:
                        continuation.resume()
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }
                container.add(operation)
            }
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }

        // Zone-wide share: no root record; the key sits at a fixed record
        // name in the share's zone.
        let recordID = CKRecord.ID(recordName: Self.publicKeyRecordName, zoneID: metadata.share.recordID.zoneID)
        let record: CKRecord
        do {
            record = try await sharedDatabase.record(for: recordID)
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }

        let nameFormatter = PersonNameComponentsFormatter()
        let ownerName = metadata.ownerIdentity.nameComponents.map { nameFormatter.string(from: $0) }
        return try Self.sharedEntry(
            from: record,
            ownerName: ownerName,
            ownerRecordName: metadata.ownerIdentity.userRecordID?.recordName
        )
    }

    /// The key a contact shared with me, or `nil` if I have no accepted
    /// share from them. Not pin-checked; `SwiftKeyring.contactKey(for:)` is.
    public func incomingKey(fromContact contactRecordName: String) async throws -> SharedKeyringEntry? {
        guard let zoneID = try await incomingZoneID(fromContact: contactRecordName) else { return nil }
        let recordID = CKRecord.ID(recordName: Self.publicKeyRecordName, zoneID: zoneID)
        let record: CKRecord
        do {
            record = try await sharedDatabase.record(for: recordID)
        } catch let error as CKError where error.code == .unknownItem {
            return nil
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }
        return try Self.sharedEntry(from: record, ownerName: nil, ownerRecordName: contactRecordName)
    }

    /// Every key shared with this account and already accepted, from all
    /// contacts. Not pin-checked.
    public func fetchAcceptedSharedKeys() async throws -> [SharedKeyringEntry] {
        let zones: [CKRecordZone]
        do {
            zones = try await sharedDatabase.allRecordZones()
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }

        var entries: [SharedKeyringEntry] = []
        for zone in zones where zone.zoneID.zoneName.hasPrefix(Self.contactZonePrefix) {
            let recordID = CKRecord.ID(recordName: Self.publicKeyRecordName, zoneID: zone.zoneID)
            guard let record = try? await sharedDatabase.record(for: recordID) else { continue }
            if let entry = try? Self.sharedEntry(from: record, ownerName: nil, ownerRecordName: zone.zoneID.ownerName) {
                entries.append(entry)
            }
        }
        return entries
    }

    // MARK: State

    /// Both halves of the exchange with a contact whose contact id is their
    /// user record name.
    public func state(forContact contactRecordName: String) async throws -> ContactShareState {
        try await state(forContact: contactRecordName, contactRecordName: contactRecordName)
    }

    /// Both halves of the exchange with one contact. Always fetches fresh:
    /// a `CKShare` held in memory can have stale participants.
    ///
    /// - Parameters:
    ///   - contactID: the id the contact was shared under.
    ///   - contactRecordName: their user record name if already known. If
    ///     not, it's taken from their participant entry once they accepted
    ///     my share. Without a record name the incoming half reads `.none`.
    public func state(forContact contactID: String, contactRecordName: String?) async throws -> ContactShareState {
        let outgoing: ContactShareState.Outgoing
        var recordName = contactRecordName
        if let share = try await existingShare(in: Self.contactZoneID(for: contactID)) {
            let participant = Self.contactParticipant(in: share)
            outgoing = Self.outgoingState(from: participant?.acceptanceStatus)
            recordName = recordName ?? participant?.userIdentity.userRecordID?.recordName
        } else {
            outgoing = .notShared
        }
        var incoming: ContactShareState.Incoming = .none
        if let recordName, try await incomingZoneID(fromContact: recordName) != nil {
            incoming = .accepted
        }
        return ContactShareState(outgoing: outgoing, incoming: incoming, contactRecordName: recordName)
    }

    // MARK: Notifications

    /// Subscribes to changes in both databases: the private one (my shares,
    /// e.g. a participant accepting) and the shared one (a contact's share
    /// arriving, changing or going away). Calling it again is harmless.
    ///
    /// The pushes carry no details. The app must register for remote
    /// notifications and call `state(forContact:)` when one arrives.
    public func subscribeToShareUpdates() async throws {
        try await saveSubscription(id: Self.privateUpdatesSubscriptionID, in: privateDatabase)
        try await saveSubscription(id: Self.sharedUpdatesSubscriptionID, in: sharedDatabase)
    }

    /// Removes both subscriptions. No-op if they don't exist.
    public func unsubscribeFromShareUpdates() async throws {
        try await modifySubscriptions(save: nil, delete: [Self.privateUpdatesSubscriptionID], in: privateDatabase)
        try await modifySubscriptions(save: nil, delete: [Self.sharedUpdatesSubscriptionID], in: sharedDatabase)
    }

    // MARK: Helpers (pure, unit-tested)

    /// Zone name for a contact id. Hashed so it's always a valid zone name and
    /// the id (a record name, email or app id) isn't spelled out in the zone list.
    static func contactZoneName(for contactID: String) -> String {
        let digest = SHA256.hash(data: Data(contactID.utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        return contactZonePrefix + String(hex.prefix(32))
    }

    static func contactZoneID(for contactID: String) -> CKRecordZone.ID {
        CKRecordZone.ID(zoneName: contactZoneName(for: contactID))
    }

    /// `nil` = the share has no contact participant any more.
    static func outgoingState(from status: CKShare.ParticipantAcceptanceStatus?) -> ContactShareState.Outgoing {
        guard let status else { return .removed }
        switch status {
        case .accepted:
            return .accepted
        case .removed:
            return .removed
        case .pending, .unknown:
            return .invited
        @unknown default:
            return .invited
        }
    }

    // MARK: Helpers (CloudKit)

    /// The shared-database zone a contact shared with me. In my shared
    /// database a zone's `ownerName` is the sharer's user record name.
    private func incomingZoneID(fromContact contactRecordName: String) async throws -> CKRecordZone.ID? {
        let zones: [CKRecordZone]
        do {
            zones = try await sharedDatabase.allRecordZones()
        } catch {
            throw KeyringError.shareAcceptanceFailed(error.localizedDescription)
        }
        return zones.first {
            $0.zoneID.ownerName == contactRecordName && $0.zoneID.zoneName.hasPrefix(Self.contactZonePrefix)
        }?.zoneID
    }

    private func existingShare(in zoneID: CKRecordZone.ID) async throws -> CKShare? {
        let shareID = CKRecord.ID(recordName: CKRecordNameZoneWideShare, zoneID: zoneID)
        let notFound: [CKError.Code] = [.unknownItem, .zoneNotFound, .userDeletedZone]
        do {
            return try await privateDatabase.record(for: shareID) as? CKShare
        } catch let error as CKError where notFound.contains(error.code) {
            return nil
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }
    }

    /// The contact on a per-contact share: its only non-owner participant.
    private static func contactParticipant(in share: CKShare) -> CKShare.Participant? {
        share.participants.first { $0.role != .owner }
    }

    private static func publicKeyRecord(for entry: KeyringEntry, in zoneID: CKRecordZone.ID) -> CKRecord {
        let recordID = CKRecord.ID(recordName: publicKeyRecordName, zoneID: zoneID)
        let record = CKRecord(recordType: recordType, recordID: recordID)
        record[keyIdField] = entry.id.uuidString as CKRecordValue
        record[descriptionField] = entry.description as CKRecordValue
        record[publicKeyField] = entry.publicKeyData as CKRecordValue
        record[postQuantumPublicKeyField] = entry.postQuantumPublicKeyData as CKRecordValue
        return record
    }

    private func ensureZoneExists(_ zoneID: CKRecordZone.ID) async throws {
        do {
            _ = try await privateDatabase.recordZone(for: zoneID)
            return
        } catch let error as CKError where error.code == .zoneNotFound || error.code == .userDeletedZone {
            // Fall through to create it below.
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }

        do {
            _ = try await privateDatabase.save(CKRecordZone(zoneID: zoneID))
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }
    }

    private func saveSubscription(id: String, in database: CKDatabase) async throws {
        let subscription = CKDatabaseSubscription(subscriptionID: id)
        let notificationInfo = CKSubscription.NotificationInfo()
        notificationInfo.shouldSendContentAvailable = true
        subscription.notificationInfo = notificationInfo
        try await modifySubscriptions(save: [subscription], delete: nil, in: database)
    }

    private func modifySubscriptions(save: [CKSubscription]?, delete: [CKSubscription.ID]?, in database: CKDatabase) async throws {
        let operation = CKModifySubscriptionsOperation(subscriptionsToSave: save, subscriptionIDsToDelete: delete)
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                operation.modifySubscriptionsResultBlock = { result in
                    switch result {
                    case .success:
                        continuation.resume()
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }
                database.add(operation)
            }
        } catch {
            throw KeyringError.shareCreationFailed(error.localizedDescription)
        }
    }

    private static func sharedEntry(from record: CKRecord, ownerName: String?, ownerRecordName: String?) throws -> SharedKeyringEntry {
        guard
            let idString = record[keyIdField] as? String,
            let id = UUID(uuidString: idString),
            let description = record[descriptionField] as? String,
            let publicKey = record[publicKeyField] as? Data,
            let postQuantumPublicKey = record[postQuantumPublicKeyField] as? Data
        else {
            throw KeyringError.malformedSharedRecord
        }
        return SharedKeyringEntry(
            id: id,
            description: description,
            publicKey: publicKey,
            postQuantumPublicKey: postQuantumPublicKey,
            ownerName: ownerName,
            ownerRecordName: ownerRecordName,
            source: .cloudKit
        )
    }
}

#endif // canImport(CloudKit)
