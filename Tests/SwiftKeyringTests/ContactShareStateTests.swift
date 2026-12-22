import XCTest
#if canImport(CloudKit)
import CloudKit
#endif
@testable import SwiftKeyring

/// Covers the CloudKit-free parts of two-sided contact sharing: state
/// derivation, pinning, channel messages and zone naming.
final class ContactShareStateTests: XCTestCase {

    // MARK: Status derivation

    func testStatusForEveryCombination() {
        let expected: [(ContactShareState.Outgoing, ContactShareState.Incoming, ContactShareState.Status)] = [
            (.notShared, .none, .notStarted),
            (.notShared, .accepted, .actionNeeded),
            (.invited, .none, .waitingForThem),
            (.invited, .accepted, .waitingForThem),
            (.accepted, .none, .waitingForThem),
            (.accepted, .accepted, .active),
            (.removed, .none, .removed),
            (.removed, .accepted, .removed),
        ]
        for (outgoing, incoming, status) in expected {
            XCTAssertEqual(
                ContactShareState(outgoing: outgoing, incoming: incoming).status, status,
                "outgoing \(outgoing), incoming \(incoming)"
            )
        }
    }

    func testContactRecordNameDefaultsToNilAndDoesNotAffectStatus() {
        let withoutName = ContactShareState(outgoing: .accepted, incoming: .none)
        let withName = ContactShareState(outgoing: .accepted, incoming: .none, contactRecordName: "_abc")
        XCTAssertNil(withoutName.contactRecordName)
        XCTAssertEqual(withName.contactRecordName, "_abc")
        XCTAssertEqual(withoutName.status, withName.status)
        XCTAssertNotEqual(withoutName, withName)
    }

    // MARK: Stored entries

    func testSharedEntryStoredBeforeOwnerRecordNameStillDecodes() throws {
        // JSON as `PeerKeyStore` wrote it before `ownerRecordName` existed.
        let json = #"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","description":"Alice","publicKey":"AQID","postQuantumPublicKey":"BAUG","source":"qrShare"}"#
        let entry = try JSONDecoder().decode(SharedKeyringEntry.self, from: Data(json.utf8))
        XCTAssertEqual(entry.description, "Alice")
        XCTAssertNil(entry.ownerRecordName)
        XCTAssertEqual(entry.source, .qrShare)
    }

    // MARK: Pinning

    private let keyA = KeyringPublicKey(p256: Data([1, 2, 3]), mlkem768: Data([4, 5, 6]))
    private let keyB = KeyringPublicKey(p256: Data([1, 2, 3]), mlkem768: Data([4, 5, 7]))

    func testVerifyWithMatchingPinIsPinned() throws {
        XCTAssertEqual(try ContactKeyVerification.verify(fetched: keyA, pinned: keyA), .pinned)
    }

    func testVerifyWithoutPinIsUnpinned() throws {
        XCTAssertEqual(try ContactKeyVerification.verify(fetched: keyA, pinned: nil), .unpinned)
    }

    func testVerifyThrowsWhenEitherHalfDiffers() {
        XCTAssertThrowsError(try ContactKeyVerification.verify(fetched: keyB, pinned: keyA)) { error in
            XCTAssertEqual(error as? KeyringError, .sharedKeyPinMismatch)
        }
    }

    // MARK: Channel messages

    func testHelloRoundTrips() throws {
        let message = ContactExchangeMessage.hello(userRecordName: "_abc123")
        XCTAssertEqual(try ContactExchangeMessage.decode(try message.encoded()), message)
    }

    func testInviteRoundTrips() throws {
        let message = ContactExchangeMessage.invite(shareURL: URL(string: "https://www.icloud.com/share/0abc")!)
        XCTAssertEqual(try ContactExchangeMessage.decode(try message.encoded()), message)
    }

    func testRejectsNonHTTPSInvite() throws {
        let message = ContactExchangeMessage.invite(shareURL: URL(string: "http://example.com/share")!)
        XCTAssertThrowsError(try ContactExchangeMessage.decode(try message.encoded())) { error in
            XCTAssertEqual(error as? KeyringError, .invalidContactMessage)
        }
    }

    func testRejectsWrongVersionAndGarbage() {
        let wrongVersion = Data(#"{"v":2,"type":"hello","userRecordName":"_abc"}"#.utf8)
        let mixed = Data(#"{"v":1,"type":"hello","userRecordName":"_abc","shareURL":"https://x.y"}"#.utf8)
        for data in [wrongVersion, mixed, Data("nope".utf8)] {
            XCTAssertThrowsError(try ContactExchangeMessage.decode(data)) { error in
                XCTAssertEqual(error as? KeyringError, .invalidContactMessage)
            }
        }
    }

    // MARK: Zone naming / participant mapping

    #if canImport(CloudKit)
    func testContactZoneNameIsStableHashedAndPrefixed() {
        let name = KeyringCloudSharingService.contactZoneName(for: "_abc123")
        XCTAssertEqual(name, KeyringCloudSharingService.contactZoneName(for: "_abc123"))
        XCTAssertNotEqual(name, KeyringCloudSharingService.contactZoneName(for: "_abc124"))
        XCTAssertTrue(name.hasPrefix(KeyringCloudSharingService.contactZonePrefix))
        XCTAssertFalse(name.contains("_abc123"))
        XCTAssertEqual(name.count, KeyringCloudSharingService.contactZonePrefix.count + 32)
    }

    func testOutgoingStateFromParticipantStatus() {
        XCTAssertEqual(KeyringCloudSharingService.outgoingState(from: nil), .removed)
        XCTAssertEqual(KeyringCloudSharingService.outgoingState(from: .removed), .removed)
        XCTAssertEqual(KeyringCloudSharingService.outgoingState(from: .accepted), .accepted)
        XCTAssertEqual(KeyringCloudSharingService.outgoingState(from: .pending), .invited)
        XCTAssertEqual(KeyringCloudSharingService.outgoingState(from: .unknown), .invited)
    }
    #endif
}
