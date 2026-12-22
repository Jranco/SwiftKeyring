import XCTest
@testable import SwiftKeyring

/// Tests `PeerKeyStore` against `MockKeychainProvider`, so no Keychain is
/// needed.
final class PeerKeyStoreTests: XCTestCase {

    private func makeEntry(
        id: UUID = UUID(),
        description: String = "Alice",
        source: SharedKeyringEntry.Source = .qrShare
    ) -> SharedKeyringEntry {
        SharedKeyringEntry(
            id: id,
            description: description,
            publicKey: Data("public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            source: source
        )
    }

    func testImportEntryIsListed() throws {
        let store = PeerKeyStore(service: "test.peers", keychain: MockKeychainProvider())
        let entry = makeEntry()

        try store.importEntry(entry)

        XCTAssertEqual(try store.listEntries(), [entry])
    }

    func testImportEntryOverwritesAnExistingEntryWithTheSameID() throws {
        let store = PeerKeyStore(service: "test.peers", keychain: MockKeychainProvider())
        let id = UUID()
        try store.importEntry(makeEntry(id: id, description: "Alice", source: .qrShare))

        // Same person, re-scanned after rotating their key (or upgrading
        // from a plain to an attested scan) — should replace, not duplicate.
        let rotated = makeEntry(id: id, description: "Alice (rotated)", source: .qrShareAttested)
        try store.importEntry(rotated)

        let listed = try store.listEntries()
        XCTAssertEqual(listed.count, 1)
        XCTAssertEqual(listed.first, rotated)
    }

    func testDeleteEntryRemovesIt() throws {
        let store = PeerKeyStore(service: "test.peers", keychain: MockKeychainProvider())
        let entry = makeEntry()
        try store.importEntry(entry)

        try store.deleteEntry(id: entry.id)

        XCTAssertTrue(try store.listEntries().isEmpty)
    }

    func testDeleteEntryForUnknownIDIsANoOp() throws {
        let store = PeerKeyStore(service: "test.peers", keychain: MockKeychainProvider())

        XCTAssertNoThrow(try store.deleteEntry(id: UUID()))
    }

    func testListEntriesThrowsCorruptStoredPeerKeyForGarbageManifest() throws {
        let mock = MockKeychainProvider()
        let store = PeerKeyStore(service: "test.peers", keychain: mock)
        try mock.write(Data("not valid json".utf8), account: "com.swiftkeyring.peerkeys")

        XCTAssertThrowsError(try store.listEntries()) { error in
            XCTAssertEqual(error as? KeyringError, .corruptStoredPeerKey)
        }
    }
}
