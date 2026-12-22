import XCTest
import Security
@testable import SwiftKeyring

/// Tests `KeyringStore` against `MockKeychainProvider` and software keys,
/// so no Keychain or Secure Enclave is needed.
final class KeyringStoreTests: XCTestCase {

    /// The store must default to device-only items: Secure Enclave blobs
    /// can't be used on another device, and syncing them would only spread
    /// them around.
    func testDefaultBackingStoreIsDeviceOnly() {
        let keychain = KeychainStore(service: "test", synchronizable: false)
        XCTAssertFalse(keychain.synchronizable)
        XCTAssertEqual(keychain.accessibility as String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }

    func testCreateEntryPersistsKeyAndManifestEntry() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())

        let entry = try store.createEntry(description: "Work laptop")

        XCTAssertEqual(entry.description, "Work laptop")
        let listed = try store.listEntries()
        XCTAssertEqual(listed.map(\.id), [entry.id])
        XCTAssertEqual(listed.first?.description, "Work laptop")
    }

    func testCreateMultipleEntriesAreAllListed() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())

        let first = try store.createEntry(description: "Work laptop")
        let second = try store.createEntry(description: "Front door lock")

        let ids = Set(try store.listEntries().map(\.id))
        XCTAssertEqual(ids, [first.id, second.id])
    }

    func testLoadEntryRoundTripsThePrivateKey() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())
        let created = try store.createEntry(description: "Front door lock")

        let loaded = try store.loadEntry(id: created.id)

        XCTAssertEqual(loaded?.id, created.id)
        XCTAssertEqual(loaded?.description, "Front door lock")
        XCTAssertEqual(loaded?.publicKeys, created.publicKeys)
    }

    func testLoadEntryReturnsNilForUnknownID() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())

        XCTAssertNil(try store.loadEntry(id: UUID()))
    }

    func testDeleteEntryRemovesItFromKeyAndManifest() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        let entry = try store.createEntry(description: "Work laptop")

        try store.deleteEntry(id: entry.id)

        XCTAssertNil(try store.loadEntry(id: entry.id))
        XCTAssertTrue(try store.listEntries().isEmpty)
    }

    func testDeleteEntryClearsTheDefaultMarkerWhenItWasTheDefault() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())
        let defaultEntry = try store.loadOrCreateDefaultEntry()

        try store.deleteEntry(id: defaultEntry.id)

        // A fresh call should mint a brand-new default rather than
        // resolving a now-deleted id.
        let newDefault = try store.loadOrCreateDefaultEntry()
        XCTAssertNotEqual(newDefault.id, defaultEntry.id)
    }

    func testLoadOrCreateDefaultEntryIsStableAcrossCalls() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())

        let first = try store.loadOrCreateDefaultEntry()
        let second = try store.loadOrCreateDefaultEntry()

        XCTAssertEqual(first.id, second.id)
        XCTAssertEqual(try store.listEntries().count, 1)
    }

    func testResetAllRemovesEveryKeyAndTheManifest() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        _ = try store.createEntry(description: "Work laptop")
        _ = try store.createEntry(description: "Front door lock")
        _ = try store.loadOrCreateDefaultEntry()

        try store.resetAll()

        XCTAssertTrue(try store.listEntries().isEmpty)
        XCTAssertTrue(mock.allAccounts.isEmpty)
    }

    func testLoadEntryThrowsCorruptStoredIdentityForGarbageManifest() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        try mock.write(Data("not valid json".utf8), account: "com.swiftkeyring.manifest")

        XCTAssertThrowsError(try store.listEntries()) { error in
            XCTAssertEqual(error as? KeyringError, .corruptStoredIdentity)
        }
    }

    /// Covers the "manifest and Keychain disagree" case flagged as an open
    /// risk in ARCHITECTURE.md: the two are two separate Keychain items,
    /// not one atomic write, so they can drift apart (e.g. a raw Keychain
    /// edit outside the package, or a failed write between the two calls
    /// `createEntry` makes). `loadEntry` must fail closed, not return a
    /// key from thin air.
    func testLoadEntryThrowsWhenManifestListsAnIDWithNoStoredKey() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        let entry = try store.createEntry(description: "Work laptop")

        // Simulate drift: delete only the key item, leaving the manifest
        // entry (and thus the id) behind — something no public API on
        // `KeyringStore` can do to itself, which is exactly why this needs
        // to be provoked directly through the mock.
        try mock.delete(account: "com.swiftkeyring.key." + entry.id.uuidString)

        XCTAssertThrowsError(try store.loadEntry(id: entry.id)) { error in
            XCTAssertEqual(error as? KeyringError, .corruptStoredIdentity)
        }
    }

    func testTwoStoreInstancesWithDifferentMocksAreIsolated() throws {
        let storeA = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())
        let storeB = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())

        _ = try storeA.createEntry(description: "Only in A")

        XCTAssertEqual(try storeA.listEntries().count, 1)
        XCTAssertEqual(try storeB.listEntries().count, 0)
    }

    func testInjectedErrorPropagatesFromCreateEntry() throws {
        struct DummyError: Error, Equatable {}
        let mock = MockKeychainProvider(injectedError: DummyError())
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())

        XCTAssertThrowsError(try store.createEntry(description: "Work laptop")) { error in
            XCTAssertTrue(error is DummyError)
        }
    }

    // MARK: - Both key halves

    func testCreateEntryPersistsBothKeyHalves() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())

        let entry = try store.createEntry(description: "Work laptop")

        XCTAssertTrue(mock.allAccounts.contains("com.swiftkeyring.key." + entry.id.uuidString))
        XCTAssertTrue(mock.allAccounts.contains("com.swiftkeyring.pqkey." + entry.id.uuidString))
    }

    func testLoadEntryRoundTripsBothKeys() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())
        let created = try store.createEntry(description: "Front door lock")

        let loaded = try XCTUnwrap(try store.loadEntry(id: created.id))

        XCTAssertEqual(loaded.postQuantumPublicKeyData, created.postQuantumPublicKeyData)
        XCTAssertEqual(loaded.publicKeys, created.publicKeys)
    }

    /// A stored entry must decrypt what was encrypted to its public keys
    /// before it was persisted — i.e. persistence keeps both halves intact.
    func testLoadedEntryDecryptsWhatWasEncryptedToTheCreatedOne() throws {
        let store = KeyringStore(service: "test.keyring", keychain: MockKeychainProvider(), keyFactory: SoftwareKeyFactory())
        let sender = try KeyringEntry()
        let created = try store.createEntry(description: "Recipient")

        let envelope = try KeyringEncryption.encrypt(Data("persisted".utf8), from: sender, to: created.publicKeys)
        let loaded = try XCTUnwrap(try store.loadEntry(id: created.id))

        XCTAssertEqual(try KeyringEncryption.decrypt(envelope, as: loaded), Data("persisted".utf8))
    }

    func testLoadEntryThrowsWhenThePostQuantumKeyIsMissing() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        let entry = try store.createEntry(description: "Work laptop")

        try mock.delete(account: "com.swiftkeyring.pqkey." + entry.id.uuidString)

        XCTAssertThrowsError(try store.loadEntry(id: entry.id)) { error in
            XCTAssertEqual(error as? KeyringError, .corruptStoredIdentity)
        }
    }

    func testDeleteEntryRemovesBothKeyHalves() throws {
        let mock = MockKeychainProvider()
        let store = KeyringStore(service: "test.keyring", keychain: mock, keyFactory: SoftwareKeyFactory())
        let entry = try store.createEntry(description: "Work laptop")

        try store.deleteEntry(id: entry.id)

        XCTAssertFalse(mock.allAccounts.contains("com.swiftkeyring.key." + entry.id.uuidString))
        XCTAssertFalse(mock.allAccounts.contains("com.swiftkeyring.pqkey." + entry.id.uuidString))
    }
}
