import XCTest
import CryptoKit
@testable import SwiftKeyring

/// Tests the real Secure Enclave path. Skipped where there's no Secure
/// Enclave (Simulator, most CI runners); run them on an Apple Silicon Mac
/// or a device.
final class SecureEnclaveKeyTests: XCTestCase {
    override func setUpWithError() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "No Secure Enclave on this machine")
    }

    func testPersistedBlobsAreNotTheRawKeys() throws {
        let keys = try SecureEnclaveKeyFactory().generate()

        // An SE blob is an enclave-wrapped handle, not a 32-byte P-256
        // scalar or an ML-KEM seed/expanded key.
        XCTAssertNotEqual(keys.classicalPersistentRepresentation.count, 32)
        XCTAssertNil(try? P256.KeyAgreement.PrivateKey(rawRepresentation: keys.classicalPersistentRepresentation))
        XCTAssertNil(try? MLKEM768.PrivateKey(integrityCheckedRepresentation: keys.postQuantumPersistentRepresentation))
    }

    func testBlobsRestoreToTheSameKeys() throws {
        let factory = SecureEnclaveKeyFactory()
        let original = try factory.generate()

        let restored = try factory.restore(
            classical: original.classicalPersistentRepresentation,
            postQuantum: original.postQuantumPersistentRepresentation
        )

        XCTAssertEqual(restored.classicalPublicKey.x963Representation, original.classicalPublicKey.x963Representation)
        XCTAssertEqual(restored.postQuantumPublicKey.rawRepresentation, original.postQuantumPublicKey.rawRepresentation)
    }

    func testEncryptToAnEnclaveIdentityAndDecryptInsideTheEnclave() throws {
        let sender = try KeyringEntry() // software sender is fine for this test
        let recipient = KeyringEntry(description: "SE", keys: try SecureEnclaveKeyFactory().generate())

        let envelope = try KeyringEncryption.encrypt(Data("in hardware".utf8), from: sender, to: recipient.publicKeys)

        XCTAssertEqual(try KeyringEncryption.decrypt(envelope, as: recipient), Data("in hardware".utf8))
    }

    func testKeyringStoreWithEnclaveKeysRoundTrips() throws {
        let store = KeyringStore(service: "test.se", keychain: MockKeychainProvider(), keyFactory: SecureEnclaveKeyFactory())
        let created = try store.createEntry(description: "Hardware key")

        let loaded = try XCTUnwrap(try store.loadEntry(id: created.id))

        XCTAssertEqual(loaded.publicKeys, created.publicKeys)
    }
}
