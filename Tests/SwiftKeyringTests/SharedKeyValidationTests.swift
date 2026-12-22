import XCTest
@testable import SwiftKeyring

/// Tests `SwiftKeyring.validatedEntry`, which every QR and channel import
/// goes through: a peer key is stored only if both public keys are valid.
final class SharedKeyValidationTests: XCTestCase {
    func testAcceptsAWellFormedHybridKey() throws {
        let peer = try KeyringEntry(description: "Alice")

        let entry = try SwiftKeyring.validatedEntry(
            id: peer.id,
            description: peer.description,
            p256: peer.publicKeyData,
            mlkem768: peer.postQuantumPublicKeyData,
            source: .qrShare
        )

        XCTAssertEqual(entry.publicKeys, peer.publicKeys)
        XCTAssertEqual(entry.source, .qrShare)
    }

    func testRejectsAMissingPostQuantumKey() throws {
        let peer = try KeyringEntry()

        XCTAssertThrowsError(try SwiftKeyring.validatedEntry(
            id: peer.id, description: "", p256: peer.publicKeyData, mlkem768: nil, source: .nearbyChannel
        )) { error in
            XCTAssertEqual(error as? KeyringError, .invalidQRSharePublicKey)
        }
    }

    func testRejectsAMalformedPostQuantumKey() throws {
        let peer = try KeyringEntry()

        XCTAssertThrowsError(try SwiftKeyring.validatedEntry(
            id: peer.id, description: "", p256: peer.publicKeyData, mlkem768: Data(repeating: 7, count: 32), source: .qrShare
        )) { error in
            XCTAssertEqual(error as? KeyringError, .invalidQRSharePublicKey)
        }
    }

    func testRejectsAMalformedClassicalKey() throws {
        let peer = try KeyringEntry()

        XCTAssertThrowsError(try SwiftKeyring.validatedEntry(
            id: peer.id, description: "", p256: Data(repeating: 7, count: 3), mlkem768: peer.postQuantumPublicKeyData, source: .qrShareAttested
        )) { error in
            XCTAssertEqual(error as? KeyringError, .invalidQRSharePublicKey)
        }
    }

    func testImportedEntryCanBeEncryptedTo() throws {
        let me = try KeyringEntry()
        let peer = try KeyringEntry()
        let imported = try SwiftKeyring.validatedEntry(
            id: peer.id, description: "Peer", p256: peer.publicKeyData, mlkem768: peer.postQuantumPublicKeyData, source: .cloudKit
        )

        let envelope = try KeyringEncryption.encrypt(Data("hi".utf8), from: me, to: imported.publicKeys)

        XCTAssertEqual(try KeyringEncryption.decrypt(envelope, as: peer), Data("hi".utf8))
    }
}
