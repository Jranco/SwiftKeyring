import XCTest
import CryptoKit
@testable import SwiftKeyring

/// Tests `KeyringEncryption`. Getting either key half wrong must make
/// decryption fail.
final class KeyringEncryptionTests: XCTestCase {
    func testEncryptDecryptRoundTrip() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let plaintext = Data("hello from alice".utf8)

        let envelope = try KeyringEncryption.encrypt(plaintext, from: alice, to: bob.publicKeys)
        let decrypted = try KeyringEncryption.decrypt(envelope, as: bob)

        XCTAssertEqual(decrypted, plaintext)
    }

    func testEnvelopeCarriesAnMLKEMCiphertext() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()

        let envelope = try KeyringEncryption.encrypt(Data("x".utf8), from: alice, to: bob.publicKeys)

        // ML-KEM-768 ciphertexts are 1,088 bytes.
        XCTAssertEqual(envelope.mlkem768Encapsulated.count, 1088)
    }

    func testEncryptingTwiceGivesDifferentEnvelopes() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let plaintext = Data("same message".utf8)

        let first = try KeyringEncryption.encrypt(plaintext, from: alice, to: bob.publicKeys)
        let second = try KeyringEncryption.encrypt(plaintext, from: alice, to: bob.publicKeys)

        XCTAssertNotEqual(first.mlkem768Encapsulated, second.mlkem768Encapsulated)
        XCTAssertNotEqual(first.ciphertext, second.ciphertext)
    }

    func testDecryptFailsForWrongRecipient() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let eve = try KeyringEntry()

        let envelope = try KeyringEncryption.encrypt(Data("hello".utf8), from: alice, to: bob.publicKeys)

        XCTAssertThrowsError(try KeyringEncryption.decrypt(envelope, as: eve)) { error in
            XCTAssertEqual(error as? KeyringError, .decryptionFailed)
        }
    }

    /// Recipient has the right P-256 key but the wrong ML-KEM key: the
    /// classical half alone must not be enough.
    func testDecryptFailsWithCorrectClassicalKeyButWrongPostQuantumKey() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let bobWithOtherPQ = KeyringEntry(
            description: bob.description,
            keys: SoftwareKeyPair(classical: bob.softwareKeys.classical, postQuantum: try MLKEM768.PrivateKey()),
            id: bob.id,
            createdAt: bob.createdAt
        )

        let envelope = try KeyringEncryption.encrypt(Data("hello".utf8), from: alice, to: bob.publicKeys)

        XCTAssertThrowsError(try KeyringEncryption.decrypt(envelope, as: bobWithOtherPQ)) { error in
            XCTAssertEqual(error as? KeyringError, .decryptionFailed)
        }
    }

    /// Recipient has the right ML-KEM key but the wrong P-256 key: the
    /// post-quantum half alone must not be enough either.
    func testDecryptFailsWithCorrectPostQuantumKeyButWrongClassicalKey() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let bobWithOtherClassical = KeyringEntry(
            description: bob.description,
            keys: SoftwareKeyPair(classical: P256.KeyAgreement.PrivateKey(), postQuantum: bob.softwareKeys.postQuantum),
            id: bob.id,
            createdAt: bob.createdAt
        )

        let envelope = try KeyringEncryption.encrypt(Data("hello".utf8), from: alice, to: bob.publicKeys)

        XCTAssertThrowsError(try KeyringEncryption.decrypt(envelope, as: bobWithOtherClassical)) { error in
            XCTAssertEqual(error as? KeyringError, .decryptionFailed)
        }
    }

    func testDecryptFailsWhenReaddressed() throws {
        // The sender's public key is bound in as AAD and HKDF salt, so
        // swapping it after the fact must fail rather than silently succeed.
        let alice = try KeyringEntry()
        let mallory = try KeyringEntry()
        let bob = try KeyringEntry()

        let original = try KeyringEncryption.encrypt(Data("hello".utf8), from: alice, to: bob.publicKeys)
        let readdressed = KeyringEncryption.Envelope(
            senderPublicKey: mallory.publicKeyData,
            mlkem768Encapsulated: original.mlkem768Encapsulated,
            nonce: original.nonce,
            ciphertext: original.ciphertext,
            tag: original.tag
        )

        XCTAssertThrowsError(try KeyringEncryption.decrypt(readdressed, as: bob)) { error in
            XCTAssertEqual(error as? KeyringError, .decryptionFailed)
        }
    }

    func testDecryptFailsWhenMLKEMCiphertextIsSwapped() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()

        let first = try KeyringEncryption.encrypt(Data("one".utf8), from: alice, to: bob.publicKeys)
        let second = try KeyringEncryption.encrypt(Data("two".utf8), from: alice, to: bob.publicKeys)
        let spliced = KeyringEncryption.Envelope(
            senderPublicKey: first.senderPublicKey,
            mlkem768Encapsulated: second.mlkem768Encapsulated,
            nonce: first.nonce,
            ciphertext: first.ciphertext,
            tag: first.tag
        )

        XCTAssertThrowsError(try KeyringEncryption.decrypt(spliced, as: bob)) { error in
            XCTAssertEqual(error as? KeyringError, .decryptionFailed)
        }
    }

    func testEncryptRejectsMalformedRecipientKeys() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()

        let badPQ = KeyringPublicKey(p256: bob.publicKeyData, mlkem768: Data(repeating: 0, count: 10))
        XCTAssertThrowsError(try KeyringEncryption.encrypt(Data("x".utf8), from: alice, to: badPQ)) { error in
            XCTAssertEqual(error as? KeyringError, .invalidPeerPublicKey)
        }

        let badClassical = KeyringPublicKey(p256: Data(repeating: 0, count: 5), mlkem768: bob.postQuantumPublicKeyData)
        XCTAssertThrowsError(try KeyringEncryption.encrypt(Data("x".utf8), from: alice, to: badClassical)) { error in
            XCTAssertEqual(error as? KeyringError, .invalidPeerPublicKey)
        }
    }

    func testEnvelopeIsCodable() throws {
        let alice = try KeyringEntry()
        let bob = try KeyringEntry()
        let envelope = try KeyringEncryption.encrypt(Data("round trip".utf8), from: alice, to: bob.publicKeys)

        let encoded = try JSONEncoder().encode(envelope)
        let decoded = try JSONDecoder().decode(KeyringEncryption.Envelope.self, from: encoded)

        XCTAssertEqual(decoded, envelope)
        XCTAssertEqual(try KeyringEncryption.decrypt(decoded, as: bob), Data("round trip".utf8))
    }
}
