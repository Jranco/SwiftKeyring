import Foundation
import CryptoKit

/// Post-quantum hybrid encryption between two identities. This is the
/// package's only encryption mode.
///
/// Steps:
///
/// 1. P-256 key agreement between the sender's and recipient's keys.
/// 2. ML-KEM-768 encapsulation to the recipient's ML-KEM public key, with
///    fresh randomness per message.
/// 3. HKDF-SHA256 over both shared secrets, salted with both P-256 public
///    keys and the ML-KEM ciphertext.
/// 4. AES-256-GCM, with the sender's public key as additional
///    authenticated data.
///
/// Reading a message requires breaking both P-256 and ML-KEM-768. A future
/// quantum computer could break P-256; ML-KEM-768 protects against that,
/// and P-256 protects against an undiscovered flaw in ML-KEM. Binding the
/// sender's key into the salt and the AAD makes an envelope that claims a
/// different sender fail to decrypt.
public enum KeyringEncryption {
    private static let hkdfInfo = Data("SwiftKeyring.v3.p256-mlkem768.aes256gcm".utf8)
    private static let hkdfOutputByteCount = 32 // 256-bit AES key

    /// An encrypted message with everything the recipient needs to decrypt
    /// it. `mlkem768Encapsulated` is the ML-KEM ciphertext; like
    /// `senderPublicKey` it isn't secret.
    public struct Envelope: Codable, Equatable, Sendable {
        public let senderPublicKey: Data
        public let mlkem768Encapsulated: Data
        public let nonce: Data
        public let ciphertext: Data
        public let tag: Data

        public init(senderPublicKey: Data, mlkem768Encapsulated: Data, nonce: Data, ciphertext: Data, tag: Data) {
            self.senderPublicKey = senderPublicKey
            self.mlkem768Encapsulated = mlkem768Encapsulated
            self.nonce = nonce
            self.ciphertext = ciphertext
            self.tag = tag
        }
    }

    /// Encrypts `plaintext` from `sender` to `recipient` (both of the
    /// recipient's public halves are required).
    public static func encrypt(
        _ plaintext: Data,
        from sender: KeyringEntry,
        to recipient: KeyringPublicKey
    ) throws -> Envelope {
        let (recipientClassical, recipientPostQuantum) = try recipient.parsed()

        let classicalSecret: SharedSecret
        do {
            classicalSecret = try sender.keys.classicalSharedSecret(with: recipientClassical)
        } catch {
            throw KeyringError.encryptionFailed
        }

        let encapsulation: KEM.EncapsulationResult
        do {
            encapsulation = try recipientPostQuantum.encapsulate()
        } catch {
            throw KeyringError.encryptionFailed
        }

        let symmetricKey = combinedKey(
            classicalSecret: classicalSecret,
            postQuantumSecret: encapsulation.sharedSecret,
            senderPublicKeyData: sender.publicKeyData,
            recipientPublicKeyData: recipient.p256,
            mlkemEncapsulated: encapsulation.encapsulated
        )

        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: sender.publicKeyData)
        } catch {
            throw KeyringError.encryptionFailed
        }

        return Envelope(
            senderPublicKey: sender.publicKeyData,
            mlkem768Encapsulated: encapsulation.encapsulated,
            nonce: sealedBox.nonce.withUnsafeBytes { Data($0) },
            ciphertext: sealedBox.ciphertext,
            tag: sealedBox.tag
        )
    }

    /// Decrypts `envelope` with `recipient`'s private keys. With Secure
    /// Enclave keys under `.whenUnlockedWithUserPresence` this asks for
    /// Face ID, Touch ID or passcode.
    ///
    /// Throws `decryptionFailed` if the envelope was altered, claims the
    /// wrong sender, or either key doesn't match.
    public static func decrypt(
        _ envelope: Envelope,
        as recipient: KeyringEntry
    ) throws -> Data {
        guard let senderPublicKey = try? P256.KeyAgreement.PublicKey(x963Representation: envelope.senderPublicKey) else {
            throw KeyringError.invalidPeerPublicKey
        }

        let classicalSecret: SharedSecret
        do {
            classicalSecret = try recipient.keys.classicalSharedSecret(with: senderPublicKey)
        } catch {
            throw KeyringError.decryptionFailed
        }

        // ML-KEM decapsulation is implicitly rejecting: a tampered or
        // wrong-key ciphertext usually yields a pseudorandom secret rather
        // than an error, which then fails the GCM tag check below. Either
        // way the caller sees `decryptionFailed`.
        let postQuantumSecret: SymmetricKey
        do {
            postQuantumSecret = try recipient.keys.decapsulate(envelope.mlkem768Encapsulated)
        } catch {
            throw KeyringError.decryptionFailed
        }

        let symmetricKey = combinedKey(
            classicalSecret: classicalSecret,
            postQuantumSecret: postQuantumSecret,
            senderPublicKeyData: envelope.senderPublicKey,
            recipientPublicKeyData: recipient.publicKeyData,
            mlkemEncapsulated: envelope.mlkem768Encapsulated
        )

        do {
            let sealedBox = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: envelope.nonce),
                ciphertext: envelope.ciphertext,
                tag: envelope.tag
            )
            return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: envelope.senderPublicKey)
        } catch {
            throw KeyringError.decryptionFailed
        }
    }

    /// IKM = P-256 ECDH secret ‖ ML-KEM secret;
    /// salt = sender P-256 pk ‖ recipient P-256 pk ‖ ML-KEM ciphertext.
    private static func combinedKey(
        classicalSecret: SharedSecret,
        postQuantumSecret: SymmetricKey,
        senderPublicKeyData: Data,
        recipientPublicKeyData: Data,
        mlkemEncapsulated: Data
    ) -> SymmetricKey {
        var inputKeyMaterial = Data()
        classicalSecret.withUnsafeBytes { inputKeyMaterial.append(contentsOf: $0) }
        postQuantumSecret.withUnsafeBytes { inputKeyMaterial.append(contentsOf: $0) }

        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: inputKeyMaterial),
            salt: senderPublicKeyData + recipientPublicKeyData + mlkemEncapsulated,
            info: hkdfInfo,
            outputByteCount: hkdfOutputByteCount
        )
    }
}
