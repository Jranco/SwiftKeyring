import Foundation
import CryptoKit
import Observation
import SwiftKeyring
import UIKit

/// One person in the demo, with their own keyring. Each person uses a
/// different Keychain service name, so Alice, Bob and Eve are fully
/// separate keyrings on the same device.
@MainActor
@Observable
final class DemoPerson {
    let name: String
    let keyring: SwiftKeyring
    private(set) var keyID: UUID?
    private(set) var publicKeys: KeyringPublicKey?

    init(name: String) {
        self.name = name
        self.keyring = SwiftKeyring(service: "demo.fileshare.\(name.lowercased())")
    }

    /// Creates a P-256 + ML-KEM-768 identity in this device's Secure Enclave.
    func createKeys() throws {
        let metadata = try keyring.createKey(description: "\(name)'s device")
        keyID = metadata.id
        publicKeys = try keyring.publicKeys(for: metadata.id)
    }

    func reset() throws {
        try keyring.resetAll()
        for contact in try keyring.qrImportedKeys() {
            try keyring.deletePeerKey(id: contact.id)
        }
        keyID = nil
        publicKeys = nil
    }
}

/// Runs the demo: create keys, share Bob's public key with Alice, encrypt a
/// file from Alice to Bob, and decrypt it as Bob (and as Eve, who fails).
@MainActor
@Observable
final class DemoModel {
    let alice = DemoPerson(name: "Alice")
    let bob = DemoPerson(name: "Bob")
    let eve = DemoPerson(name: "Eve")

    /// Bob's public keys as Alice stored them after "scanning" his QR code.
    private(set) var aliceContactBob: SharedKeyringEntry?
    /// Bob's key-share QR code, shown in step 2.
    private(set) var bobQRCode: UIImage?

    private(set) var encryptedFileURL: URL?
    private(set) var encryptedFileSize: Int?
    private(set) var originalFileName: String?
    private(set) var originalFileSize: Int?

    private(set) var decryptedFileURL: URL?
    private(set) var eveResult: String?

    private(set) var errorMessage: String?

    // MARK: Step 1: keys

    func createKeys(for person: DemoPerson) {
        run {
            try person.createKeys()
            if person === bob {
                bobQRCode = try bob.keyring.buildKeyShareQRCode(using: bob.keyID)
            }
        }
    }

    // MARK: Step 2: Bob shares his public key

    /// Simulates Alice scanning Bob's QR code: the same bytes the QR code
    /// carries go into Alice's import, which validates both keys and stores
    /// Bob as a contact.
    func aliceScansBobsCode() {
        run {
            let scannedBytes = try bob.keyring.keySharePayload(using: bob.keyID).canonicalJSONData()
            aliceContactBob = try alice.keyring.importKeyShareQRCode(scannedBytes)
        }
    }

    // MARK: Step 3: Alice encrypts a file for Bob

    func aliceEncrypts(fileAt url: URL) {
        run {
            guard let aliceKeyID = alice.keyID, let bobContact = aliceContactBob else { return }

            let didAccess = url.startAccessingSecurityScopedResource()
            defer { if didAccess { url.stopAccessingSecurityScopedResource() } }

            let sealed = try SecureFile.seal(
                fileAt: url,
                from: alice.keyring,
                senderKeyID: aliceKeyID,
                to: bobContact.publicKeys
            )

            let output = FileManager.default.temporaryDirectory
                .appendingPathComponent("for-bob")
                .appendingPathExtension(SecureFileContainer.fileExtension)
            try sealed.write(to: output, options: .atomic)

            originalFileName = url.lastPathComponent
            originalFileSize = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize
            encryptedFileURL = output
            encryptedFileSize = sealed.count
            decryptedFileURL = nil
            eveResult = nil
        }
    }

    // MARK: Step 4: Bob (and Eve) open it

    func bobDecrypts() {
        run {
            guard let url = encryptedFileURL, let bobKeyID = bob.keyID else { return }
            let payload = try SecureFile.open(Data(contentsOf: url), with: bob.keyring, recipientKeyID: bobKeyID)

            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("decrypted-by-bob", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let output = folder.appendingPathComponent(payload.fileName)
            try payload.contents.write(to: output, options: [.atomic, .completeFileProtection])
            decryptedFileURL = output
        }
    }

    func eveTriesToDecrypt() {
        run {
            guard let url = encryptedFileURL else { return }
            if eve.keyID == nil { try eve.createKeys() }
            do {
                _ = try SecureFile.open(Data(contentsOf: url), with: eve.keyring, recipientKeyID: eve.keyID!)
                eveResult = "Eve could read it. This should never happen."
            } catch {
                eveResult = "Eve can't read it: \(error.localizedDescription)"
            }
        }
    }

    // MARK: Reset

    func resetAll() {
        run {
            try alice.reset()
            try bob.reset()
            try eve.reset()
            aliceContactBob = nil
            bobQRCode = nil
            encryptedFileURL = nil
            encryptedFileSize = nil
            originalFileName = nil
            originalFileSize = nil
            decryptedFileURL = nil
            eveResult = nil
        }
    }

    func dismissError() {
        errorMessage = nil
    }

    private func run(_ action: () throws -> Void) {
        do {
            errorMessage = nil
            try action()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

extension KeyringPublicKey {
    /// A short, human-comparable fingerprint of both public keys.
    var fingerprint: String {
        SHA256.hash(data: p256 + mlkem768)
            .prefix(8)
            .map { String(format: "%02X", $0) }
            .joined(separator: " ")
    }
}
