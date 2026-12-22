import Foundation
@testable import SwiftKeyring

/// Creates entries with software keys (`SoftwareKeyPair`), so tests run
/// where there's no Secure Enclave. `SecureEnclaveKeyTests` covers the real
/// Secure Enclave.
extension KeyringEntry {
    init(description: String = "", id: UUID = UUID(), createdAt: Date = Date()) throws {
        self.init(description: description, keys: try SoftwareKeyPair.generate(), id: id, createdAt: createdAt)
    }

    var softwareKeys: SoftwareKeyPair {
        keys as! SoftwareKeyPair
    }
}
