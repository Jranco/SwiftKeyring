import Foundation
#if canImport(Security)
import Security
#endif

/// Generic-password Keychain storage for one service name.
///
/// Sync and accessibility are fixed when the store is created. Everything
/// tied to this device (keyring key blobs, manifest, App Attest key id)
/// uses `synchronizable: false`. Only `PeerKeyStore`, which holds other
/// people's public keys, syncs.
public struct KeychainStore: KeychainProviding {
    public let service: String
    public let accessGroup: String?
    public let synchronizable: Bool
    public let accessibility: CFString

    /// - Parameter accessibility: defaults to the strictest class that is
    ///   compatible with `synchronizable`: `WhenUnlockedThisDeviceOnly` for
    ///   device-only items, `WhenUnlocked` for synced ones (the
    ///   `ThisDeviceOnly` classes can't sync).
    public init(service: String, accessGroup: String? = nil, synchronizable: Bool, accessibility: CFString? = nil) {
        self.service = service
        self.accessGroup = accessGroup
        self.synchronizable = synchronizable
        self.accessibility = accessibility
            ?? (synchronizable ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
    }

    /// Adds the item, or updates it in place if it already exists (no
    /// delete-then-add window in which the item is missing).
    public func write(_ data: Data, account: String) throws {
        let query = baseQuery(account: account)

        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = accessibility

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let attributes: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: accessibility
            ]
            status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        }
        guard status == errSecSuccess else {
            throw KeyringError.keychainWrite(status: status)
        }
    }

    public func read(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        switch status {
        case errSecSuccess:
            return result as? Data
        case errSecItemNotFound:
            return nil
        default:
            throw KeyringError.keychainRead(status: status)
        }
    }

    public func delete(account: String) throws {
        let query = baseQuery(account: account)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeyringError.keychainDelete(status: status)
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: synchronizable
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}
