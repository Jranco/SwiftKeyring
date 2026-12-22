import Foundation

/// The Keychain operations `KeyringStore` and `PeerKeyStore` depend on.
///
/// `KeychainStore` is the real implementation; `MockKeychainProvider` is an
/// in-memory one for tests. Each instance is already scoped to one service
/// name, sync setting and accessibility class when it's created, so the
/// protocol only deals with accounts.
public protocol KeychainProviding {
    /// Stores `data` under `account`, replacing any existing value.
    func write(_ data: Data, account: String) throws

    /// Returns the value stored under `account`, or `nil` if there is none.
    func read(account: String) throws -> Data?

    /// Deletes the value stored under `account`. Deleting a missing item is
    /// not an error.
    func delete(account: String) throws
}
