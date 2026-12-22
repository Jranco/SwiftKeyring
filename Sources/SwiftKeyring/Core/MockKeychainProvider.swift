import Foundation

/// An in-memory `KeychainProviding` for tests. Nothing is persisted.
///
/// Lets `KeyringStore` and `PeerKeyStore` run under `swift test` without a
/// real Keychain, device or iCloud account. Pass one to a store's `store:`
/// parameter. For `KeyringStore`, also pass the internal
/// `SoftwareKeyFactory`, since tests may run where there's no Secure Enclave:
///
/// ```swift
/// let mock = MockKeychainProvider()
/// let keyring = KeyringStore(service: "test", store: mock, keyFactory: SoftwareKeyFactory())
/// let entry = try keyring.createEntry(description: "Test key")
/// ```
///
/// Each test creates its own instance, so tests never share state and
/// need no teardown.
public final class MockKeychainProvider: KeychainProviding {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    /// When set, every call throws this error instead of touching storage.
    /// Use it to test how callers handle an unavailable Keychain, for
    /// example `errSecInteractionNotAllowed` while the device is locked.
    public var injectedError: Error?

    public init(injectedError: Error? = nil) {
        self.injectedError = injectedError
    }

    public func write(_ data: Data, account: String) throws {
        if let injectedError { throw injectedError }
        lock.lock()
        defer { lock.unlock() }
        storage[account] = data
    }

    public func read(account: String) throws -> Data? {
        if let injectedError { throw injectedError }
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    public func delete(account: String) throws {
        if let injectedError { throw injectedError }
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }

    /// Every account currently stored. Lets a test check what a store
    /// actually wrote, independently of that store's own listing logic.
    public var allAccounts: Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(storage.keys)
    }
}
