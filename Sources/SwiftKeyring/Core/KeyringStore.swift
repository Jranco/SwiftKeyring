import Foundation

/// Stores the user's own identities on this device.
///
/// Keeps a manifest of `KeyringEntryMetadata` plus, for each entry, two
/// Keychain items with the Secure Enclave blobs of its P-256 and ML-KEM-768
/// private keys. An entry with either blob missing is treated as corrupt.
///
/// Everything is device-only (`synchronizable: false`,
/// `WhenUnlockedThisDeviceOnly`), because Secure Enclave keys can't move
/// between devices.
public final class KeyringStore {
    /// Keychain account holding the manifest: a JSON array with one
    /// `KeyringEntryMetadata` (id, description, creation date) per key.
    private static let manifestAccount = "com.swiftkeyring.manifest"
    /// Keychain account holding the default entry's UUID as a UTF-8 string.
    private static let defaultKeyMarkerAccount = "com.swiftkeyring.defaultKeyId"
    /// Prefix for each key's P-256 blob account; the entry's UUID is appended.
    private static let keyAccountPrefix = "com.swiftkeyring.key."
    /// Prefix for each key's ML-KEM-768 blob account; the entry's UUID is appended.
    private static let postQuantumKeyAccountPrefix = "com.swiftkeyring.pqkey."
    /// Description given to the auto-created default entry.
    private static let defaultKeyDescription = "Default identity"

    /// Where every item (manifest, default marker, key blobs) is read and written.
    private let keychain: KeychainProviding
    /// Generates new key pairs and restores them from their stored blobs.
    private let keyFactory: KeyringKeyFactory

    /// Creates a keyring backed by the given Keychain and key factory.
    ///
    /// - Parameters:
    ///   - service: Keychain service namespace.
    ///   - keychain: the backing Keychain. Defaults to a device-only
    ///     `KeychainStore` — pass a `MockKeychainProvider` in tests.
    ///   - keyFactory: how private keys are generated and restored.
    ///     Defaults to the Secure Enclave.
    public init(
        service: String = Bundle.main.bundleIdentifier ?? "com.swiftkeyring.default",
        keychain: KeychainProviding? = nil,
        keyFactory: KeyringKeyFactory = SecureEnclaveKeyFactory()
    ) {
        self.keychain = keychain ?? KeychainStore(service: service, synchronizable: false)
        self.keyFactory = keyFactory
    }

    // MARK: Listing

    /// Metadata for every key in the keyring — no private key material is
    /// touched, so this is safe to call just to populate a picker or list UI.
    public func listEntries() throws -> [KeyringEntryMetadata] {
        try readManifest()
    }

    // MARK: CRUD

    /// Creates a new key pair, stores it, and adds it to the manifest.
    ///
    /// - Parameter description: free-text label shown in lists, e.g.
    ///   "Work laptop". Not required to be unique.
    /// - Returns: the new entry, including its private-key handles and `id`.
    /// - Throws: `KeyringError.secureEnclaveUnavailable` or
    ///   `.secureEnclaveKeyGenerationFailed` if the keys can't be generated,
    ///   a Keychain error if a write fails, or `.corruptStoredIdentity` if the
    ///   existing manifest can't be decoded.
    @discardableResult
    public func createEntry(description: String) throws -> KeyringEntry {
        // 1. Generate both private keys (P-256 + ML-KEM-768) inside the Secure
        //    Enclave and wrap them in a new entry with a fresh UUID.
        let entry = KeyringEntry(description: description, keys: try keyFactory.generate())

        // 2. Save the P-256 key's enclave-wrapped blob under
        //    "com.swiftkeyring.key.<uuid>". This is not the raw private key;
        //    only this device's Secure Enclave can turn it back into a key.
        try keychain.write(entry.keys.classicalPersistentRepresentation, account: keyAccount(for: entry.id))

        // 3. Save the ML-KEM-768 key's enclave-wrapped blob under
        //    "com.swiftkeyring.pqkey.<uuid>". Both blobs now exist in the
        //    Keychain, but nothing lists them yet.
        try keychain.write(entry.keys.postQuantumPersistentRepresentation, account: postQuantumKeyAccount(for: entry.id))

        // 4. Load the manifest: the list of every key's metadata (id,
        //    description, creation date) stored as one JSON item under
        //    "com.swiftkeyring.manifest". Empty if this is the first key.
        var manifest = try readManifest()

        // 5. Add the new key's metadata to that list (in memory only).
        manifest.append(entry.metadata)

        // 6. Write the whole list back, replacing the old manifest. From now
        //    on listKeys() shows the new key and loadEntry(id:) can find it.
        //    If this write fails, the two blobs from steps 2-3 stay in the
        //    Keychain without a manifest entry pointing to them.
        try writeManifest(manifest)

        // 7. Hand back the entry, including its id for later calls.
        return entry
    }

    /// Loads one entry: looks it up in the manifest, reads its two blobs,
    /// and restores the Secure Enclave key handles from them.
    ///
    /// - Parameter id: the entry's UUID.
    /// - Returns: the entry, or `nil` if the manifest has no entry with this id.
    /// - Throws: `KeyringError.corruptStoredIdentity` if the manifest lists the
    ///   id but either blob is missing or can't be restored (for example, a
    ///   blob from another device), or a Keychain read error.
    public func loadEntry(id: UUID) throws -> KeyringEntry? {
        guard let meta = try readManifest().first(where: { $0.id == id }) else {
            return nil
        }
        // Manifest and Keychain disagreeing (either blob missing) is treated
        // as corrupt rather than silently minting replacement keys, which
        // wouldn't match what peers already hold.
        guard
            let classicalBlob = try keychain.read(account: keyAccount(for: id)),
            let postQuantumBlob = try keychain.read(account: postQuantumKeyAccount(for: id))
        else {
            throw KeyringError.corruptStoredIdentity
        }
        return KeyringEntry(
            description: meta.description,
            keys: try keyFactory.restore(classical: classicalBlob, postQuantum: postQuantumBlob),
            id: meta.id,
            createdAt: meta.createdAt
        )
    }

    /// Deletes an entry's two key blobs, removes it from the manifest, and
    /// clears the default marker if this was the default entry (a new
    /// default is created on next use). Irreversible: the keys are gone.
    ///
    /// Deleting an id that doesn't exist is not an error.
    ///
    /// - Parameter id: the entry's UUID.
    /// - Throws: a Keychain error, or `KeyringError.corruptStoredIdentity` if
    ///   the manifest can't be decoded.
    public func deleteEntry(id: UUID) throws {
        try keychain.delete(account: keyAccount(for: id))
        try keychain.delete(account: postQuantumKeyAccount(for: id))
        var manifest = try readManifest()
        manifest.removeAll { $0.id == id }
        try writeManifest(manifest)

        if try readDefaultKeyID() == id {
            try keychain.delete(account: Self.defaultKeyMarkerAccount)
        }
    }

    // MARK: Default identity

    /// The entry used when no specific key is named — created once, on
    /// first use, so zero-argument call sites work with no setup.
    @discardableResult
    public func loadOrCreateDefaultEntry() throws -> KeyringEntry {
        if let id = try readDefaultKeyID(), let existing = try loadEntry(id: id) {
            return existing
        }
        let entry = try createEntry(description: Self.defaultKeyDescription)
        try keychain.write(Data(entry.id.uuidString.utf8), account: Self.defaultKeyMarkerAccount)
        return entry
    }

    // MARK: Wipe everything

    /// Deletes every key (both blobs) and the manifest itself. Irreversible:
    /// a Secure Enclave key whose blob is gone can never be used again.
    public func resetAll() throws {
        for meta in try readManifest() {
            try keychain.delete(account: keyAccount(for: meta.id))
            try keychain.delete(account: postQuantumKeyAccount(for: meta.id))
        }
        try keychain.delete(account: Self.manifestAccount)
        try keychain.delete(account: Self.defaultKeyMarkerAccount)
    }

    // MARK: Private helpers

    /// Keychain account of an entry's P-256 blob: `com.swiftkeyring.key.<uuid>`.
    private func keyAccount(for id: UUID) -> String {
        Self.keyAccountPrefix + id.uuidString
    }

    /// Keychain account of an entry's ML-KEM-768 blob: `com.swiftkeyring.pqkey.<uuid>`.
    private func postQuantumKeyAccount(for id: UUID) -> String {
        Self.postQuantumKeyAccountPrefix + id.uuidString
    }

    /// The default entry's UUID, or `nil` if no default has been created yet
    /// (or the stored marker isn't a valid UUID).
    private func readDefaultKeyID() throws -> UUID? {
        guard
            let data = try keychain.read(account: Self.defaultKeyMarkerAccount),
            let string = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        return UUID(uuidString: string)
    }

    /// Reads the manifest: metadata (id, description, creation date) for every
    /// key in the keyring. It contains no key material; the keys themselves
    /// are separate Keychain items, found through each entry's id.
    ///
    /// - Returns: all entries, or `[]` if no manifest item exists yet.
    /// - Throws: `KeyringError.corruptStoredIdentity` if the item exists but
    ///   isn't valid JSON, or a Keychain read error.
    private func readManifest() throws -> [KeyringEntryMetadata] {
        guard let data = try keychain.read(account: Self.manifestAccount) else {
            return []
        }
        guard let manifest = try? JSONDecoder().decode([KeyringEntryMetadata].self, from: data) else {
            throw KeyringError.corruptStoredIdentity
        }
        return manifest
    }

    /// Encodes the full list as JSON and replaces the stored manifest with it.
    /// Callers read, modify and write the whole list; there's no lock, so
    /// two concurrent writers can overwrite each other's changes.
    private func writeManifest(_ manifest: [KeyringEntryMetadata]) throws {
        let data = try JSONEncoder().encode(manifest)
        try keychain.write(data, account: Self.manifestAccount)
    }
}
