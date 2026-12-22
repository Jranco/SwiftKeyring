import Foundation

/// Stores other people's public keys that were imported by QR code or over
/// a live channel. Keys received through CloudKit are fetched from CloudKit
/// instead (`KeyringCloudSharingService.fetchAcceptedSharedKeys()`).
///
/// By default synced through iCloud Keychain (`WhenUnlocked`), so a contact
/// imported on one of the user's devices is available on the others. Pass
/// `synchronizable: false` to keep it on this device
/// (`WhenUnlockedThisDeviceOnly`). It holds public keys only.
public final class PeerKeyStore {
    private static let manifestAccount = "com.swiftkeyring.peerkeys"

    private let keychain: KeychainProviding

    /// - Parameters:
    ///   - service: Keychain service name.
    ///   - synchronizable: whether the default Keychain store syncs via
    ///     iCloud Keychain. Ignored when `keychain` is passed.
    ///   - keychain: the backing Keychain. Defaults to a `KeychainStore`; pass
    ///     a `MockKeychainProvider` in tests.
    public init(
        service: String = Bundle.main.bundleIdentifier ?? "com.swiftkeyring.default",
        synchronizable: Bool = true,
        keychain: KeychainProviding? = nil
    ) {
        self.keychain = keychain ?? KeychainStore(service: service, synchronizable: synchronizable)
    }

    /// Every peer key imported via QR so far.
    public func listEntries() throws -> [SharedKeyringEntry] {
        try readManifest()
    }

    /// Stores `entry`, replacing any existing entry with the same id, for
    /// example when someone shares a rotated key again.
    @discardableResult
    public func importEntry(_ entry: SharedKeyringEntry) throws -> SharedKeyringEntry {
        var manifest = try readManifest()
        manifest.removeAll { $0.id == entry.id }
        manifest.append(entry)
        try writeManifest(manifest)
        return entry
    }

    public func deleteEntry(id: UUID) throws {
        var manifest = try readManifest()
        manifest.removeAll { $0.id == id }
        try writeManifest(manifest)
    }

    // MARK: Private helpers

    private func readManifest() throws -> [SharedKeyringEntry] {
        guard let data = try keychain.read(account: Self.manifestAccount) else {
            return []
        }
        guard let manifest = try? JSONDecoder().decode([SharedKeyringEntry].self, from: data) else {
            throw KeyringError.corruptStoredPeerKey
        }
        return manifest
    }

    private func writeManifest(_ manifest: [SharedKeyringEntry]) throws {
        let data = try JSONEncoder().encode(manifest)
        try keychain.write(data, account: Self.manifestAccount)
    }
}
