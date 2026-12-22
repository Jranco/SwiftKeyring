import Foundation
import CryptoKit
#if canImport(CloudKit)
import CloudKit
#endif

/// The package's public entry point.
///
/// Manages a keyring of named identities, each a P-256 and an ML-KEM-768
/// key pair whose private keys live in the Secure Enclave. It encrypts and
/// decrypts with both keys together, builds the Sign in with Apple + App
/// Attest QR code, and exchanges public keys with other people in five
/// ways: CloudKit invite, QR code, attested QR code, live channel and
/// attested live channel.
///
/// The types in `Core`, `Crypto`, `Auth`, `QR` and `Sharing` are
/// implementation details behind this class.
@MainActor
public final class SwiftKeyring {
    private let keyringStore: KeyringStore
    private let peerStore: PeerKeyStore
    #if canImport(AuthenticationServices)
    private let signInCoordinator: SignInWithAppleCoordinator
    #endif
    #if canImport(DeviceCheck)
    private let appAttestProvider: AppAttestProvider
    #endif
    #if canImport(CloudKit)
    private let sharingService: KeyringCloudSharingService
    #endif

    /// - Parameters:
    ///   - service: Keychain service namespace. Defaults to the consuming
    ///     app's bundle identifier where available.
    ///   - cloudKitContainerIdentifier: pass the app's explicit CloudKit
    ///     container id if it doesn't match the one CloudKit infers from
    ///     the app's entitlements. Only used by the CloudKit sharing APIs.
    ///   - keyAccessPolicy: when the Secure Enclave keys may be used.
    ///     `.whenUnlockedWithUserPresence` prompts for Face ID / Touch ID /
    ///     passcode on every encrypt and decrypt, so other code running in
    ///     the process can't silently use the keys either.
    ///   - syncImportedPeerKeys: whether keys imported by QR or live channel
    ///     sync to the user's other devices via iCloud Keychain
    ///     (`WhenUnlocked`). Pass `false` to keep them on this device
    ///     (`WhenUnlockedThisDeviceOnly`).
    public init(
        service: String = Bundle.main.bundleIdentifier ?? "com.swiftkeyring.default",
        cloudKitContainerIdentifier: String? = nil,
        keyAccessPolicy: KeyAccessPolicy = .whenUnlocked,
        syncImportedPeerKeys: Bool = true
    ) {
        self.keyringStore = KeyringStore(service: service, keyFactory: SecureEnclaveKeyFactory(policy: keyAccessPolicy))
        self.peerStore = PeerKeyStore(service: service, synchronizable: syncImportedPeerKeys)
        #if canImport(AuthenticationServices)
        self.signInCoordinator = SignInWithAppleCoordinator()
        #endif
        #if canImport(DeviceCheck)
        self.appAttestProvider = AppAttestProvider(keychainService: service)
        #endif
        #if canImport(CloudKit)
        self.sharingService = KeyringCloudSharingService(containerIdentifier: cloudKitContainerIdentifier)
        #endif
    }

    // MARK: - Keyring management

    /// Creates a new named hybrid identity (P-256 + ML-KEM-768, both
    /// generated inside the Secure Enclave) and returns its metadata.
    @discardableResult
    public func createKey(description: String) throws -> KeyringEntryMetadata {
        try keyringStore.createEntry(description: description).metadata
    }

    /// Every key in the keyring. Never touches private key material.
    public func listKeys() throws -> [KeyringEntryMetadata] {
        try keyringStore.listEntries()
    }

    public func deleteKey(id: UUID) throws {
        try keyringStore.deleteEntry(id: id)
    }

    /// `id`'s two public keys, ready to hand out so others can encrypt to
    /// it directly (outside the built-in sharing paths). Pass `nil` for the
    /// default identity.
    public func publicKeys(for id: UUID? = nil) throws -> KeyringPublicKey {
        try resolvedEntry(id).publicKeys
    }

    /// Deletes the entire keyring — every key blob, every description.
    /// Irreversible: the Secure Enclave keys become unusable. Imported peer
    /// keys are kept; see `deletePeerKey(id:)`.
    public func resetAll() throws {
        try keyringStore.resetAll()
    }

    // MARK: - Default identity

    /// The id of the key used when callers pass `nil` — created once, on
    /// first use, so the package works with zero setup.
    @discardableResult
    public func defaultKeyID() throws -> UUID {
        try keyringStore.loadOrCreateDefaultEntry().id
    }

    private func resolvedEntry(_ id: UUID?) throws -> KeyringEntry {
        if let id {
            guard let entry = try keyringStore.loadEntry(id: id) else { throw KeyringError.identityNotFound }
            return entry
        }
        return try keyringStore.loadOrCreateDefaultEntry()
    }

    // MARK: - Encryption (P-256 + ML-KEM-768 hybrid, always)

    /// Encrypts `plaintext` so only the holder of `recipient`'s private
    /// keys can read it, from the key named by `id` (or the default key).
    /// For a peer you imported, pass `sharedEntry.publicKeys`.
    public func encrypt(_ plaintext: Data, using id: UUID? = nil, to recipient: KeyringPublicKey) throws -> KeyringEncryption.Envelope {
        try KeyringEncryption.encrypt(plaintext, from: try resolvedEntry(id), to: recipient)
    }

    /// Decrypts an envelope addressed to the key named by `id` (or the
    /// default key).
    public func decrypt(_ envelope: KeyringEncryption.Envelope, using id: UUID? = nil) throws -> Data {
        try KeyringEncryption.decrypt(envelope, as: try resolvedEntry(id))
    }

    // MARK: - Sign in with Apple QR

    #if canImport(AuthenticationServices)
    /// Runs Sign in with Apple, optionally layers on an App Attest
    /// attestation when supported, and returns a QR-ready `AuthBundle`
    /// built around the key named by `id` (or the default key).
    ///
    /// If App Attest is unsupported (Simulator, no Secure Enclave) the
    /// bundle is still produced, just without attestation — treat a bundle
    /// with no App Attest proof as an expected case, not necessarily
    /// fraudulent, and decide server-side how much trust it gets.
    public func buildSignInQRCode(using id: UUID? = nil) async throws -> KeyringPlatformImage {
        let bundle = try await buildAuthBundle(using: id)
        return try QRCodeGenerator.image(from: try bundle.qrPayloadString())
    }

    /// Same as `buildSignInQRCode(using:)` but returns the underlying
    /// `AuthBundle` (e.g. to transmit over a channel other than a QR code).
    public func buildAuthBundle(using id: UUID? = nil) async throws -> AuthBundle {
        let entry = try resolvedEntry(id)
        let signInResult = try await signInCoordinator.signIn()
        let attestation = try await attestIfSupported(challengeHash: Data(SHA256.hash(data: signInResult.identityToken)))

        return AuthBundle(
            publicKey: entry.publicKeyData,
            identityToken: signInResult.identityToken,
            rawNonce: signInResult.rawNonce,
            userIdentifier: signInResult.userIdentifier,
            appAttestKeyId: attestation?.keyId,
            appAttestObject: attestation?.object
        )
    }
    #endif

    // MARK: - Sharing: CloudKit, per contact, two-sided

    #if canImport(CloudKit)
    /// This account's CloudKit user record name. Send it to a contact so
    /// they can share their key with you (`exchangeCloudKitShareOverChannel`
    /// does this for you).
    public func cloudKitUserRecordName() async throws -> String {
        try await sharingService.currentUserRecordName()
    }

    /// Shares the **public** keys of `id` (or the default key) with one
    /// contact, in a CloudKit share only that contact can accept. Returns
    /// the share URL to send them. Calling it again overwrites the shared
    /// key. Each side shares its own key; this is only my half.
    public func shareKey(id: UUID? = nil, withContact contactRecordName: String) async throws -> URL {
        try await sharingService.share(entry: try resolvedEntry(id), withContact: contactRecordName)
    }

    /// Shares the public keys of `id` (or the default key) with a contact
    /// found by email address, phone number or user record name — for
    /// example a contact picked in the contacts picker. `contactID` is your
    /// own id for that contact and names their share; use the same id for
    /// `contactShareState(for:contactRecordName:)` and `revokeShare`.
    ///
    /// An email or phone number only matches if it's tied to the contact's
    /// Apple ID. Returns the share URL to send them.
    public func shareKey(
        id: UUID? = nil,
        withContact contactID: String,
        identifiedBy identity: CloudKitContactIdentity
    ) async throws -> URL {
        try await sharingService.share(entry: try resolvedEntry(id), withContact: contactID, identifiedBy: identity)
    }

    /// Stops sharing my key with a contact (by the id it was shared under).
    /// Their share to me is theirs and stays. Not retroactive.
    public func revokeShare(withContact contactID: String) async throws {
        try await sharingService.revokeShare(withContact: contactID)
    }

    /// Accepts a share URL a contact sent. The entry's `ownerRecordName`
    /// identifies the sharer.
    public func acceptShare(url: URL) async throws -> SharedKeyringEntry {
        try await sharingService.acceptShare(url: url)
    }

    /// Call this from the app's share-acceptance hook when the user opens
    /// an invite link. The entry's `ownerRecordName` identifies the sharer.
    public func acceptShare(metadata: CKShare.Metadata) async throws -> SharedKeyringEntry {
        try await sharingService.acceptShare(metadata: metadata)
    }

    /// Both halves of the exchange with one contact: my key → them, and
    /// their key → me. `status` summarises them for UI.
    public func contactShareState(for contactRecordName: String) async throws -> ContactShareState {
        try await sharingService.state(forContact: contactRecordName)
    }

    /// Both halves for a contact shared under your own `contactID` (see
    /// `shareKey(id:withContact:identifiedBy:)`). Pass their record name if
    /// you have it; otherwise the result's `contactRecordName` fills in once
    /// they accept my share — store it, since the incoming half can only be
    /// found by record name.
    public func contactShareState(for contactID: String, contactRecordName: String?) async throws -> ContactShareState {
        try await sharingService.state(forContact: contactID, contactRecordName: contactRecordName)
    }

    /// The key a contact shared with me through CloudKit, checked against
    /// the key received out of band (QR or live channel) for the same key
    /// id. `nil` if they haven't shared or I haven't accepted.
    ///
    /// Throws `sharedKeyPinMismatch` if the CloudKit key differs from the
    /// out-of-band one. To re-pin, repeat the in-person exchange
    /// (`exchangeKeyOverChannel` or a QR scan), which overwrites the stored
    /// key.
    public func contactKey(for contactRecordName: String) async throws -> (entry: SharedKeyringEntry, verification: ContactKeyVerification)? {
        guard let entry = try await sharingService.incomingKey(fromContact: contactRecordName) else { return nil }
        let pinned = try peerStore.listEntries().first { $0.id == entry.id }?.publicKeys
        let verification = try ContactKeyVerification.verify(fetched: entry.publicKeys, pinned: pinned)
        return (entry, verification)
    }

    /// Every key shared with this account through *any* path — accepted
    /// CloudKit shares plus QR- and channel-imported keys. Check `.source`
    /// to see which path each came through. CloudKit entries here are not
    /// pin-checked; use `contactKey(for:)` for that.
    public func sharedKeys() async throws -> [SharedKeyringEntry] {
        let cloudKitKeys = try await sharingService.fetchAcceptedSharedKeys()
        return cloudKitKeys + (try peerStore.listEntries())
    }

    /// Runs the CloudKit half of add-contact over an already-connected live
    /// channel (e.g. SecureNearbyChannel). Both devices call it at the same
    /// time. Each side:
    /// 1. sends its CloudKit user record name and receives the other's,
    /// 2. shares its own key with the other (`shareKey(id:withContact:)`)
    ///    and sends the share URL,
    /// 3. accepts the other's share URL.
    ///
    /// Run `exchangeKeyOverChannel` first on the same channel so the
    /// CloudKit key can be pinned (`contactKey(for:)`). Returns the
    /// contact's record name and the resulting state.
    @discardableResult
    public func exchangeCloudKitShareOverChannel(
        using id: UUID? = nil,
        channel: some KeyExchangeChannel
    ) async throws -> (contactRecordName: String, state: ContactShareState) {
        let myName = try await sharingService.currentUserRecordName()
        let theirHello = try ContactExchangeMessage.decode(
            try await sendAndReceive(try ContactExchangeMessage.hello(userRecordName: myName).encoded(), over: channel)
        )
        guard case .hello(let contactRecordName) = theirHello, !contactRecordName.isEmpty, contactRecordName != myName else {
            throw KeyringError.invalidContactMessage
        }

        let myURL = try await shareKey(id: id, withContact: contactRecordName)
        let theirInvite = try ContactExchangeMessage.decode(
            try await sendAndReceive(try ContactExchangeMessage.invite(shareURL: myURL).encoded(), over: channel)
        )
        guard case .invite(let theirURL) = theirInvite else { throw KeyringError.invalidContactMessage }

        _ = try await sharingService.acceptShare(url: theirURL)
        let state = try await sharingService.state(forContact: contactRecordName)
        // The URL must be a share owned by the contact who said hello, not
        // someone else's share that happens to list me.
        guard state.incoming == .accepted else { throw KeyringError.invalidContactMessage }
        return (contactRecordName, state)
    }

    /// Subscribes to changes in the private database (my shares) and the
    /// shared database (contacts' shares), so the app gets a silent push and
    /// can refresh `contactShareState(for:)`.
    public func subscribeToShareUpdates() async throws {
        try await sharingService.subscribeToShareUpdates()
    }

    public func unsubscribeFromShareUpdates() async throws {
        try await sharingService.unsubscribeFromShareUpdates()
    }
    #endif

    // MARK: - Sharing: plain QR (close proximity, no identity check)

    /// The payload `buildKeyShareQRCode(using:)` renders — both public
    /// keys of `id` (or the default key).
    public func keySharePayload(using id: UUID? = nil) throws -> PublicKeyQRPayload {
        let entry = try resolvedEntry(id)
        return PublicKeyQRPayload(
            keyId: entry.id,
            description: entry.description,
            publicKey: entry.publicKeyData,
            postQuantumPublicKey: entry.postQuantumPublicKeyData
        )
    }

    /// Renders `keySharePayload(using:)` as a QR code. ~1.8 KB, so it's a
    /// dense code — show it large on screen.
    public func buildKeyShareQRCode(using id: UUID? = nil) throws -> KeyringPlatformImage {
        try QRCodeGenerator.image(from: try keySharePayload(using: id).qrPayloadString())
    }

    /// Imports a scanned `PublicKeyQRPayload`. Validates both public keys,
    /// then stores the entry locally (synced to this account's devices via
    /// iCloud Keychain) with `source == .qrShare`.
    @discardableResult
    public func importKeyShareQRCode(_ scannedData: Data) throws -> SharedKeyringEntry {
        try importPlainPayload(try PublicKeyQRPayload.decode(from: scannedData), source: .qrShare)
    }

    // MARK: - Sharing: attested QR (Sign in with Apple + App Attest)

    #if canImport(AuthenticationServices)
    /// Builds an `AttestedKeyShareBundle` for `id` (or the default key):
    /// both public keys plus a Sign in with Apple identity token and, where
    /// supported, an App Attest attestation whose `clientDataHash` commits
    /// to the identity token and both public keys (see
    /// `AttestedKeyShareBundle.keyBindingHash`).
    public func attestedKeySharePayload(using id: UUID? = nil) async throws -> AttestedKeyShareBundle {
        let entry = try resolvedEntry(id)
        let signInResult = try await signInCoordinator.signIn()
        let bindingHash = AttestedKeyShareBundle.keyBindingHash(
            identityToken: signInResult.identityToken,
            publicKeys: entry.publicKeys
        )
        let attestation = try await attestIfSupported(challengeHash: bindingHash)

        let auth = AuthBundle(
            publicKey: entry.publicKeyData,
            identityToken: signInResult.identityToken,
            rawNonce: signInResult.rawNonce,
            userIdentifier: signInResult.userIdentifier,
            appAttestKeyId: attestation?.keyId,
            appAttestObject: attestation?.object
        )
        return AttestedKeyShareBundle(
            keyId: entry.id,
            description: entry.description,
            postQuantumPublicKey: entry.postQuantumPublicKeyData,
            auth: auth
        )
    }

    /// Renders `attestedKeySharePayload(using:)` as a QR code. With an App
    /// Attest object included this usually exceeds QR capacity and throws
    /// `qrCodeGenerationFailed` — prefer
    /// `exchangeAttestedKeyOverChannel(using:channel:)` for this payload.
    public func buildAttestedKeyShareQRCode(using id: UUID? = nil) async throws -> KeyringPlatformImage {
        let bundle = try await attestedKeySharePayload(using: id)
        return try QRCodeGenerator.image(from: try bundle.qrPayloadString())
    }
    #endif

    /// Imports a scanned `AttestedKeyShareBundle`. Validates both public
    /// keys and stores the entry (`source == .qrShareAttested`), then
    /// returns the raw `AuthBundle` for your backend to verify. This
    /// package does **not** verify the identity token or attestation; if
    /// verification fails, roll back with `deletePeerKey(id:)`.
    @discardableResult
    public func importAttestedKeyShareQRCode(_ scannedData: Data) throws -> (entry: SharedKeyringEntry, auth: AuthBundle) {
        try importAttestedPayload(try AttestedKeyShareBundle.decode(from: scannedData), source: .qrShareAttested)
    }

    // MARK: - Sharing: live channel (e.g. SecureNearbyChannel)

    /// Runs a symmetric key exchange over an already-connected two-way
    /// channel: both devices call this at the same time, each sends its own
    /// `keySharePayload(using:)` and imports the peer's
    /// (`source == .nearbyChannel`).
    @discardableResult
    public func exchangeKeyOverChannel(using id: UUID? = nil, channel: some KeyExchangeChannel) async throws -> SharedKeyringEntry {
        let outgoing = try keySharePayload(using: id).canonicalJSONData()
        let incoming = try await sendAndReceive(outgoing, over: channel)
        return try importPlainPayload(try PublicKeyQRPayload.decode(from: incoming), source: .nearbyChannel)
    }

    #if canImport(AuthenticationServices)
    /// Attested variant of `exchangeKeyOverChannel(using:channel:)`: each
    /// side sends an `AttestedKeyShareBundle` (`source ==
    /// .nearbyChannelAttested`). Returns the peer's `AuthBundle` for your
    /// backend to verify, same as `importAttestedKeyShareQRCode(_:)`.
    @discardableResult
    public func exchangeAttestedKeyOverChannel(
        using id: UUID? = nil,
        channel: some KeyExchangeChannel
    ) async throws -> (entry: SharedKeyringEntry, auth: AuthBundle) {
        let outgoing = try await attestedKeySharePayload(using: id).canonicalJSONData()
        let incoming = try await sendAndReceive(outgoing, over: channel)
        return try importAttestedPayload(try AttestedKeyShareBundle.decode(from: incoming), source: .nearbyChannelAttested)
    }
    #endif

    // MARK: - Imported peer keys

    /// Every key imported via QR or a live channel (everything except
    /// CloudKit). Needs no iCloud container.
    public func qrImportedKeys() throws -> [SharedKeyringEntry] {
        try peerStore.listEntries()
    }

    /// Removes an imported peer key — e.g. after a backend rejects an
    /// attested import.
    public func deletePeerKey(id: UUID) throws {
        try peerStore.deleteEntry(id: id)
    }

    // MARK: - Private helpers

    private func importPlainPayload(_ payload: PublicKeyQRPayload, source: SharedKeyringEntry.Source) throws -> SharedKeyringEntry {
        let entry = try Self.validatedEntry(
            id: payload.keyId,
            description: payload.description,
            p256: payload.publicKeyData,
            mlkem768: payload.postQuantumPublicKeyData,
            source: source
        )
        return try peerStore.importEntry(entry)
    }

    private func importAttestedPayload(
        _ bundle: AttestedKeyShareBundle,
        source: SharedKeyringEntry.Source
    ) throws -> (entry: SharedKeyringEntry, auth: AuthBundle) {
        let entry = try Self.validatedEntry(
            id: bundle.keyId,
            description: bundle.description,
            p256: Data(base64Encoded: bundle.auth.publicKey),
            mlkem768: bundle.postQuantumPublicKeyData,
            source: source
        )
        return (try peerStore.importEntry(entry), bundle.auth)
    }

    /// Rejects a payload unless both halves decode and parse as keys of
    /// their type — so nothing that couldn't be encrypted to ever lands in
    /// the peer store.
    nonisolated static func validatedEntry(
        id: UUID,
        description: String,
        p256: Data?,
        mlkem768: Data?,
        source: SharedKeyringEntry.Source
    ) throws -> SharedKeyringEntry {
        guard let p256, let mlkem768 else { throw KeyringError.invalidQRSharePublicKey }
        let publicKeys = KeyringPublicKey(p256: p256, mlkem768: mlkem768)
        do {
            _ = try publicKeys.parsed()
        } catch {
            throw KeyringError.invalidQRSharePublicKey
        }
        return SharedKeyringEntry(
            id: id,
            description: description,
            publicKey: p256,
            postQuantumPublicKey: mlkem768,
            source: source
        )
    }

    /// Sends and receives concurrently — both peers call the exchange at
    /// the same time, so neither may wait to receive before sending.
    private func sendAndReceive(_ outgoing: Data, over channel: some KeyExchangeChannel) async throws -> Data {
        async let sent: Void = channel.send(outgoing)
        let incoming = try await channel.receive()
        try await sent
        return incoming
    }

    private func attestIfSupported(challengeHash: Data) async throws -> (keyId: String, object: Data)? {
        #if canImport(DeviceCheck)
        if let attestation = try await appAttestProvider.attestIfSupported(challengeHash: challengeHash) {
            return (attestation.keyId, attestation.object)
        }
        #endif
        return nil
    }
}
