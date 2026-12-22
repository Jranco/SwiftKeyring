# SwiftKeyring

A Swift Package (iOS 26+ / macOS 26+) providing a keyring of named
per-purpose hybrid identities (P-256 + ML-KEM-768) whose private keys
live in the Secure Enclave, post-quantum hybrid
peer-to-peer encryption (the only encryption mode), a Sign in with Apple +
App Attest "scan my QR code" authentication flow, and **five** ways to
share an individual key's public halves with someone else: a CloudKit
share per contact (any distance; each side shares its own key, and both
see the state of both halves), a plain
QR code scanned at close range (no CloudKit round trip, no prior
contact info needed, no identity check either), an *attested* QR
code that adds a Sign in with Apple + App Attest identity proof to that
same close-range exchange, and plain or attested exchanges over a live
`KeyExchangeChannel` the app provides. Every sharing path carries both public keys,
so every peer you can encrypt to, you encrypt to post-quantum.

## Status and security limits

**Experimental, not audited.** Don't rely on it to protect real data yet.

- **Messages don't prove who sent them.** An envelope is confidential and
  tamper-evident, but `senderPublicKey` is just a field in it: anyone who
  has your public keys can send you a message under their own key. Check it
  against a key you already trust, and don't treat it as a signature.
- **No forward secrecy.** Encryption uses long-term keys on both sides, so
  someone who gains use of a recipient's private keys can read earlier
  messages.
- **Attested imports are stored before they're verified.** Your backend
  must check the identity token and attestation; until then the key is
  unverified. Call `deletePeerKey(id:)` if the check fails.
- **Keys can't be recovered.** They exist only in one device's Secure
  Enclave. Lose the device and you lose access to everything encrypted to it.
- **Revocation isn't retroactive,** and exists only for CloudKit shares.
- **CloudKit sharing is new** and hasn't been tested between two iCloud
  accounts on real devices.

Open work is tracked in [TODO.md](TODO.md).

## Install

Swift Package Manager, via Xcode (**File > Add Package Dependencies…**) or
`Package.swift`:

```swift
.package(url: "https://github.com/Jranco/SwiftKeyring.git", branch: "main")
```

Then add `SwiftKeyring` as a dependency of your app target.

## Entitlements the consuming app needs

Enable these capabilities on the **app target** (not the package) in
Xcode's Signing & Capabilities tab:

- **Sign in with Apple**
- **App Attest**
- **Keychain Sharing**
- **iCloud → CloudKit** — only needed for the CloudKit sharing APIs
  (`shareKey(id:withContact:)`, `acceptShare`, `contactShareState(for:)`,
  `contactKey(for:)`, `sharedKeys()`, …). Add a container (e.g. `iCloud.com.example.MyApp`); pass
  its identifier to `SwiftKeyring(cloudKitContainerIdentifier:)` if it
  doesn't match the one CloudKit infers automatically.

Nothing in `Auth` or CloudKit `Sharing` works in a host app until the
relevant capability is on, and the compiler won't remind you. The plain
QR key-share path (`buildKeyShareQRCode`/`importKeyShareQRCode`) needs
**none** of the above — it's local-only (imported peer keys sync via iCloud Keychain), same
as the rest of the keyring. The *attested* QR path
(`buildAttestedKeyShareQRCode`/`importAttestedKeyShareQRCode`) needs
**Sign in with Apple** and, where available, **App Attest** — same as
`buildSignInQRCode()` — since it's carrying the same identity proof,
bound to the key being shared.

## Usage

```swift
import SwiftKeyring

let keyring = SwiftKeyring()

// Multiple named keys — each has its own id and a human-readable description.
let work = try keyring.createKey(description: "Work laptop")
let lock = try keyring.createKey(description: "Front door lock")
let all = try keyring.listKeys() // [KeyringEntryMetadata] — id, description, createdAt

// Peer-to-peer encryption (P-256 + ML-KEM-768 hybrid), scoped to a
// specific key (omit `using:` for the default identity, created
// automatically on first use). `to:` takes both of the peer's public
// keys — for an imported peer, that's `sharedEntry.publicKeys`.
let envelope = try keyring.encrypt(message, using: work.id, to: peer.publicKeys)
let plaintext = try keyring.decrypt(envelope, using: work.id)

// Hand out your own public keys (both halves) out of band:
let mine: KeyringPublicKey = try keyring.publicKeys(for: work.id)

// Sign in with Apple + App Attest, rendered as a QR code for a relying
// party to scan — always uses the default identity unless you pass `using:`.
let qrImage = try await keyring.buildSignInQRCode()

// Wipe the entire keyring (irreversible — a fresh createKey()/default
// identity call afterward generates brand new keys).
try keyring.resetAll()
```

### Sharing a key: CloudKit, per contact (any distance)

Each side shares **its own** key with the other in a separate CloudKit
share, so a contact has two halves: my key → them and their key → me.
Each contact's share is named by a **contact id** (your own id, or their
CloudKit user record name), and CloudKit finds the person by their user
record name or by an email address / phone number tied to their Apple ID.
No share sheet.

The usual way to start is in person, over the same live channel used for
`exchangeKeyOverChannel` (e.g. SecureNearbyChannel). Both devices run:

```swift
// 1. Swap keys directly — this is what CloudKit keys get pinned against.
let peer = try await keyring.exchangeKeyOverChannel(using: myKeyID, channel: channel)

// 2. Swap CloudKit record names, share my key with them, accept theirs.
let (contact, state) = try await keyring.exchangeCloudKitShareOverChannel(using: myKeyID, channel: channel)
// Store `contact` (their record name) with your contact entry.
```

Or do the steps yourself over any channel:

```swift
let me = try await keyring.cloudKitUserRecordName()          // send to them
let url = try await keyring.shareKey(id: myKeyID, withContact: theirRecordName) // send to them
let theirs = try await keyring.acceptShare(url: urlTheySent)
```

**From the contacts picker** (`CNContactPickerViewController`, no Contacts
permission needed), using your own contact id:

```swift
let url = try await keyring.shareKey(
    id: myKeyID,
    withContact: member.id.uuidString,           // your id; names the share
    identifiedBy: .emailAddress(pickedEmail)     // or .phoneNumber(...)
)
// Send `url` to them (Messages, mail). Adding a participant doesn't notify anyone.

// Their record name isn't known until they accept; it shows up here — store it.
let state = try await keyring.contactShareState(for: member.id.uuidString,
                                                contactRecordName: member.recordName)
member.recordName = member.recordName ?? state.contactRecordName

// Their share to you: `acceptShare` returns the sharer's record name, which
// is how you find the matching contact.
let entry = try await keyring.acceptShare(metadata: metadata)
let sharerRecordName = entry.ownerRecordName
```

An email or phone number only matches if it belongs to the person's Apple
ID. Keys found this way stay `.unpinned` until you exchange keys in person.

**State of both halves**, fetched fresh each time:

```swift
let state = try await keyring.contactShareState(for: contact)
state.outgoing // .notShared / .invited / .accepted / .removed   (my key → them)
state.incoming // .none / .accepted                              (their key → me)
state.status   // .notStarted / .actionNeeded / .waitingForThem / .active / .removed
```

`incoming == .none` also covers "they shared, but I haven't accepted yet":
CloudKit doesn't list unaccepted shares.

**Getting their key, pinned:**

```swift
if let result = try await keyring.contactKey(for: contact) {
    // result.verification == .pinned: matches the key from the in-person exchange.
    // .unpinned: CloudKit is the only source — treat as unverified.
    let envelope = try keyring.encrypt(data, using: myKeyID, to: result.entry.publicKeys)
}
// Throws `sharedKeyPinMismatch` if CloudKit serves a different key than the
// one exchanged in person. To re-pin, repeat the in-person exchange.
```

**Updates and revocation:**

```swift
// Push when either half changes (needs remote-notification setup; then
// call contactShareState(for:) again).
try await keyring.subscribeToShareUpdates()

// Changed key? Share again; it overwrites the record for that contact.
_ = try await keyring.shareKey(id: myKeyID, withContact: contact)

// Stop sharing my key with them (their share to me stays; not retroactive).
try await keyring.revokeShare(withContact: contact)
```

### Sharing a key: QR code (close proximity, no CloudKit)

For sharing with someone standing next to you — no need to already know
their email or phone number, and no CloudKit round trip for the exchange
itself:

```swift
// On the sharer's device:
let qrImage = try keyring.buildKeyShareQRCode(using: lock.id)
// Display it — it carries both of lock's public keys (P-256 + ML-KEM-768).
// That's ~1.8 KB, a dense QR near the top of the size range: show it large
// on screen, and keep descriptions short.

// On the scanner's device, once the camera reads the QR's raw bytes:
let received = try keyring.importKeyShareQRCode(scannedData)
// Stored locally, synced to this account's own devices via iCloud
// Keychain — ready to use immediately:
let envelope = try keyring.encrypt(message, to: received.publicKeys)
```

`sharedKeys()` merges entries from all five paths — check `.source` on
a `SharedKeyringEntry` (`.cloudKit`, `.qrShare`, `.qrShareAttested`,
`.nearbyChannel`, or `.nearbyChannelAttested`) to see which one a given
key came in through. `qrImportedKeys()` returns everything except the
CloudKit path (QR and live-channel alike), and works even where CloudKit
doesn't (it needs no iCloud container at all).

### Sharing a key: QR code, attested (Sign in with Apple + App Attest)

The plain QR path above answers "is this the same key I saw a minute
ago" — it says nothing about who's holding the phone. This path adds
that: the same close-range QR exchange, but the payload also carries a
Sign in with Apple identity token (and an App Attest attestation, where
supported), bound to the key being shared — the same identity proof
`buildSignInQRCode()` produces, composed into one bundle instead of
issued separately:

```swift
// On the sharer's device:
let qrImage = try await keyring.buildAttestedKeyShareQRCode(using: lock.id)
// Display it — same contents as buildKeyShareQRCode's payload, plus a
// Sign in with Apple identity token + (where supported) an App Attest
// attestation object, all bound to lock.id's two public keys.
// Note: with an attestation object included this usually exceeds QR
// capacity and throws `qrCodeGenerationFailed` — prefer
// exchangeAttestedKeyOverChannel (below) for the attested payload.

// On the scanner's device, once the camera reads the QR's raw bytes:
let (received, auth) = try keyring.importAttestedKeyShareQRCode(scannedData)
// `received` is stored locally exactly like the plain QR path
// (source == .qrShareAttested). `auth` is the raw AuthBundle — send it
// to your backend to verify the identity token + attestation before
// treating the import as trusted; if verification fails, roll it back:
try keyring.deletePeerKey(id: received.id)
```

This package validates that both public keys (`auth.publicKey`, P-256,
and `postQuantumPublicKey`, ML-KEM-768) are well-formed and stores the
entry, but it does **not** verify the identity token or attestation
itself. When App Attest is present, its `clientDataHash` is
`AttestedKeyShareBundle.keyBindingHash(identityToken:publicKeys:)` —
SHA-256 over the identity token and both public keys — so your backend
should recompute that and check it, which proves neither key was swapped
after attestation — same division of responsibility as
`buildSignInQRCode()`/`buildAuthBundle()`: SwiftKeyring builds and parses
the bundle, your backend is the one with Apple's public keys to check it
against. Until that verification comes back, treat an attested import
the same as a plain one — the QR round-trip is Signal-safety-number
provisional either way.

### Sharing a key: live channel (in-app pairing, e.g. SecureNearbyChannel)

Both QR paths above are still *broadcast, then read later* — a code gets
shown, and anyone who sees it (a screenshot, a photo, a shoulder-surf) can
import it just as well as the intended recipient. This path is different:
it runs over an already-connected, two-way channel between exactly two
devices, so the payload has nowhere else to go. Bring your own transport
by conforming to `KeyExchangeChannel` — a thin `send`/`receive` adapter
over Multipeer Connectivity, a custom BLE/UWB session, or anything else
that already has two devices talking:

```swift
struct MyChannel: KeyExchangeChannel {
    func send(_ data: Data) async throws { /* hand off to your transport */ }
    func receive() async throws -> Data { /* wait for the next message */ }
}
```

Then **both sides call the same method at once** — there's no separate
sharer/scanner role, since the channel already connects two specific
devices:

```swift
// Plain — same trust tier as buildKeyShareQRCode, minus the broadcast risk:
let received = try await keyring.exchangeKeyOverChannel(using: lock.id, channel: myChannel)

// Attested — adds the same Sign in with Apple + App Attest proof
// exchangeAttestedKeyOverChannel's QR sibling carries, from both sides:
let (received, auth) = try await keyring.exchangeAttestedKeyOverChannel(using: lock.id, channel: myChannel)
```

Both variants store the result via the same local, iCloud-Keychain-synced
`PeerKeyStore` the QR paths use (`source == .nearbyChannel` /
`.nearbyChannelAttested`) — they show up in `sharedKeys()`/
`qrImportedKeys()` exactly like a QR import would, and the attested
variant carries the same "SwiftKeyring validates the key bytes, your
backend verifies the identity proof" split as
`importAttestedKeyShareQRCode(_:)`.

## Where the private keys live: the Secure Enclave

Every identity's two private keys are generated **inside the Secure
Enclave** and never exist in app memory:

| Half | Algorithm | CryptoKit type |
|---|---|---|
| Classical | P-256 ECDH | `SecureEnclave.P256.KeyAgreement.PrivateKey` |
| Post-quantum | ML-KEM-768 | `SecureEnclave.MLKEM768.PrivateKey` (iOS 26 / macOS 26) |

The Keychain only holds each key's `dataRepresentation`: an opaque blob
that only this device's Secure Enclave can turn back into a usable key.
Any other code in the process (a third-party SDK, an injected library)
that reads those Keychain items gets the blob, not a key; copied to any
other device, it's useless. Items are `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`,
`synchronizable: false`, and the enclave keys carry the same accessibility
in their `SecAccessControl`. With
`SwiftKeyring(keyAccessPolicy: .whenUnlockedWithUserPresence)` every
private-key operation also requires Face ID / Touch ID / passcode, so code
in the process can't even *use* the keys silently.

This follows OWASP MASVS-STORAGE / MASVS-CRYPTO guidance: keys are
hardware-backed and non-exportable, and nothing secret is stored outside
the Secure Enclave.

**Consequence: one identity per device.** Secure Enclave keys can't be
exported, synced or restored from backup. Alice's iPhone and Mac are two
identities, and a contact holds a key for each. Imported *peer* public
keys still sync between your own devices (`PeerKeyStore`), since they
aren't secret. Simulator and CI have no Secure Enclave:
`createKey` throws `secureEnclaveUnavailable` there, and the unit tests use
an internal software key implementation instead.

P-256 rather than X25519 for the classical half because the Secure Enclave
supports P-256 only.

## Post-quantum (hybrid) encryption

All encryption is hybrid, and there is no classical-only mode: every
keyring identity is a P-256 key **and** an ML-KEM-768 key, generated
together, and `encrypt`/`decrypt` always use both.

```
P-256 ECDH(sender sk, recipient pk)    ─┐
ML-KEM-768.Encapsulate(recipient pk)   ─┴─► HKDF-SHA256 ─► AES-256-GCM
                                            salt = sender pk ‖ recipient pk ‖ ML-KEM ct
                                            AAD  = sender pk
```

Recovering the plaintext requires breaking *both* primitives. P-256 ECDH
alone is breakable by Shor's algorithm on a future cryptographically
relevant quantum computer — which matters today because of "harvest now,
decrypt later" — while ML-KEM-768 (FIPS 203) resists it; keeping P-256
alongside hedges against an undiscovered flaw in the newer scheme.

Each envelope carries a 1,088-byte ML-KEM ciphertext; each shared public
key is 65 + 1,184 bytes. All five sharing paths carry both keys, and an
import that's missing or has a malformed key is rejected rather than
stored.

What's still classical (outside this package's encryption): Sign in with
Apple identity tokens and App Attest attestations are signed with Apple's
classical signature schemes, and a `KeyExchangeChannel`'s own transport
security is whatever the consuming app's channel uses.

## Documentation

Deeper architecture notes and diagrams live in `docs/`:

- [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md) — full architecture + build guide
- [`docs/QR_HANDSHAKE.md`](docs/QR_HANDSHAKE.md) — key generation + Sign-in-with-Apple QR flow
- [`docs/CLOUDKIT_SHARING.md`](docs/CLOUDKIT_SHARING.md) — sharing a key with another iCloud user
- [`docs/CAPABILITY_MAP.md`](docs/CAPABILITY_MAP.md) — how the capabilities relate
- [`docs/ENCRYPTION_FLOW.md`](docs/ENCRYPTION_FLOW.md) — the complete lifecycle: key creation, all five sharing mechanisms, hybrid encryption, through to opened plaintext

- [`docs/ARCHITECTURE_DIAGRAMS.html`](docs/ARCHITECTURE_DIAGRAMS.html) — module map, sharing flow and attested exchange (download and open in a browser)

See also [ARCHITECTURE.md](ARCHITECTURE.md) for design decisions. A small
file-encryption demo app is in
[`Examples/FileShareDemo`](Examples/FileShareDemo/README.md).

## Package layout

```
Sources/SwiftKeyring/
  Core/      KeyringError, KeychainStore (sync + accessibility fixed per store), KeychainProviding (the
             write/read/delete protocol KeychainStore conforms to), MockKeychainProvider
             (in-memory KeychainProviding for tests), KeyringPrivateKeys (SecureEnclaveKeyPair +
             SecureEnclaveKeyFactory; internal SoftwareKeyPair for tests), KeyringEntry (P-256 + ML-KEM-768
             keys) + KeyringEntryMetadata + KeyringPublicKey (both public halves),
             KeyringStore (the keyring itself), PeerKeyStore (local, synced storage for QR- and
             channel-imported peer keys)
  Crypto/    KeyringEncryption — P-256 ECDH + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM. The only mode.
  Auth/      NonceGenerator, SignInWithAppleCoordinator, AppAttestProvider, AuthBundle
  QR/        QRCodeGenerator (CoreImage CIFilter, UIImage/NSImage output)
  Sharing/   SharedKeyringEntry (id/description/publicKey/postQuantumPublicKey/source), KeyringCloudSharingService
             (per-contact, two-sided CKShare sharing), ContactShareState + ContactKeyVerification
             (state of both halves, pin check), ContactExchangeMessage (channel messages for
             exchangeCloudKitShareOverChannel), PublicKeyQRShare (proximity QR payload + encode/decode),
             AttestedKeyShare (proximity QR payload that composes AuthBundle for identity proof),
             KeyExchangeChannel (the send/receive protocol a consuming app's own transport —
             e.g. a SecureNearbyChannel-style BLE/UWB session — conforms to for a live exchange)
  SwiftKeyring.swift — main facade: createKey, listKeys, deleteKey, publicKeys(for:),
                       encrypt(_:using:to:), decrypt(_:using:),
                       buildSignInQRCode(), cloudKitUserRecordName(), shareKey(id:withContact:),
                       revokeShare(withContact:), acceptShare(url:)/acceptShare(metadata:),
                       contactShareState(for:), contactKey(for:),
                       exchangeCloudKitShareOverChannel(using:channel:),
                       subscribeToShareUpdates()/unsubscribeFromShareUpdates(),
                       keySharePayload(using:), buildKeyShareQRCode(using:), importKeyShareQRCode(_:),
                       attestedKeySharePayload(using:), buildAttestedKeyShareQRCode(using:),
                       importAttestedKeyShareQRCode(_:),
                       exchangeKeyOverChannel(using:channel:), exchangeAttestedKeyOverChannel(using:channel:),
                       deletePeerKey(id:), sharedKeys(), qrImportedKeys(), resetAll()
Tests/SwiftKeyringTests/ — pure-crypto + payload + import-validation tests, plus
             KeyringStore/PeerKeyStore CRUD tests run against MockKeychainProvider and
             KeyExchangeChannel mechanics tests run against an in-memory LoopbackChannel
             (none need a device, real Keychain, or CloudKit access)
```

## Design decisions

- **Key scheme**: every identity is P-256 + ML-KEM-768, both private
  keys generated and kept in the Secure Enclave (see "Where the private
  keys live"). The Keychain stores only enclave blobs, two items per
  entry; an entry missing either is treated as corrupt rather than
  silently regenerated (new keys wouldn't match what peers hold).
- **What syncs and what doesn't**:
  - `KeyringStore` (your own identities): **device-only**. Secure Enclave
    keys can't leave the device, so each device is its own identity.
  - `PeerKeyStore` (other people's public keys): synced via iCloud
    Keychain (`kSecAttrAccessibleWhenUnlocked`) by default, since nothing
    in it is secret. `SwiftKeyring(syncImportedPeerKeys: false)` keeps it
    on the device (`WhenUnlockedThisDeviceOnly`) for apps whose policy
    forbids synced Keychain items.
  - Keychain writes add the item and update it in place if it exists
    (no delete-then-add).
  - `KeyringCloudSharingService` uses CloudKit's `CKShare` to hand one
    key's **public halves only** to a **different Apple ID**: one zone and
    one zone-wide share per contact, with that contact as the only
    (read-only) participant, so contacts never see each other.
  - The App Attest key id is device-only too.
- **Keyring, not a single identity**: keys are addressed by `UUID` and
  carry a free-text description. A "default identity" is created
  automatically on first use so the Sign-in-with-Apple/QR flow and simple
  `encrypt`/`decrypt` calls keep working with zero setup; `using: someID`
  opts into a specific named key instead.
- **Sharing is invite-only**: `CKShare.publicPermission` is set to `.none`
  — only the named contact can accept, not anyone who gets the link.
- **Each side shares its own key**: a contact is two independent shares
  (A → B, B → A). Each owner rotates or revokes only its own half, and
  both sides can read the state of both halves (`contactShareState(for:)`).
- **Five sharing mechanisms, not one, on purpose**: `shareKey(id:withContact:)`
  (CloudKit) works at any distance but needs the contact's CloudKit user
  record name, normally swapped in person over the live channel
  (`exchangeCloudKitShareOverChannel`). `buildKeyShareQRCode(using:)` instead uses
  physical proximity as the trust signal — whoever shows you the code is
  who you're importing, Signal-safety-number-style — and needs no contact
  info and no CloudKit container at all, but no identity check either.
  `buildAttestedKeyShareQRCode(using:)` sits between the two: still a
  proximity QR exchange, but the payload composes `AuthBundle` — the same
  Sign in with Apple + App Attest identity proof `buildSignInQRCode()`
  produces — bound to the key being shared, so a backend that verifies
  the token/attestation gets an assurance the plain QR path can't offer.
  `exchangeKeyOverChannel(using:channel:)` and
  `exchangeAttestedKeyOverChannel(using:channel:)` are the plain/attested
  QR paths' live-channel counterparts — same two trust tiers, but run over
  an already-connected `KeyExchangeChannel` instead of a shown-and-scanned
  code, so the payload is never a broadcast a screenshot or photo can
  relay. All five write into the same `SharedKeyringEntry` shape and the
  same `sharedKeys()` call, tagged by `.source`, so a consuming app can
  offer any combination without duplicating its own "list of people who
  shared a key with me" UI.
- **`KeyExchangeChannel` stays deliberately transport-agnostic**: it's a
  two-method protocol (`send`/`receive` of raw `Data`), not a concrete
  BLE/UWB/Multipeer implementation — SwiftKeyring doesn't take on a
  dependency on any specific pairing stack (SecureNearbyChannel included),
  it just defines the seam a consuming app's own channel conforms to. The
  package never discovers, connects, or authenticates the channel itself;
  by the time `send`/`receive` are called, the channel is assumed to
  already be an established, addressed connection to one specific peer.
- **CloudKit state is pull-or-push**: `contactShareState(for:)` re-fetches
  my share (their `acceptanceStatus`) and my shared database (their share
  to me); `subscribeToShareUpdates()` subscribes to both databases so the
  app can react to a silent push instead of polling.
- **CloudKit keys are pinned to the in-person exchange**: `contactKey(for:)`
  compares the CloudKit key with the QR/channel key stored for the same key
  id, so authenticity doesn't rest on CloudKit. A mismatch throws; the
  re-pin rule is to repeat the in-person exchange.
- **Encryption is hybrid-only**: P-256 ECDH and ML-KEM-768
  encapsulation, both secrets combined via HKDF-SHA256 (salted with both
  parties' P-256 keys and the ML-KEM ciphertext), then AES-256-GCM with
  the sender's public key as AAD — so a re-addressed or spliced envelope
  fails closed. P-256 stays *alongside* ML-KEM rather than being replaced,
  so an attacker has to break both. There is deliberately no classical-only
  API, so nothing can accidentally produce non-PQ ciphertext.
- **iOS 26 / macOS 26 floor, raised wholesale**: CryptoKit's `MLKEM768`
  needs the 26 SDKs, and per-API `@available` gating would have meant a
  second, classical code path. Raising the baseline removes it.
- **Keychain access goes through a protocol, not a concrete type**:
  `KeyringStore` and `PeerKeyStore` both depend on
  `KeychainProviding` rather than directly on `KeychainStore`, and each
  takes one via an optional `keychain:` initializer parameter. `KeychainStore`
  itself is the real, unchanged implementation and stays the default — the
  protocol only exists so `MockKeychainProvider` can stand in for it in
  tests. See "Testing" below.

## What the consuming app / backend still need to do

- Verify the Sign in with Apple identity token server-side (Apple's
  public keys) and check `sha256(rawNonce) == token.nonce`.
- Verify the App Attest attestation object (first sign-in per device) and
  subsequent assertions against Apple's App Attest root of trust, with a
  stored counter for clone detection.
- Decide, as a product call, how much trust a bundle with **no** App
  Attest proof gets (full / reduced / step-up challenge) — this is an
  expected case (Simulator, no Secure Enclave), not necessarily
  fraudulent.
- Store each contact's CloudKit user record name with your contact
  entry (returned by `exchangeCloudKitShareOverChannel`).
- Optionally implement the share-acceptance hook
  (`application(_:userDidAcceptCloudKitShareWith:)` or the scene
  equivalent) to call `acceptShare(metadata:)`, for share URLs opened as
  links rather than passed to `acceptShare(url:)`.
- Build the actual QR scanner UI for `importKeyShareQRCode(_:)` — this
  package renders QR codes (`buildKeyShareQRCode`) but doesn't scan them;
  `AVFoundation`'s `AVCaptureMetadataOutput` (`.qr` type) is the usual way
  to get the raw bytes to feed in.

`DCAppAttestService.isSupported` is `false` in the Simulator — test that
path on a real device. `SwiftKeyring` degrades gracefully (skips
attestation) rather than failing sign-in when it's unsupported.

## Testing

```
swift test
```

The stateless pieces (`KeyringEncryption`, `AuthBundle`,
`PublicKeyQRShare`, `AttestedKeyShare`, `NonceGenerator`,
`KeyringEntryMetadata`, import validation) always run without a
device, Keychain, or CloudKit access.

`KeyringStore` and `PeerKeyStore` are tested
the same way, via `MockKeychainProvider` — an in-memory stand-in for
`KeychainStore` conforming to the same `KeychainProviding` protocol. Every
store that talks to the Keychain takes one through its `keychain:`
initializer parameter (default: a real `KeychainStore`),
so a test can swap it out instead of touching the real Keychain:

```swift
let mock = MockKeychainProvider()
let keyring = KeyringStore(service: "test", keychain: mock, keyFactory: SoftwareKeyFactory()) // internal, tests only

let entry = try keyring.createEntry(description: "Test key")
XCTAssertEqual(try keyring.listEntries().map(\.id), [entry.id])
```

`MockKeychainProvider` also accepts an `injectedError` for exercising how
callers handle a Keychain that's unavailable or misbehaving, and exposes
`allAccounts` so a test can assert on exactly what a store wrote without
going through that store's own listing logic. This is the same idea as
zalando/go-keyring's `MockInit()`/`MockInitWithError()`, expressed as
ordinary Swift dependency injection instead of a swapped global.

`KeyringCloudSharingService`'s CloudKit calls are still hand-reviewed
rather than unit-tested — they need real CloudKit access and two iCloud
accounts. The CloudKit-free parts are tested in `ContactShareStateTests`:
status derivation, pin verification, the channel messages, zone naming
and participant-status mapping.

`exchangeKeyOverChannel(using:channel:)` and
`exchangeAttestedKeyOverChannel(using:channel:)` are hand-reviewed too —
`SwiftKeyring` (the facade) has no `KeychainProviding` injection point the
way `KeyringStore`/`PeerKeyStore` do, so a full
round trip through either method touches the real Keychain. What *is*
fully unit-tested is the actual new protocol this addition introduces —
`KeyExchangeChannel` conformers exchanging bytes concurrently in both
directions — via an in-memory `LoopbackChannel` test double in
`KeyExchangeChannelTests.swift`, which also doubles as a template for
testing a real channel implementation.

## Open follow-ups

- `Examples/FileShareDemo` covers key creation, plain QR key sharing and
  encryption on one device. Nothing yet exercises `SignInWithAppleCoordinator`,
  `AppAttestProvider`, or any of the five sharing flows (`shareKey(id:withContact:)`/
  `acceptShare`/`exchangeCloudKitShareOverChannel`, `buildKeyShareQRCode`/`importKeyShareQRCode`,
  `buildAttestedKeyShareQRCode`/`importAttestedKeyShareQRCode`,
  `exchangeKeyOverChannel`, `exchangeAttestedKeyOverChannel`) on real
  devices with two different iCloud accounts.
- No bundled `KeyExchangeChannel` implementation — the package defines the
  protocol but ships no adapter over Multipeer Connectivity, a BLE/UWB
  stack, or anything else; a consuming app has to write its own. Wiring
  one up against an actual SecureNearbyChannel-style transport hasn't been
  tried against real hardware, only against the in-memory `LoopbackChannel`
  test double.
- No push-notification wiring for `subscribeToShareUpdates()` beyond the
  subscription itself — the app still has to register for remote
  notifications and handle the resulting `CKDatabaseNotification`, and
  that plumbing hasn't been built or tested here.
- No reference server-side verifier for the identity token / attestation /
  assertion — this README documents what to check but doesn't implement it.
- No CI config (e.g. GitHub Actions running `swift test` on macOS runners).
- Revocation exists only for CloudKit (`revokeShare(withContact:)`, not
  retroactive). Deleting the local key doesn't retract CloudKit shares,
  and there's no way to tell a QR-recipient "forget the key I gave you."
- No key rotation story yet either — there's no `rotateKey(id:)`, so a
  key that's already been shared (either path) can't be updated in place;
  sharing again currently means a brand-new key with a new id.
- The attested payload (identity token + App Attest object + ML-KEM key)
  usually doesn't fit in a single QR code; `buildAttestedKeyShareQRCode`
  throws when it doesn't. Use the attested live-channel exchange, or add
  multi-part QR if the attested QR path matters.
- Identity tokens and App Attest are classical signatures (Apple's
  choice), so the *identity proof* on the attested paths isn't
  post-quantum, even though the keys it binds are.
- No actual QR *scanning* UI is included — only rendering
  (`buildKeyShareQRCode`/`buildAttestedKeyShareQRCode`) and payload import
  (`importKeyShareQRCode`/`importAttestedKeyShareQRCode`) once a consuming
  app has the raw bytes from its own camera/scanner code.
- `importAttestedKeyShareQRCode` validates the bundle's shape (a
  well-formed P-256 + ML-KEM-768 key pair) but does not verify the identity
  token or attestation — that still requires a round trip to a backend
  with Apple's verification keys, same as `buildSignInQRCode()`. Until
  that comes back, an attested import carries the same provisional trust
  as a plain one; `deletePeerKey(id:)` is there to roll one back if
  verification fails.

## License

[MIT](LICENSE)
