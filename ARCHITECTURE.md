# SwiftKeyring — architecture & decisions

Swift Package (iOS 26+ / macOS 26+) providing a keyring of named hybrid
identities (P-256 + ML-KEM-768, private keys in the Secure Enclave), post-quantum hybrid peer-to-peer
encryption as the **only** encryption mode, a Sign in with Apple + App
Attest "scan my QR code" authentication flow, and **five** ways to share
an individual key's public halves with someone else: a CloudKit invite,
a plain QR code, an attested QR code, and plain/attested exchanges over a
live `KeyExchangeChannel`. Every path carries both public keys.

> **P-256 under question (2026-12-06).** The NSA's 2026-12-02 PQC advisory
> flags every elliptic curve except P-384/P-521, which commentators read as
> covering P-256 and X25519. Nothing is confirmed broken. SwiftKeyring's
> classical half is P-256 (the only curve the Secure Enclave supports), but
> every envelope is P-256 + ML-KEM-768 hybrid, so confidentiality rests on
> ML-KEM if P-256 falls. Replacement options are tracked in `TODO.md`.

Diagrams and walkthroughs:

- [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md): architecture and build guide
- [`docs/QR_HANDSHAKE.md`](docs/QR_HANDSHAKE.md): key generation and the sign-in QR flow
- [`docs/CLOUDKIT_SHARING.md`](docs/CLOUDKIT_SHARING.md): per-contact CloudKit sharing
- [`docs/CAPABILITY_MAP.md`](docs/CAPABILITY_MAP.md): what each feature touches
- [`docs/ENCRYPTION_FLOW.md`](docs/ENCRYPTION_FLOW.md): key creation through decryption

## Decisions

- **Platforms**: iOS + macOS (not watchOS/visionOS for now).
- **Key scheme**: P-256 + ML-KEM-768, generated together as one identity
  and both held in the Secure Enclave (`SecureEnclaveKeyFactory`; see
  "Secure Enclave keys" and "Post-quantum-only baseline"). Originally
  Curve25519 / X25519 alone, with raw private keys in the Keychain, which
  is why it was replaced. Private keys are **device-only and not
  exportable**; only public halves travel (CloudKit share, QR, channel).
  An optional portable software key type is open — see `TODO.md`.
- **Auth**: Sign in with Apple (identity token + raw/hashed nonce) combined
  with DCAppAttestService hardware attestation, packaged into one JSON bundle
  (`AuthBundle`) that gets rendered as a QR code for a relying party to scan.
  Always operates on a "default" keyring entry, auto-created on first use.
  `AuthBundle.publicKey` carries the entry's P-256 public key; the attested
  key-share bundle adds the ML-KEM key.
- **Key storage — two distinct iCloud mechanisms, deliberately not conflated**:
  - **Keychain** for the manifest and the Secure Enclave key blobs
    (`synchronizable: false`). Private keys do **not** follow the Apple ID
    to other devices; imported peer keys (`PeerKeyStore`) are public data
    and still sync via iCloud Keychain. The App Attest key id is always
    device-local.
  - **CloudKit `CKShare`** for handing one key's **public halves only** to a
    **different Apple ID** — one zone + zone-wide share per contact, one
    read-only participant, invite-only (`publicPermission = .none`), never
    touches the private key. Each side shares its own key separately.
- **Multiple named keys, not a single identity**: keys are addressed by
  `UUID` and carry a free-text description ("Work laptop", "Front door
  lock"), so one device can hold several purpose-specific identities
  instead of exactly one. A "default" entry is still auto-created on first
  use so the original zero-argument call sites (`buildSignInQRCode()`,
  `encrypt(_:to:)`) keep working unchanged; `using: someID` opts into a
  specific key.
- **Five sharing mechanisms, not one**: `shareKey(id:withContact:)`
  (CloudKit) shares with a contact identified by their CloudKit user record
  name — works at any distance once the two sides have swapped record
  names (normally over the BLE channel, `exchangeCloudKitShareOverChannel`). Plain QR key
  sharing (`buildKeyShareQRCode`/`importKeyShareQRCode`) instead uses physical proximity as the trust signal and
  needs no contact info or CloudKit container at all, but no identity check
  either. Attested QR key sharing (`buildAttestedKeyShareQRCode`/
  `importAttestedKeyShareQRCode`) is the same proximity exchange with a Sign in with Apple + App
  Attest identity proof composed in. `exchangeKeyOverChannel`/
  `exchangeAttestedKeyOverChannel` are the plain/attested QR
  paths' live-channel counterparts, run over a `KeyExchangeChannel`
  instead of a shown-and-scanned code. All five feed the same
  `SharedKeyringEntry` shape and the same `sharedKeys()` call, tagged by a
  `.source` field (`.cloudKit` / `.qrShare` / `.qrShareAttested` /
  `.nearbyChannel` / `.nearbyChannelAttested`).
- **CloudKit sharing is two-sided and per contact (2026-12-11)**: A → B and
  B → A are independent shares, each owned by its sharer. Both sides see
  the state of both halves via `contactShareState(for:)`
  (`ContactShareState`: outgoing `notShared`/`invited`/`accepted`/`removed`,
  incoming `none`/`accepted`, summarised as `notStarted`/`actionNeeded`/
  `waitingForThem`/`active`/`removed`). `contactKey(for:)` pins the
  CloudKit key against the out-of-band (QR/channel) key for the same key id.
  `subscribeToShareUpdates()` subscribes to both the private and the shared
  database.

## Package layout

```
Sources/SwiftKeyring/
  Core/      KeyringError, KeychainStore (iCloud-sync-aware wrapper), KeychainProviding (protocol
             KeychainStore conforms to — Set/Get/Delete-shaped seam so a mock can stand in for it),
             MockKeychainProvider (in-memory KeychainProviding for tests),
             KeyringPrivateKeys (SecureEnclaveKeyPair + SecureEnclaveKeyFactory +
             KeyAccessPolicy; internal SoftwareKeyPair for tests),
             KeyringEntry (P-256 + ML-KEM-768 Secure Enclave keys) + KeyringEntryMetadata +
             KeyringPublicKey (both public halves), KeyringStore (the keyring: CRUD +
             default-entry logic, two device-only Keychain items per entry),
             PeerKeyStore (local, synced storage for QR- and channel-imported peer keys)
  Crypto/    KeyringEncryption — P-256 ECDH + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM (only mode)
  Auth/      NonceGenerator, SignInWithAppleCoordinator (async wrapper), AppAttestProvider (async wrapper
             around DCAppAttestService), AuthBundle (canonical JSON payload -> QR string)
  QR/        QRCodeGenerator (CoreImage CIFilter, UIImage/NSImage output)
  Sharing/   SharedKeyringEntry (id/description/publicKey/postQuantumPublicKey/source),
             KeyringCloudSharingService (per-contact CKShare sharing: currentUserRecordName(),
             share(entry:withContact:), revokeShare(withContact:), acceptShare(url:)/
             acceptShare(metadata:), incomingKey(fromContact:), fetchAcceptedSharedKeys(),
             state(forContact:), subscribeToShareUpdates()/unsubscribeFromShareUpdates()),
             ContactShareState + ContactKeyVerification (CloudKit-free state + pin check),
             ContactExchangeMessage (hello/invite messages for the channel flow), PublicKeyQRShare
             (proximity QR payload + encode/decode), AttestedKeyShare (proximity payload that
             composes AuthBundle + keyBindingHash), KeyExchangeChannel (transport-agnostic
             send/receive protocol for a live two-way key exchange)
  SwiftKeyring.swift — main facade: createKey/listKeys/deleteKey, publicKeys(for:),
             encrypt(_:using:to:)/decrypt(_:using:), buildSignInQRCode()/buildAuthBundle(),
             cloudKitUserRecordName(), shareKey(id:withContact:), revokeShare(withContact:),
             acceptShare(url:)/acceptShare(metadata:), contactShareState(for:),
             contactKey(for:), exchangeCloudKitShareOverChannel(using:channel:),
             subscribeToShareUpdates()/unsubscribeFromShareUpdates(),
             keySharePayload(using:)/buildKeyShareQRCode(using:)/importKeyShareQRCode(_:),
             attestedKeySharePayload(using:)/buildAttestedKeyShareQRCode(using:)/
             importAttestedKeyShareQRCode(_:),
             exchangeKeyOverChannel(using:channel:)/exchangeAttestedKeyOverChannel(using:channel:),
             deletePeerKey(id:), sharedKeys()/qrImportedKeys(), resetAll()
Tests/SwiftKeyringTests/ — pure-crypto + payload + import-validation tests, plus
             KeyringStore/PeerKeyStore CRUD tests against MockKeychainProvider, plus
             KeyExchangeChannelTests against an in-memory LoopbackChannel, plus
             ContactShareStateTests (contact state, pinning, channel messages, zone naming)
             (no device/real Keychain/CloudKit account needed)
README.md — install, entitlements needed, usage, verifier checklist
ARCHITECTURE.md — this file
```

## Secure Enclave keys (2026-10-21)

Decision: private keys must be hardware-backed and must not be
readable by other code in the process, per OWASP MASVS. Raw private-key
bytes in Keychain items (the previous design) could be read by any code
running in the app, including third-party SDKs.

- **Both halves in the Secure Enclave**: `SecureEnclave.P256.KeyAgreement`
  for the classical half (the enclave has no X25519) and
  `SecureEnclave.MLKEM768` (iOS 26 / macOS 26) for the post-quantum half.
  ECDH and ML-KEM decapsulation run inside the enclave.
- **What the Keychain holds**: only each key's `dataRepresentation`, an
  enclave-wrapped blob usable only by this device's enclave. Accounts are
  unchanged (`key.<uuid>`, `pqkey.<uuid>`). `KeychainStore` gained an
  `accessibility` parameter, defaulting to
  `WhenUnlockedThisDeviceOnly` for non-synced items and `WhenUnlocked` for
  synced ones (previously `AfterFirstUnlock` for everything).
- **Access control**: enclave keys are created with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (+ `.privateKeyUsage` for
  P-256). `KeyAccessPolicy.whenUnlockedWithUserPresence` adds
  `.userPresence`, prompting on every encrypt and decrypt.
- **Abstraction**: `KeyringEntry` now holds `keys: KeyringPrivateKeys`, a
  protocol exposing only public keys, ECDH, decapsulation and the
  persistent representation. `KeyringStore` takes a `KeyringKeyFactory`
  (default `SecureEnclaveKeyFactory`). `SoftwareKeyPair`/
  `SoftwareKeyFactory` are **internal**, for unit tests on machines
  without an enclave; `SecureEnclaveKeyTests` exercises the real path and
  skips where `SecureEnclave.isAvailable` is false.
- **Wire format**: classical public keys are P-256 X9.63 (65 bytes).
  `KeyringPublicKey.x25519` became `.p256`. HKDF info is now
  `SwiftKeyring.v3.p256-mlkem768.aes256gcm`; v2 envelopes don't decrypt.
- **Consequence: no keyring sync**. `KeyringStore` is device-only, so each
  device is a separate identity and contacts need a key per device. A
  synced signing identity that vouches for device keys is the natural
  follow-up (it also unlocks rotation for QR/channel peers).
- **Residual risk**: code running in the process can still ask the enclave
  to *use* the keys while the device is unlocked, unless
  `.whenUnlockedWithUserPresence` is on. It can never extract them.

## Post-quantum-only baseline (2026-10-21)

Decision: raise the deployment target to iOS 26 / macOS 26 and
make post-quantum hybrid encryption the only mode. Remove the
classical-only path entirely; keep the hand-rolled classical + ML-KEM-768
combiner rather than switching to `XWingMLKEM768X25519`. (The classical
half was X25519 at this point; the same day it became Secure Enclave
P-256, see "Secure Enclave keys" above. The bullets below are updated to
the current P-256 state.)

- **Package.swift**: `swift-tools-version:6.2` (needed for the `.v26`
  platform constants), `.iOS(.v26)` / `.macOS(.v26)`, and
  `swiftLanguageModes: [.v5]` so the tools bump doesn't also turn on Swift
  6 strict concurrency. All `@available(iOS 26.0, macOS 26.0, *)` gates
  are gone.
- **One identity, two halves**: `KeyringEntry` now holds
  a P-256 key-agreement key *and* an ML-KEM-768 key (today: `keys:
  KeyringPrivateKeys`, both halves in the Secure Enclave), both
  generated in its (now throwing) initializer. `KeyringStore.createEntry`
  writes both (`com.swiftkeyring.key.<uuid>` and
  `com.swiftkeyring.pqkey.<uuid>`, the latter as
  enclave-wrapped blobs); `loadEntry` throws
  `corruptStoredIdentity` if either is missing rather than lazily minting
  an ML-KEM key, because a freshly generated one wouldn't match what peers
  already hold and two synced devices could generate different ones.
  `deleteEntry`/`resetAll` remove both. `PostQuantumKeyStore` is deleted.
  `KeyringStore` also gained the `store: KeychainProviding?` injection its
  tests already assumed.
- **`KeyringPublicKey`**: new value type carrying both public halves;
  it's what `encrypt(_:using:to:)` takes, what `publicKeys(for:)` returns,
  and what `SharedKeyringEntry.publicKeys` exposes.
- **`KeyringEncryption` is the hybrid scheme** (and
  `HybridKeyringEncryption` is deleted). Envelope gains
  `mlkem768Encapsulated`. Changes vs. the earlier hybrid combiner: the
  HKDF salt now also includes the **recipient's** P-256 public key
  (sender pk ‖ recipient pk ‖ ML-KEM ct), binding the derived key to both
  parties, and the HKDF info label is
  `SwiftKeyring.v3.p256-mlkem768.aes256gcm` (was v2.x25519 before the
  Secure Enclave change). Older envelopes don't
  decrypt — nothing has shipped, so there's no compatibility path.
- **Every sharing path carries the ML-KEM key, and it's required**:
  `SharedKeyringEntry.postQuantumPublicKey`, `PublicKeyQRPayload` and
  `AttestedKeyShareBundle` (`postQuantumPublicKey` no longer optional),
  and a new `postQuantumPublicKey` field on the CloudKit record. Every
  import (QR, attested QR, both channel variants) goes through
  `SwiftKeyring.validatedEntry`, which rejects a payload unless both keys
  parse. Peer-store manifests written by older builds won't decode
  (`corruptStoredPeerKey`) — clear them during development.
- **Attested paths bind both keys**: when App Attest is available, its
  `clientDataHash` is `AttestedKeyShareBundle.keyBindingHash` =
  SHA-256(identityToken ‖ P-256 pk ‖ ML-KEM pk). A verifier recomputes it,
  so neither key can be swapped after attestation. (`buildAuthBundle`, the
  sign-in-only flow, still uses SHA-256(identityToken) as before.)
- **Facade**: adds `publicKeys(for:)`, `keySharePayload(using:)` and
  `attestedKeySharePayload(using:)`; `sharedKeys()` merges CloudKit and
  locally imported keys.
- **Size costs**: ML-KEM-768 public key 1,184 bytes, ciphertext 1,088
  bytes per envelope. The plain QR payload is ~1.8 KB (fits, about QR
  version 36 at level M; a test pins it under v40-M's 2,331 bytes). The
  attested payload with an App Attest object usually doesn't fit a single
  QR — `buildAttestedKeyShareQRCode` throws `qrCodeGenerationFailed` then;
  the channel variant has no such limit.
- **Still classical, outside the package's control**: Sign in with Apple
  identity tokens, App Attest attestations, and whatever a consuming app's
  `KeyExchangeChannel` uses for its own transport. Classical P-256 here is
  static-static, so there's no forward secrecy on either half: a leaked
  recipient private key pair decrypts everything sent to it.

## Things the consuming app / backend still need to do

- Server-side verification of the SIWA identity token (Apple's public keys)
  and `sha256(rawNonce) == token.nonce`.
- Server-side verification of the App Attest attestation object (first
  sign-in per device) and subsequent assertions, against Apple's App Attest
  root of trust and a stored counter (clone detection).
- Enable the **Sign in with Apple**, **App Attest**, and **Keychain
  Sharing** capabilities, plus **iCloud → CloudKit** (with a container) if
  using any CloudKit sharing API. The plain QR key-share path
  needs none of these; the attested QR path needs Sign in with Apple
  (+ App Attest where supported), same as `buildSignInQRCode()`.
- Get each contact's CloudKit user record name to the other side: run
  `exchangeCloudKitShareOverChannel` over the BLE channel, or move the
  record names and share URLs over another channel and call
  `shareKey(id:withContact:)` / `acceptShare(url:)` directly. Optionally
  implement the share-acceptance hook
  (`application(_:userDidAcceptCloudKitShareWith:)` or the scene
  equivalent) to call `acceptShare(metadata:)` if a share URL is opened as
  a link.
- `DCAppAttestService.isSupported` is `false` in Simulator — real device
  needed to test that path; `SwiftKeyring` degrades gracefully (skips
  attestation) rather than failing sign-in when unsupported.
- Decide, as a product call, how much trust a bundle with no App Attest
  proof gets (full / reduced / step-up challenge) — this case is expected,
  not necessarily fraudulent.
- Build the actual QR scanner UI for `importKeyShareQRCode(_:)` and
  `importAttestedKeyShareQRCode(_:)` — this package only renders QR codes
  and imports already-scanned bytes; `AVFoundation`'s
  `AVCaptureMetadataOutput` (`.qr` type) is the usual way to get those
  bytes.
- Server-side verification of the SIWA identity token/App Attest
  attestation now matters for two QR flows, not one — `buildSignInQRCode()`
  and `buildAttestedKeyShareQRCode(using:)` both produce an `AuthBundle`,
  so the same verification code covers both (and, since
  `exchangeAttestedKeyOverChannel` reuses the same `AttestedKeyShareBundle`,
  a third — verification code doesn't need to change per-transport).
- Implement a `KeyExchangeChannel` conformer over whatever pairing/
  proximity transport the app actually has (Multipeer Connectivity, a
  custom BLE/UWB stack, SecureNearbyChannel) — this package defines the
  protocol and the exchange logic on top of it, but ships no concrete
  channel of its own.
- Register for remote notifications and handle the `CKDatabaseNotification`s
  `subscribeToShareUpdates()`'s two subscriptions produce, then re-check
  `contactShareState(for:)` when one arrives — the pushes carry no payload,
  just a "something changed" signal.

## Platform notes

- Confirmed via Apple's current docs that `DCAppAttestService` availability
  is iOS 14.0+ / macOS 11.0+ / macCatalyst 14.0+; annotations in the package reflect this.
- SwiftData's built-in CloudKit sync does not support cross-account sharing
  or public databases — it's private, single-account sync only. That's why
  `KeyringCloudSharingService` is a hand-rolled CloudKit stack rather than
  something layered on SwiftData; the same hybrid pattern (SwiftData for
  private sync, manual CloudKit + custom zone + `CKShare` for anything
  shared) is the typical way to bridge the two if this data model ever
  moves to SwiftData.

## Open follow-ups (not yet built)

- **Sender authentication (from external review, 2026-12-05)**: the
  envelope proves nothing about who sent it — `senderPublicKey` is
  unauthenticated. Needs a signature (e.g. Secure Enclave P-256) and/or
  peer vouching before an app can treat a message as from a known person.
- **Attested imports are stored before verification**: add a
  pending/untrusted state, or verify before saving.
- **Recovery / rotation / stale peer keys**: keys are device-only, so a
  lost device loses its data; no `rotateKey`, no integration guidance yet.

- `Examples/FileShareDemo` covers plain QR sharing and encryption on one
  device. Nothing yet exercises `SignInWithAppleCoordinator`,
  `AppAttestProvider`, or any of the five sharing flows (`shareKey(id:withContact:)`/
  `acceptShare`/`exchangeCloudKitShareOverChannel`, `buildKeyShareQRCode`/`importKeyShareQRCode`,
  `buildAttestedKeyShareQRCode`/`importAttestedKeyShareQRCode`,
  `exchangeKeyOverChannel`, `exchangeAttestedKeyOverChannel`) on real
  devices with two different iCloud accounts.
- No reference server-side verifier for the identity token / attestation /
  assertion — README documents what one needs to check but doesn't implement it.
- No CI config (e.g. GitHub Actions running `swift test` on macOS runners).
- Revocation exists only for CloudKit: `revokeShare(withContact:)` deletes
  that contact's zone (not retroactive). Deleting the local key still
  doesn't retract CloudKit shares, and there's no way to tell a QR- or
  channel-recipient (plain or attested) "forget the key I gave you."
  `deletePeerKey(id:)` removes the *recipient's* copy of an imported peer
  key, which is adjacent but not the same as revocation by the sharer.
- No bundled `KeyExchangeChannel` implementation yet. The package defines the seam
  (`send`/`receive` of `Data`) and the exchange logic on top of it
  (`exchangeKeyOverChannel`/`exchangeAttestedKeyOverChannel`), but ships
  no adapter over Multipeer Connectivity, a BLE/UWB stack, or
  SecureNearbyChannel specifically — untested against real hardware, only
  against the in-memory `LoopbackChannel` test double.
- `subscribeToShareUpdates()`'s app-side half is unbuilt. The subscriptions only produce silent
  `CKDatabaseNotification`s; remote-notification registration and a
  handler that calls `contactShareState(for:)` when one arrives are both
  still the consuming app's responsibility, not implemented or tested
  here. Whether the private-database subscription fires when a participant
  accepts is unverified on device.
- No key rotation story either — no `rotateKey(id:)`; a key that's already
  been shared (via any path) can't be updated in place.
- Attested payload doesn't fit a single QR once App Attest is included —
  needs multi-part QR or the channel path (see "Post-quantum-only
  baseline").
- `importAttestedKeyShareQRCode` doesn't itself verify the identity
  token/attestation — it stores the peer key optimistically and hands
  back the raw `AuthBundle` for the caller's backend to check.

## Two-sided per-contact CloudKit sharing (2026-12-11)

**Why:** the old model (one `CKShare` per key in `SwiftKeyringSharedZone`,
recipient picked in the system share sheet) had one owner per relationship
and put every recipient of a key on the same share, where participants can
see each other. Now each party shares **its own** key separately, so both
sides can see where the exchange stands.

**Layout, per contact, in the sharer's private database:**

- zone `SwiftKeyringContact_<first 32 hex of SHA-256(contact record name)>`
  (hashed: always a valid zone name, record name not spelled out),
- record `publicKey`, type `SharedKeyringKey`, fields unchanged
  (`keyId`, `keyDescription`, `publicKey`, `postQuantumPublicKey`),
- a **zone-wide** `CKShare` (`CKShare(recordZoneID:)`),
  `publicPermission = .none`, one read-only participant added by
  `CKContainer.shareParticipant(forUserRecordID:)`.

**Identity:** contacts are addressed by their CloudKit user record name
(`cloudKitUserRecordName()`), which is container-scoped and reveals no
email or phone number. No share sheet, no email/phone lookup.

**API (facade):**

| Call | What it does |
|---|---|
| `cloudKitUserRecordName()` | my record name, to send to a contact |
| `shareKey(id:withContact:) -> URL` | my half: create/overwrite the contact's zone, record and share; returns the share URL to send them. Idempotent; calling again after a key change overwrites the record |
| `acceptShare(url:)` / `acceptShare(metadata:)` | their half: accept their share, read their key from my shared DB |
| `contactShareState(for:)` | `ContactShareState` for both halves, fetched fresh |
| `contactKey(for:)` | their key + `ContactKeyVerification` (`.pinned` / `.unpinned`); throws `sharedKeyPinMismatch` |
| `revokeShare(withContact:)` | delete my zone for them (record + share). Their share to me stays |
| `exchangeCloudKitShareOverChannel(using:channel:)` | add-contact over BLE: swap record names (`hello`), share, swap URLs (`invite`), accept; checks the accepted share is owned by the contact who said hello |
| `subscribeToShareUpdates()` | `CKDatabaseSubscription` on the private **and** shared DB |

**State:** outgoing comes from the contact's `acceptanceStatus` on my share
(`.pending`/`.unknown` → `invited`, `.accepted` → `accepted`, `.removed` or
not listed → `removed`, no share → `notShared`). Incoming is `accepted` if
my shared DB has a `SwiftKeyringContact_*` zone whose `ownerName` is the
contact, else `none`. "They shared but I haven't accepted" also reads as
`none`: CloudKit doesn't list unaccepted shares and the package doesn't
track invite URLs. In the channel flow the URL is accepted immediately, so
that state is transient.

**Pinning / re-pin rule:** `contactKey(for:)` compares the CloudKit key with
the `PeerKeyStore` entry for the same key id (from a QR scan or
`exchangeKeyOverChannel`). Match → `.pinned`; no entry → `.unpinned`;
different → `sharedKeyPinMismatch`. To re-pin after a key change, the user
repeats the in-person exchange, which overwrites the stored key. Signed
rotation statements are not built. `sharedKeys()` and
`fetchAcceptedSharedKeys()` return CloudKit keys without the pin check.

**Rotation / revocation:** per owner. Changing the shared key = calling
`shareKey(id:withContact:)` again for each contact (N writes). Revocation
= `revokeShare(withContact:)`, not retroactive.

**Breaking changes:** `shareKey(id:) -> CKShare` and
`shareParticipants(of:)` were removed (use `shareKey(id:withContact:)` and
`contactShareState(for:)`); `KeyringCloudSharingService.participants(of:)`
was removed. Shares in the old `SwiftKeyringSharedZone` are no longer read
by `fetchAcceptedSharedKeys()`.

**Tests:** `ContactShareStateTests` covers status derivation, pinning, the
channel messages, zone naming and participant-status mapping. The CloudKit
calls themselves are untested (need two iCloud accounts on devices).

**Not yet tried on devices.** Newer CloudKit
async APIs used: `userRecordID()`, `shareParticipant(forUserRecordID:)`,
`shareMetadata(for:)`, `modifyRecords(saving:deleting:savePolicy:atomically:)`.

## Contacts-picker sharing + Keychain policy fixes (2026-12-11, later)

Added for apps that pick people from the contacts picker.

- **Contact id vs. identity:** zones are now named by a caller-chosen
  **contact id** (SHA-256 hashed). `CloudKitContactIdentity`
  (`.userRecordName` / `.emailAddress` / `.phoneNumber`) says how CloudKit
  finds the person. New `shareKey(id:withContact:identifiedBy:)`; the old
  `shareKey(id:withContact:)` = contact id and identity both the record name.
- **Participant:** the per-contact share's only non-owner participant
  (no longer matched by record name, since an email/phone participant has
  no record ID until it accepts).
- **Record names:** `ContactShareState.contactRecordName` (passed in, or
  read from the participant after acceptance) and
  `SharedKeyringEntry.ownerRecordName` (set by `acceptShare`, from the
  share's owner identity; optional, so older stored entries still decode).
  New `contactShareState(for:contactRecordName:)`; incoming half needs a
  record name.
- **`syncImportedPeerKeys`** (facade init) / `PeerKeyStore(synchronizable:)`:
  `false` keeps imported peer keys device-only (`WhenUnlockedThisDeviceOnly`).
  Default stays `true`.
- **`KeychainStore.write`** now does `SecItemAdd`, then `SecItemUpdate` on
  `errSecDuplicateItem`, instead of delete-then-add.
- Additional CloudKit APIs used:
  `shareParticipant(forEmailAddress:)`, `shareParticipant(forPhoneNumber:)`.

