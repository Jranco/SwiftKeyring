# SwiftKeyring Blueprint

Architecture and build guide.

- iOS 26+ / macOS 26+ (`swift-tools-version:6.2`, Swift 5 language mode)
- Every identity is P-256 + ML-KEM-768, with both private keys in the Secure Enclave
- Post-quantum hybrid encryption is the only mode

## Contents

- [00 · Overview](#00--overview)
- [01 · Architecture](#01--architecture)
- [02 · Data flows](#02--data-flows)
- [03 · Package layout](#03--package-layout)
- [04 · Build sequence](#04--build-sequence)
- [05 · App & backend wiring](#05--app--backend-wiring)
- [06 · Verified & open](#06--verified--open)

## 00 · Overview

SwiftKeyring gives an app a **keyring**: any number of named identities,
each addressed by `UUID` with a free-text description ("Work laptop",
"Front door lock"). Each identity is a P-256 key pair plus an ML-KEM-768
key pair, generated inside the Secure Enclave and impossible to export.
With a key you can:

- encrypt a message so only one other keyholder can read it (always post-quantum hybrid)
- prove who you are to a relying party without a password (Sign in with Apple + App Attest, as a QR code)
- hand your public keys to someone else, five different ways

A default entry is created on first use, so calls without `using:` work
with zero setup; `using: someID` targets a specific key.

The package draws a line between what happens on the device and what a
backend has to check. Everything in `Sources/SwiftKeyring` generates keys,
does the cryptography and assembles proofs. Verifying those proofs
against Apple's servers is out of scope by design; section 05 is the
checklist for the server side.

## 01 · Architecture

Five modules behind one facade (`SwiftKeyring.swift`).

![Module architecture](diagrams/blueprint-architecture-modules.svg)

| Module | Owns | Why it's separate |
|---|---|---|
| **Core** | Keyring lifecycle (`KeyringStore`): create, load, delete, list, reset, default entry. `KeyringPrivateKeys` / `SecureEnclaveKeyFactory` generate and restore the Secure Enclave key pairs. `KeychainStore` (behind the `KeychainProviding` protocol) is the only code that touches the Security APIs. `PeerKeyStore` holds imported peer public keys. | Other modules work with an in-memory `KeyringEntry` whose private keys expose only operations (ECDH, decapsulate), never bytes. |
| **Crypto** | `KeyringEncryption`: P-256 ECDH + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM. Stateless. | Pure functions, easy to test without a device. |
| **Auth** | `SignInWithAppleCoordinator`, `AppAttestProvider`, `NonceGenerator`, `AuthBundle`. | SIWA and App Attest fail independently; each has its own coordinator. |
| **QR** | Renders a `String` payload to an image. | Payload-agnostic, reusable. |
| **Sharing** | `KeyringCloudSharingService` (CloudKit), `PublicKeyQRShare`, `AttestedKeyShare`, `KeyExchangeChannel`, `SharedKeyringEntry`. | Giving a key to another person is a different trust boundary from managing your own keys. |

## 02 · Data flows

### Encrypting a message

![Encryption pipeline](diagrams/blueprint-encrypt-pipeline.svg)

```
P-256 ECDH(sender sk, recipient pk)    ─┐   (inside the Secure Enclave)
ML-KEM-768.Encapsulate(recipient pk)   ─┴─► HKDF-SHA256 ─► AES-256-GCM
                                            salt = sender pk ‖ recipient pk ‖ ML-KEM ct
                                            info = "SwiftKeyring.v3.p256-mlkem768.aes256gcm"
                                            AAD  = sender pk
```

`decrypt` reverses it. The recipient's enclave reproduces the ECDH secret
and decapsulates the ML-KEM ciphertext, HKDF derives the same key, and the
AAD check fails closed if the envelope was re-addressed or tampered with.
Breaking an envelope requires breaking both P-256 and ML-KEM-768.

### Signing in: building the QR code

![Sign-in flow](diagrams/blueprint-signin-flow.svg)

The flow uses the default entry unless a `UUID` is passed. It gathers a
SIWA identity token and, where `DCAppAttestService.isSupported`, an App
Attest attestation over `SHA-256(identityToken)`, then binds them with the
entry's P-256 public key in one `AuthBundle`. If App Attest is
unsupported, the bundle carries a SIWA-only proof. Without a Secure
Enclave (Simulator, CI) there's no key at all: `createKey` throws
`secureEnclaveUnavailable`.

## 03 · Package layout

```
Sources/SwiftKeyring/
  Core/      KeyringError, KeychainProviding, KeychainStore (sync + accessibility fixed per store),
             MockKeychainProvider (tests), KeyringPrivateKeys (SecureEnclaveKeyPair,
             SecureEnclaveKeyFactory, KeyAccessPolicy; internal SoftwareKeyPair for tests),
             KeyringEntry + KeyringEntryMetadata + KeyringPublicKey, KeyringStore (device-only),
             PeerKeyStore (imported peer public keys, synced)
  Crypto/    KeyringEncryption: P-256 ECDH + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM (the only mode)
  Auth/      NonceGenerator, SignInWithAppleCoordinator, AppAttestProvider, AuthBundle
  QR/        QRCodeGenerator
  Sharing/   SharedKeyringEntry, KeyringCloudSharingService, PublicKeyQRShare, AttestedKeyShare,
             KeyExchangeChannel
  SwiftKeyring.swift: the public facade

Tests/SwiftKeyringTests/   crypto, payload and import-validation tests; KeyringStore/PeerKeyStore
                           against MockKeychainProvider; SecureEnclaveKeyTests (skipped without an enclave)
README.md                 install, entitlements, usage, verifier checklist
ARCHITECTURE.md           design decisions and notes
docs/                     this file and its companions, plus docs/diagrams/*.svg
```

## 04 · Build sequence

The dependency order the package follows.

### 01 · Scaffold

```swift
// swift-tools-version:6.2
let package = Package(
    name: "SwiftKeyring",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [.library(name: "SwiftKeyring", targets: ["SwiftKeyring"])],
    targets: [
        .target(name: "SwiftKeyring"),
        .testTarget(name: "SwiftKeyringTests", dependencies: ["SwiftKeyring"]),
    ],
    swiftLanguageModes: [.v5]
)
```

The 26 SDKs are required for `MLKEM768` and `SecureEnclave.MLKEM768`.
There's no older-OS fallback, because there's no classical-only mode.

### 02 · Core: keys and storage

`SecureEnclaveKeyFactory.generate()` creates both private keys inside the
enclave, with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` access control
(plus `.userPresence` under `KeyAccessPolicy.whenUnlockedWithUserPresence`):

```swift
let classical = try SecureEnclave.P256.KeyAgreement.PrivateKey(
    compactRepresentable: true,
    accessControl: try accessControl(extraFlags: [.privateKeyUsage]),
    authenticationContext: nil)
let postQuantum = try SecureEnclave.MLKEM768.PrivateKey(
    accessControl: try accessControl(extraFlags: []),
    authenticationContext: nil)
```

`KeyringStore` writes each key's `dataRepresentation` (an enclave-wrapped
blob, useless on any other device) to `com.swiftkeyring.key.<uuid>` and
`com.swiftkeyring.pqkey.<uuid>`, plus the manifest
(`com.swiftkeyring.manifest`) and default marker
(`com.swiftkeyring.defaultKeyId`). All of these are `synchronizable: false`.
An entry missing either blob throws `corruptStoredIdentity` rather than
being regenerated, because new keys wouldn't match what peers hold.

### 03 · Crypto

`KeyringEncryption.encrypt(_:from:to:)` takes the sender's `KeyringEntry`
and the recipient's `KeyringPublicKey` (both halves), and returns an
`Envelope` with `senderPublicKey`, `mlkem768Encapsulated`, `nonce`,
`ciphertext` and `tag`. Verify by round-tripping, and by checking that
decryption fails when either the P-256 or the ML-KEM key is wrong, or when
the sender key in the envelope is swapped.

### 04 · Auth: SIWA + App Attest

Two coordinators, each wrapping a delegate API in
`withCheckedThrowingContinuation`. `AppAttestProvider` returns `nil`
when `DCAppAttestService.isSupported` is false, instead of throwing.

### 05 · AuthBundle & QR

`AuthBundle` is canonical, sorted-key JSON: `publicKey` (P-256 X9.63,
base64), `identityToken`, `rawNonce`, `userIdentifier`, `appAttestKeyId?`,
`appAttestObject?` and `issuedAt`. The JSON is deterministic because the
backend re-derives hashes from the same bytes. `AttestedKeyShareBundle`
composes it, adds the key id, description and ML-KEM public key, and uses
`keyBindingHash` (SHA-256 over the token and both public keys) as App
Attest's `clientDataHash`.

### 06 · Sharing

Five paths, all carrying both public keys and all funneled into
`SharedKeyringEntry` (`.source` tells them apart): CloudKit (one share per
contact, each side shares its own key, state of both halves via
`contactShareState(for:)`, keys pinned via `contactKey(for:)`), plain
QR, attested QR, plain channel and attested channel. QR and channel
imports go through one validation step that requires both keys to parse.

### 07 · Entitlements

| Capability | Needed for |
|---|---|
| Sign in with Apple | sign-in QR, attested sharing paths |
| App Attest | attestation (optional, where supported) |
| Keychain Sharing | keyring and peer-key storage |
| iCloud → CloudKit | the CloudKit sharing APIs (`shareKey(id:withContact:)`, `acceptShare`, `contactShareState`, `contactKey`, CloudKit part of `sharedKeys`) |

## 05 · App & backend wiring

- **Verify the SIWA identity token** against Apple's public keys, and check `sha256(rawNonce) == token.nonce`.
- **Verify the App Attest attestation** (first time per device) and later assertions against Apple's root, with a stored counter for clone detection. For attested key shares, recompute `keyBindingHash` and compare it with the attested `clientDataHash`.
- **Decide how to treat a bundle with no attestation**: full trust, reduced trust or a step-up challenge.
- **Decide what an attested import means before verification returns.** The package stores the peer key first; roll it back with `deletePeerKey(id:)` if verification fails.
- **Store each contact's CloudKit user record name** (from `exchangeCloudKitShareOverChannel`) and, optionally, implement the share-acceptance hook for share URLs opened as links.
- **Build the QR scanner** and a `KeyExchangeChannel` adapter over your transport; neither ships in the package.
- **Plan for one identity per device**: a contact needs a public key for each of your devices.

## 06 · Verified & open

### Confirmed

CryptoKit's `MLKEM768` and `SecureEnclave.MLKEM768` require iOS 26 /
macOS 26. The Secure Enclave supports P-256 but not X25519.
`DCAppAttestService` is false in the Simulator.

### Not yet built

- Demo coverage of all five sharing paths on real devices with two Apple IDs.
- Reference server-side verifier.
- CI running `swift test` on macOS.
- Key rotation and revocation for already-shared keys.
- A synced identity that vouches for per-device keys (would also enable rotation for QR/channel peers).
- Multi-part QR, if the attested QR path matters.

---

*Companion docs: [QR_HANDSHAKE.md](QR_HANDSHAKE.md) · [CLOUDKIT_SHARING.md](CLOUDKIT_SHARING.md) · [ENCRYPTION_FLOW.md](ENCRYPTION_FLOW.md) · [CAPABILITY_MAP.md](CAPABILITY_MAP.md)*
