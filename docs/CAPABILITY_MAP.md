# SwiftKeyring Capability Map

Everything the package does, and what each capability touches outside
the app.

Current design (since 2026-10-21): iOS 26 / macOS 26, every identity is a
P-256 + ML-KEM-768 key pair held in the Secure Enclave, and all
encryption is post-quantum hybrid.

- 🔵 On-device (SwiftKeyring + Secure Enclave + Keychain)
- 🟠 Apple platform service
- ⚪ No external dependency

## The map

![Capability map](diagrams/capability-map.svg)

**Keyring management** (`createKey` · `listKeys` · `deleteKey` ·
`resetAll` · `publicKeys(for:)`) sits at the top: `KeyringStore` +
`KeychainStore` + `SecureEnclaveKeyFactory`. It produces a `KeyringEntry`
(id, description, P-256 + ML-KEM-768 private keys generated inside the
Secure Enclave). The Keychain holds only the enclave-wrapped blobs,
device-only (`WhenUnlockedThisDeviceOnly`, not synchronizable), so each
device is its own identity. Every capability below needs a key that
keyring management already produced.

| Capability | Calls | Touches | External dependency |
|---|---|---|---|
| **Peer-to-peer encryption** | `encrypt(_:using:to:)` · `decrypt(_:using:)` | `KeyringEncryption`: P-256 ECDH + ML-KEM-768 → HKDF-SHA256 → AES-256-GCM, sender public key as AAD. The only mode. | none, works fully offline |
| **Sign-in + QR handshake** | `buildSignInQRCode()` · `buildAuthBundle()` | SIWA coordinator + App Attest + QR renderer; attestation optional, skipped where unsupported | Apple ID (SIWA) + App Attest |
| **Share a public key** (five paths) | `shareKey(id:withContact:)` / `acceptShare` / `contactShareState` · `buildKeyShareQRCode` / `importKeyShareQRCode` · `buildAttestedKeyShareQRCode` / `importAttestedKeyShareQRCode` · `exchangeKeyOverChannel` · `exchangeAttestedKeyOverChannel` | Both public keys (P-256 + ML-KEM-768) every time. Imports land in `PeerKeyStore` (synced via iCloud Keychain, since it holds only public keys) or come from CloudKit; all surface through `sharedKeys()` | CloudKit for the invite path; none for plain QR / plain channel; SIWA + App Attest for the attested paths |

Reading top to bottom is reading "how far outside this device does this
go": encryption never leaves it, the sign-in handshake reaches Apple's
identity and attestation services, and only the CloudKit path hands
anything to another person's account through Apple's servers.

---

*Companion docs: [BLUEPRINT.md](BLUEPRINT.md) · [QR_HANDSHAKE.md](QR_HANDSHAKE.md) · [CLOUDKIT_SHARING.md](CLOUDKIT_SHARING.md) · [ENCRYPTION_FLOW.md](ENCRYPTION_FLOW.md)*
