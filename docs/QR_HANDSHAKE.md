# SwiftKeyring QR Handshake

Key generation and the Sign in with Apple QR handshake.

How SwiftKeyring turns a Secure Enclave key pair into a scannable proof of
identity. The flow resolves the **default entry** (created on first use),
then wraps a fresh Sign in with Apple token and, where supported, an App
Attest attestation around that key's P-256 public key, in one canonical
JSON payload a relying party scans off the screen.

- 🔵 SwiftKeyring (on-device)
- 🟠 Apple platform (SIWA / App Attest)
- ⚪ Relying party (scanner + backend)

## Figure 1: end-to-end flow, from first launch to a trusted key

![Key generation flow](diagrams/key-generation-flow.svg)

1. App resolves the default key.
2. **Default entry already in the keyring?**
   - No → generate a P-256 + ML-KEM-768 key pair inside the Secure Enclave (`SecureEnclaveKeyFactory`) → store both enclave blobs plus the manifest entry in the Keychain, device-only (`synchronizable: false`, `WhenUnlockedThisDeviceOnly`). No Secure Enclave (Simulator, CI) → `createKey` throws `secureEnclaveUnavailable` and the flow stops here.
   - Yes → skip to step 3.
3. Default key ready, one entry among possibly many in the keyring.
4. Generate a nonce: raw random value + `SHA-256(raw)`.
5. Sign in with Apple: `ASAuthorizationController`, nonce = hash. The user approves with Face ID / Touch ID.
6. Receive the identity token + Apple user identifier.
7. **App Attest supported on this device?**
   - Yes → generate an App Attest key and attest it (`clientDataHash = SHA-256(identityToken)`) → store the App Attest key id, device-only.
   - No → skip attestation.
8. Assemble the `AuthBundle`: canonical, sorted-key JSON. `publicKey` is the entry's P-256 public key (X9.63, base64). The ML-KEM key isn't in the sign-in bundle; the attested key-share bundle carries both.
9. Render it as a QR code.
10. Relying party scans the code.
11. Backend verifies the token + nonce hash, and the attestation if present.
12. **Verified?**
    - No → reject, or a step-up challenge (product decision).
    - Yes → the P-256 public key is trusted for this identity on this device; session established.

## Figure 2: sequence of calls across the five parties

![Key generation sequence](diagrams/key-generation-sequence.svg)

| # | From → To | Call / note |
|---|---|---|
| 1 | App → Keyring | resolve default key (marker + manifest) |
| 2 | Keyring → App | `nil`, no default entry yet |
| — | (note) | generate P-256 + ML-KEM-768 key pair in the Secure Enclave |
| 3 | App → Keyring | write both enclave blobs + append to manifest · device-only |
| — | (note) | `nonce = random(32)` · `hash = SHA-256(nonce)` |
| 4 | App → Apple ID | SIWA request, nonce: hash |
| 5 | Apple ID → App | `identityToken`, `userIdentifier` (after Face ID / Touch ID) |
| 6 | App → App Attest | `isSupported`? |
| 7 | App Attest → App | `true` |
| 8 | App → App Attest | `generateKey()` → `attestKey(keyId, SHA-256(identityToken))` |
| 9 | App Attest → App | `keyId`, attestation object |
| 10 | App → Keyring | write App Attest `keyId` · device-only |
| — | (note) | `AuthBundle` → sorted-key JSON → QR image |
| 11 | App → Relying party | scans QR: `publicKey (P-256) + identityToken + nonce + attestation?` |
| 12 | Relying party → Apple ID | verify token signature |
| 13 | Apple ID → Relying party | valid · `sha256(rawNonce) == token.nonce` |
| — | (note) | check attestation against Apple's root + counter |
| — | (result) | public key trusted for this identity on this device; session established |

Because Secure Enclave keys can't leave the device, a user with an iPhone
and a Mac has two identities, and a relying party sees two different
public keys for the same Apple ID.

---

*Companion docs: [BLUEPRINT.md](BLUEPRINT.md) · [CLOUDKIT_SHARING.md](CLOUDKIT_SHARING.md) · [ENCRYPTION_FLOW.md](ENCRYPTION_FLOW.md) · [CAPABILITY_MAP.md](CAPABILITY_MAP.md)*
