# TODO

Items from an external review (2026-12-05) are marked *(review)*.

## Security and trust (highest priority)

- [ ] **Sender authentication** *(review)*. Envelopes give confidentiality
  and tamper detection but don't prove who sent them. Add a signature
  (e.g. Secure Enclave P-256) and/or peer vouching; verify before an app
  treats a message as from a known person.
- [ ] **Unverified imports** *(review)*. Attested QR/channel imports are
  stored before the backend verifies them. Add a pending/untrusted state,
  or verify before saving; keep pending keys out of `sharedKeys()` and
  out of encryption targets.
- [ ] **Backend verification requirements** *(review)*. Document
  explicitly: verify the Sign in with Apple token and `sha256(rawNonce)`,
  verify App Attest + counter, reject replayed tokens/challenges, derive
  the user identity from the verified token, never from
  `AuthBundle.userIdentifier`.

## Usability and scope

- [ ] **Clarify scope** *(review)*. README/package description: "encryption
  identities and peer public keys", not passwords or general secrets.
- [ ] **Integration checklist** *(review)*. List what the app must build:
  QR scanner, CloudKit share UI and lifecycle, backend verifier, nearby
  transport.
- [ ] **Attested QR size** *(review)*. Payload often exceeds QR capacity;
  recommend the live-channel path, or add multi-part QR.
- [ ] **Recovery, rotation, stale peer keys** *(review)*. Keys are
  device-bound, so a lost device strands its data. Add integration
  guidance and a `rotateKey(id:)` design.
- [x] **Two-sided CloudKit sharing per contact** (built 2026-12-11, not yet
  compiled or tried on devices). See `docs/CLOUDKIT_SHARING.md`.
  - [ ] `swift build` / `swift test`; check the CloudKit async APIs used.
  - [ ] Try with two iCloud accounts; confirm the private-DB push fires
    when a participant accepts.
  - [ ] Signed rotation statements (old key signs new key) instead of the
    current "repeat the in-person exchange" re-pin rule.
  - [ ] Optional: track received-but-unaccepted invite URLs, if a
    `received` incoming state is wanted.
- [ ] **`KeyExchangeChannel` adapter** over SecureNearbyChannel (BLE).
  Keep the transport modular; Multipeer Connectivity is an alternative,
  though Apple points some use cases to the Network framework.

## Docs

- [x] `Package.swift` comment said X25519; fixed to P-256 *(review)*.
- [x] Redraw the SVG diagrams for P-256 + ML-KEM-768 and per-contact
  CloudKit sharing (sources in `docs/diagrams/src/`).
- [ ] Rebuild the system walkthrough document from the current code.

## SDK choices

- [ ] **Evaluate CryptoKit post-quantum HPKE (X-Wing)** *(review)*. It
  doesn't replace the Secure Enclave P-256 identity keys; check fit
  against key storage and compatibility before changing the custom
  combiner.

## Optional portable software key type (X25519 or X-Wing)

Add an optional identity type that is not bound to the Secure Enclave,
alongside the current Secure Enclave P-256 + ML-KEM-768 keys (which stay
the default).

- **Key scheme:** X25519 + ML-KEM-768, ideally as X-Wing (the standard
  ML-KEM-768 + X25519 hybrid KEM, usable through HPKE).
- **Storage options:**
  - a device-only Keychain item (`WhenUnlockedThisDeviceOnly`),
    optionally gated on Face ID / Touch ID / passcode via `SecAccessControl`, or
  - a blob encrypted ("wrapped") by a Secure Enclave key, so the Keychain
    item alone is useless without this device's enclave.
- **Trade-off:**
  - Cost: the raw private key sits in app memory while it is used, unlike
    Secure Enclave keys, which never leave the enclave.
  - Benefit: the key can be backed up, synced, or used on several devices,
    and X-Wing/HPKE is a standard format that other tools can read.
- Mark it in the API as a deliberate opt-in, for example a
  `KeyringKeyFactory` alongside `SecureEnclaveKeyFactory`. Don't make it a
  silent fallback.

## P-256 replacement (NSA advisory, 2026-12-06)

- [ ] Decide how to get off P-256 (see the note at the top of
  ARCHITECTURE.md): bump PQ half to Secure Enclave ML-KEM-1024; optionally
  drop the classical half or move it to software P-384. Check plain-QR
  payload still fits (ML-KEM-1024 pk is 1,568 bytes vs 1,184).
- [ ] Sender authentication: use ML-DSA-87 instead of the P-256 signature
  idea above.
