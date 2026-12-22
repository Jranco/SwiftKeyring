# SwiftKeyring Encryption Flow

The complete lifecycle: key creation, all five ways a public key can reach
a peer, encryption, transport and decryption.

## Figure: every path from `createKey()` to opened plaintext

![SwiftKeyring complete encryption flow](diagrams/encryption-flow.svg)

The lifecycle runs in five phases. Phase 2 is a choice: pick **one** of
the five options.

### Phase 1: key creation

Alice and Bob each call `createKey()` (or rely on the default entry
created on first use). Each gets an identity with two key pairs, both
generated inside the Secure Enclave: P-256 for key agreement
(`A_pub`/`A_priv`) and ML-KEM-768 for post-quantum encapsulation
(`A_pq_pub`/`A_pq_priv`). The private keys never exist in app memory. The
Keychain holds only enclave-wrapped blobs, device-only, so Alice's iPhone
and Alice's Mac are two separate identities.

### Phase 2: sharing (pick one of five)

However Alice's keys reach Bob, the result on his side has the same
shape: a `SharedKeyringEntry` whose `publicKeys` holds **both** of
Alice's public keys. Every import goes through the same validation, which
rejects a payload unless both keys parse.

**Option A: CloudKit, per contact.** Alice and Bob each share their own
key: `shareKey(id:withContact:)` publishes both public keys in an
invite-only `CKShare` for that one contact, and the other side calls
`acceptShare(url:)`. Contacts are addressed by CloudKit user record name,
normally swapped in person with `exchangeCloudKitShareOverChannel`. Works at
any distance afterwards; `contactKey(for:)` pins the CloudKit key against
the in-person one.

**Option B: plain proximity QR.** `buildKeyShareQRCode(using:)` encodes
both public keys (about 1.8 KB, a dense QR) for Bob's camera;
`importKeyShareQRCode(_:)` decodes it. No CloudKit and no prior contact,
but anyone who sees or photographs the code can import it too.

**Option C: attested proximity QR.** `buildAttestedKeyShareQRCode(using:)`
adds a Sign in with Apple token and, where supported, an App Attest
attestation whose `clientDataHash` binds the token and both public keys.
`importAttestedKeyShareQRCode(_:)` stores the key and returns the
`AuthBundle`; **it doesn't verify the proof itself**, so the backend has
to. With an attestation object included the payload usually exceeds QR
capacity and the build throws `qrCodeGenerationFailed`; prefer Option E.

**Option D: live channel (plain).** `exchangeKeyOverChannel(using:channel:)`
runs over any `KeyExchangeChannel` conformer the app provides (Multipeer,
BLE/UWB, SecureNearbyChannel). Both peers call it at the same time; it
sends and receives concurrently. The payload goes only to the connected
peer, not to anyone who can see a screen.

**Option E: live channel (attested).** `exchangeAttestedKeyOverChannel(using:channel:)`
sends the Option C bundle over the Option D transport. There's no size
limit, and the same rule applies: the backend verifies the proof.

### Phase 3: encryption (one mode)

`encrypt(_:using:to: A.publicKeys)` on Bob's device:

1. `ECDH(B_priv, A_pub)` on P-256, inside Bob's Secure Enclave.
2. `ML-KEM-768.encapsulate(A_pq_pub)`: a fresh shared secret plus a 1,088-byte ciphertext.
3. HKDF-SHA256 over both secrets, salt = `B_pub ‖ A_pub ‖ ML-KEM ciphertext`, info = `SwiftKeyring.v3.p256-mlkem768.aes256gcm`.
4. AES-256-GCM seal, with `B_pub` as AAD.

Breaking the envelope means breaking both P-256 and ML-KEM-768. With
`KeyAccessPolicy.whenUnlockedWithUserPresence`, step 1 prompts for Face ID
/ Touch ID / passcode.

### Phase 4: transport

The `Envelope` (`senderPublicKey`, `mlkem768Encapsulated`, `nonce`,
`ciphertext`, `tag`) travels by whatever channel the app chooses.
SwiftKeyring has no code in this hop.

### Phase 5: decryption

Alice calls `decrypt(_:using:)`. Her Secure Enclave computes
`ECDH(A_priv, B_pub)` and decapsulates the ML-KEM ciphertext with
`A_pq_priv`. HKDF with the same salt and info derives the same key, and
AES-256-GCM opens the ciphertext, verifying that the AAD matches `B_pub`.
A re-addressed, spliced or tampered envelope fails closed.

## Terms

| Term | What it means here |
|---|---|
| P-256 ECDH | Classical key agreement. The Secure Enclave supports P-256 but not X25519, which is why the classical half is P-256. |
| ML-KEM-768 | Post-quantum key encapsulation (FIPS 203), also held in the Secure Enclave. Always used alongside P-256, never instead of it. |
| HKDF-SHA256 | Combines both shared secrets into one 256-bit AES key, bound to both parties' P-256 keys and the ML-KEM ciphertext. |
| AES-256-GCM | Authenticated encryption; the AAD binds the ciphertext to the sender's public key. |
| CKShare | CloudKit's invite-only sharing primitive, one per contact and direction. Works at any distance once the two sides have swapped CloudKit user record names. |
| Proximity QR | No CloudKit and no contact info; trust is "whoever showed me this code." The attested variant adds a SIWA + App Attest proof for a backend to verify. |
| KeyExchangeChannel | A two-method `send`/`receive` seam for Options D and E, implemented by the app over its own pairing stack. |

No sharing path ever carries a private key. Imported peer keys
(`PeerKeyStore`) sync between the recipient's own devices via iCloud
Keychain, because they're public. The recipient's own private keys never
sync.

---

*Companion docs: [QR_HANDSHAKE.md](QR_HANDSHAKE.md) · [CLOUDKIT_SHARING.md](CLOUDKIT_SHARING.md) · [BLUEPRINT.md](BLUEPRINT.md) · [CAPABILITY_MAP.md](CAPABILITY_MAP.md)*
