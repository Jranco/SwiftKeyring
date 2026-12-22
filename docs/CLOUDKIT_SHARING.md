# SwiftKeyring CloudKit Sharing

Sharing a key's public halves with another iCloud user, **per contact and
two-sided** (since 2026-12-11).

Each side shares **its own** public keys (P-256 + ML-KEM-768) with the
other in a separate `CKShare`. A contact is therefore two independent
halves: my key → them, and their key → me. Neither side owns the whole
relationship, each owner rotates or revokes only its own half, and both
sides can read the state of both halves. Private keys live in the Secure
Enclave and can't be put in a record even by accident.

- 🔵 SwiftKeyring (on-device)
- 🟠 CloudKit (Apple's platform)
- ⚪ Human action / out-of-band

## Layout (per contact, in the sharer's private database)

| Piece | Value |
|---|---|
| Zone | `SwiftKeyringContact_` + first 32 hex chars of SHA-256(contact id) |
| Record | name `publicKey`, type `SharedKeyringKey`: `keyId`, `keyDescription`, `publicKey` (P-256, X9.63), `postQuantumPublicKey` (ML-KEM-768) |
| Share | zone-wide `CKShare(recordZoneID:)`, `publicPermission = .none`, one read-only participant: the contact (the share's only non-owner participant) |

One zone per contact means contacts never see each other, which they would
as participants on a shared `CKShare`. Changing the shared key costs one
write per contact.

Each contact has a **contact id** that names their zone: the caller's own
id (e.g. an app contact UUID) or the contact's **CloudKit user record name**.
How CloudKit finds the person is a separate `CloudKitContactIdentity`:
`.userRecordName` (swapped over BLE), or `.emailAddress` / `.phoneNumber`
tied to their Apple ID (e.g. from the contacts picker). There is no share
sheet.

## Figure 1: add-contact over a live channel (e.g. SecureNearbyChannel)

![CloudKit sharing flow](diagrams/cloudkit-sharing-flow.svg)

Both devices call `exchangeCloudKitShareOverChannel(using:channel:)` at the
same time, normally right after `exchangeKeyOverChannel` on the same channel
(that in-person key is what the CloudKit key gets pinned against).

1. Each side reads its own record name (`CKContainer.userRecordID()`).
2. ⚪ Send/receive `hello { userRecordName }` over the channel.
3. Each side shares its own key with the other: `shareKey(id:withContact:)`
   1. create the contact's zone if missing,
   2. fetch the zone-wide share if it exists, else create it,
   3. add the contact as a read-only participant if not already listed
      (`CKContainer.shareParticipant(forUserRecordID:)`),
   4. save record + share atomically (`.allKeys`, overwrites the record),
   5. return `share.url`.
4. ⚪ Send/receive `invite { shareURL }` over the channel.
5. Each side accepts the other's URL: `acceptShare(url:)` → fetch metadata →
   `CKAcceptSharesOperation` → read record `publicKey` from the share's zone
   in the shared database.
6. Each side checks the accepted share is owned by the contact that said
   hello (`state.incoming == .accepted`), else `invalidContactMessage`.
7. Returns `(contactRecordName, ContactShareState)`.

Channel messages are versioned JSON (`ContactExchangeMessage`, `v: 1`);
invite URLs must be `https`. The same steps can be done by hand over any
channel with `cloudKitUserRecordName()`, `shareKey(id:withContact:)` and
`acceptShare(url:)`; a share URL opened as a link goes through the app's
share-acceptance hook to `acceptShare(metadata:)`.

## Sharing with a contact from the contacts picker

1. The app picks an email or phone number (`CNContactPickerViewController`).
2. `shareKey(id:withContact: appContactID, identifiedBy: .emailAddress(…))`:
   same steps as Figure 1 step 3, but the participant comes from
   `shareParticipant(forEmailAddress:)` / `(forPhoneNumber:)`. Only matches
   an email or phone tied to the person's Apple ID.
3. ⚪ The app sends the URL (Messages, mail). Adding a participant doesn't
   notify anyone.
4. The contact opens it → their app's share-acceptance hook →
   `acceptShare(metadata:)`. The returned entry's `ownerRecordName` is the
   sharer's record name; their app uses it to find or create the matching
   contact.
5. Their record name isn't known to me until they accept my share. Then
   `contactShareState(for: appContactID, contactRecordName: nil)` returns
   it in `contactRecordName` (from their participant entry). Store it: the
   incoming half is found by record name only.

Keys found this way are `.unpinned` until an in-person exchange.

## Figure 2: calls between Alice, CloudKit and Bob

![CloudKit sharing sequence](diagrams/cloudkit-sharing-sequence.svg)

Both sides run the same steps at the same time; one direction shown.

| # | From → To | Call / note |
|---|---|---|
| 1 | Alice ↔ Bob | ⚪ `hello` (record names) over the channel |
| 2 | Alice → CloudKit | `recordZone(for:)` contact zone → `zoneNotFound` → create zone |
| 3 | Alice → CloudKit | fetch `CKRecordNameZoneWideShare` → not found → `CKShare(recordZoneID:)` |
| 4 | Alice → CloudKit | `shareParticipant(forUserRecordID: Bob)` → participant, `.readOnly` |
| 5 | Alice → CloudKit | `modifyRecords(saving: [record, share], savePolicy: .allKeys, atomically: true)` |
| 6 | CloudKit → Alice | saved share with `url` |
| 7 | Alice ↔ Bob | ⚪ `invite` (share URLs) over the channel |
| 8 | Bob → CloudKit | `shareMetadata(for: url)`, then `CKAcceptSharesOperation` |
| 9 | Bob → CloudKit | shared DB: fetch record `publicKey` in Alice's zone |
| 10 | CloudKit → Bob | `keyId`, `keyDescription`, `publicKey`, `postQuantumPublicKey` |
| — | (result) | `SharedKeyringEntry` (source `.cloudKit`); Bob's `contactShareState(for: Alice)` is read fresh |

## State of both halves

`contactShareState(for:)` → `ContactShareState`, always fetched fresh.

| Half | Source of truth | States |
|---|---|---|
| Outgoing (my key → them) | the contact's `acceptanceStatus` on my share | `notShared` (no share) · `invited` (`.pending`/`.unknown`) · `accepted` · `removed` (`.removed` or no longer listed) |
| Incoming (their key → me) | a `SwiftKeyringContact_*` zone in my shared DB whose `ownerName` is the contact | `none` · `accepted` |

| Outgoing \ Incoming | `none` | `accepted` |
|---|---|---|
| `notShared` | `notStarted` | `actionNeeded` |
| `invited` | `waitingForThem` | `waitingForThem` |
| `accepted` | `waitingForThem` | `active` |
| `removed` | `removed` | `removed` |

`incoming == .none` also covers "they shared, but I haven't accepted yet":
CloudKit doesn't list unaccepted shares, and the package doesn't track
invite URLs. In the channel flow the URL is accepted immediately, so this
is transient.

**Updates:** `subscribeToShareUpdates()` adds a silent-push
`CKDatabaseSubscription` on the private database (my shares) and on the
shared database (contacts' shares). The app registers for remote
notifications and calls `contactShareState(for:)` when one arrives.
Whether the private-database push fires when a participant accepts is not
yet verified on device.

## Pinning

`contactKey(for:)` returns the contact's CloudKit key with a
`ContactKeyVerification`, comparing it with the `PeerKeyStore` key for the
same key id (from a QR scan or `exchangeKeyOverChannel`):

- same key → `.pinned`
- no in-person key → `.unpinned` (authenticity rests on CloudKit)
- different key → throws `sharedKeyPinMismatch`

**Re-pin rule:** repeat the in-person exchange, which overwrites the stored
key. Signed rotation statements aren't built. `sharedKeys()` and
`fetchAcceptedSharedKeys()` return CloudKit keys without this check.

## Rotation and revocation

- **Changed key:** call `shareKey(id:withContact:)` again for each contact;
  it overwrites the record. The other side then gets
  `sharedKeyPinMismatch` until they re-pin.
- **Revoke:** `revokeShare(withContact:)` deletes my zone for that contact
  (record + share). Their share to me is theirs and stays. Not retroactive.

The shared key belongs to one device. If the owner also wants to receive
messages on another device, that device's key has to be shared too.

---

*Companion docs: [QR_HANDSHAKE.md](QR_HANDSHAKE.md) · [BLUEPRINT.md](BLUEPRINT.md) · [ENCRYPTION_FLOW.md](ENCRYPTION_FLOW.md) · [CAPABILITY_MAP.md](CAPABILITY_MAP.md)*
