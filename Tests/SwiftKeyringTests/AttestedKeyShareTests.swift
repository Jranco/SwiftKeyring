import XCTest
@testable import SwiftKeyring

final class AttestedKeyShareTests: XCTestCase {
    private func makeAuth(publicKey: Data = Data("classical-public-key-bytes".utf8)) -> AuthBundle {
        AuthBundle(
            publicKey: publicKey,
            identityToken: Data("identity-token-bytes".utf8),
            rawNonce: "raw-nonce-value",
            userIdentifier: "001234.abcdef.5678",
            appAttestKeyId: "attest-key-id",
            appAttestObject: Data("attest-object-bytes".utf8),
            issuedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }

    func testCanonicalJSONIsDeterministic() throws {
        let bundle = AttestedKeyShareBundle(
            keyId: UUID(uuidString: "00000000-0000-0000-0000-000000000002")!,
            description: "Front door lock",
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            auth: makeAuth(),
            issuedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let first = try bundle.canonicalJSONData()
        let second = try bundle.canonicalJSONData()

        XCTAssertEqual(first, second, "Encoding must be deterministic, same reasoning as AuthBundle/PublicKeyQRPayload")
    }

    func testRoundTripThroughJSON() throws {
        let auth = makeAuth()
        let bundle = AttestedKeyShareBundle(
            keyId: UUID(),
            description: "Work laptop",
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            auth: auth
        )

        let data = try bundle.canonicalJSONData()
        let decoded = try AttestedKeyShareBundle.decode(from: data)

        XCTAssertEqual(decoded, bundle)
        XCTAssertEqual(decoded.postQuantumPublicKeyData, Data("pq-public-key-bytes".utf8))
        XCTAssertEqual(decoded.auth, auth)
    }

    func testQrPayloadStringIsValidUTF8JSON() throws {
        let bundle = AttestedKeyShareBundle(
            keyId: UUID(),
            description: "Front door lock",
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            auth: makeAuth()
        )

        let string = try bundle.qrPayloadString()
        let roundTripped = try AttestedKeyShareBundle.decode(from: Data(string.utf8))

        XCTAssertEqual(roundTripped, bundle)
    }

    func testPostQuantumPublicKeyDataRoundTrips() throws {
        let pqBytes = Data("pq-public-key-bytes".utf8)
        let bundle = AttestedKeyShareBundle(
            keyId: UUID(),
            description: "Hybrid key",
            postQuantumPublicKey: pqBytes,
            auth: makeAuth()
        )

        XCTAssertEqual(bundle.postQuantumPublicKeyData, pqBytes)
    }

    /// The whole point of composing `AuthBundle` instead of duplicating its
    /// fields: the classical public key travels as `auth.publicKey`, and it
    /// has to be the same bytes the keyring entry itself would hand out.
    func testAuthPublicKeyCarriesTheClassicalKeyringKey() throws {
        let classicalKey = Data("classical-public-key-bytes".utf8)
        let bundle = AttestedKeyShareBundle(
            keyId: UUID(),
            description: "Bound to keyring entry",
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            auth: makeAuth(publicKey: classicalKey)
        )

        XCTAssertEqual(bundle.auth.publicKey, classicalKey.base64EncodedString())
    }

    /// The App Attest challenge must change if either public key changes,
    /// so a swapped P-256 *or* ML-KEM key is detectable by the verifier.
    func testKeyBindingHashCommitsToBothPublicKeys() {
        let token = Data("identity-token".utf8)
        let keys = KeyringPublicKey(p256: Data(repeating: 1, count: 65), mlkem768: Data(repeating: 2, count: 1184))
        let swappedClassical = KeyringPublicKey(p256: Data(repeating: 3, count: 65), mlkem768: keys.mlkem768)
        let swappedPQ = KeyringPublicKey(p256: keys.p256, mlkem768: Data(repeating: 4, count: 1184))

        let base = AttestedKeyShareBundle.keyBindingHash(identityToken: token, publicKeys: keys)

        XCTAssertEqual(base.count, 32)
        XCTAssertEqual(base, AttestedKeyShareBundle.keyBindingHash(identityToken: token, publicKeys: keys))
        XCTAssertNotEqual(base, AttestedKeyShareBundle.keyBindingHash(identityToken: token, publicKeys: swappedClassical))
        XCTAssertNotEqual(base, AttestedKeyShareBundle.keyBindingHash(identityToken: token, publicKeys: swappedPQ))
        XCTAssertNotEqual(base, AttestedKeyShareBundle.keyBindingHash(identityToken: Data("other".utf8), publicKeys: keys))
    }

    func testDecodeFailsOnGarbage() {
        XCTAssertThrowsError(try AttestedKeyShareBundle.decode(from: Data("not json".utf8))) { error in
            XCTAssertEqual(error as? KeyringError, .qrShareDecodingFailed)
        }
    }

    func testSharedKeyringEntryRoundTripsAttestedQRSource() throws {
        let entry = SharedKeyringEntry(
            id: UUID(),
            description: "Scanned + verified in person",
            publicKey: Data("public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            ownerName: nil,
            source: .qrShareAttested
        )

        let data = try JSONEncoder().encode(entry)
        let decoded = try JSONDecoder().decode(SharedKeyringEntry.self, from: data)

        XCTAssertEqual(decoded, entry)
        XCTAssertEqual(decoded.source, .qrShareAttested)
    }
}
