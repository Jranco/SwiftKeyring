import XCTest
@testable import SwiftKeyring

final class PublicKeyQRShareTests: XCTestCase {
    func testCanonicalJSONIsDeterministic() throws {
        let payload = PublicKeyQRPayload(
            keyId: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
            description: "Front door lock",
            publicKey: Data("classical-public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            issuedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let first = try payload.canonicalJSONData()
        let second = try payload.canonicalJSONData()

        XCTAssertEqual(first, second, "Encoding must be deterministic, same reasoning as AuthBundle")
    }

    func testRoundTripThroughJSON() throws {
        let payload = PublicKeyQRPayload(
            keyId: UUID(),
            description: "Work laptop",
            publicKey: Data("classical-public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8)
        )

        let data = try payload.canonicalJSONData()
        let decoded = try PublicKeyQRPayload.decode(from: data)

        XCTAssertEqual(decoded, payload)
        XCTAssertEqual(decoded.publicKeyData, Data("classical-public-key-bytes".utf8))
        XCTAssertEqual(decoded.postQuantumPublicKeyData, Data("pq-public-key-bytes".utf8))
    }

    func testQrPayloadStringIsValidUTF8JSON() throws {
        let payload = PublicKeyQRPayload(
            keyId: UUID(),
            description: "Front door lock",
            publicKey: Data("classical-public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8)
        )

        let string = try payload.qrPayloadString()
        let roundTripped = try PublicKeyQRPayload.decode(from: Data(string.utf8))

        XCTAssertEqual(roundTripped, payload)
    }

    func testPostQuantumPublicKeyDataRoundTrips() throws {
        let pqBytes = Data("pq-public-key-bytes".utf8)
        let payload = PublicKeyQRPayload(
            keyId: UUID(),
            description: "Hybrid key",
            publicKey: Data("classical-public-key-bytes".utf8),
            postQuantumPublicKey: pqBytes
        )

        XCTAssertEqual(payload.postQuantumPublicKeyData, pqBytes)
    }

    /// A payload without the ML-KEM key (e.g. from an older build) must
    /// not decode — there's no classical-only path to fall back to.
    func testDecodeRejectsPayloadWithoutPostQuantumKey() {
        let json = #"{"description":"Old","issuedAt":"2023-11-14T22:13:20Z","keyId":"00000000-0000-0000-0000-000000000001","publicKey":"AAAA"}"#
        XCTAssertThrowsError(try PublicKeyQRPayload.decode(from: Data(json.utf8))) { error in
            XCTAssertEqual(error as? KeyringError, .qrShareDecodingFailed)
        }
    }

    func testRealPayloadFitsInAQRCode() throws {
        let entry = try KeyringEntry(description: "Front door lock")
        let payload = PublicKeyQRPayload(
            keyId: entry.id,
            description: entry.description,
            publicKey: entry.publicKeyData,
            postQuantumPublicKey: entry.postQuantumPublicKeyData
        )

        // QR version 40 at correction level M holds 2,331 bytes.
        XCTAssertLessThan(try payload.canonicalJSONData().count, 2331)
    }

    func testDecodeFailsOnGarbage() {
        XCTAssertThrowsError(try PublicKeyQRPayload.decode(from: Data("not json".utf8))) { error in
            XCTAssertEqual(error as? KeyringError, .qrShareDecodingFailed)
        }
    }

    func testSharedKeyringEntryDefaultsToCloudKitSource() {
        let entry = SharedKeyringEntry(
            id: UUID(),
            description: "Legacy call site",
            publicKey: Data("public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8)
        )

        XCTAssertEqual(entry.source, .cloudKit, "Existing call sites that don't pass `source:` shouldn't change behavior")
    }

    func testSharedKeyringEntryRoundTripsQRSource() throws {
        let entry = SharedKeyringEntry(
            id: UUID(),
            description: "Scanned in person",
            publicKey: Data("public-key-bytes".utf8),
            postQuantumPublicKey: Data("pq-public-key-bytes".utf8),
            ownerName: nil,
            source: .qrShare
        )

        let data = try JSONEncoder().encode(entry)
        let decoded = try JSONDecoder().decode(SharedKeyringEntry.self, from: data)

        XCTAssertEqual(decoded, entry)
        XCTAssertEqual(decoded.source, .qrShare)
        XCTAssertNil(decoded.ownerName)
    }
}
