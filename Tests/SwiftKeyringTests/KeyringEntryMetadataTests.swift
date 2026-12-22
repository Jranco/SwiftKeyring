import XCTest
@testable import SwiftKeyring

final class KeyringEntryMetadataTests: XCTestCase {
    func testMetadataRoundTripsThroughJSON() throws {
        let metadata = [
            KeyringEntryMetadata(id: UUID(), description: "Work laptop", createdAt: Date(timeIntervalSince1970: 1_700_000_000)),
            KeyringEntryMetadata(id: UUID(), description: "Front door lock", createdAt: Date(timeIntervalSince1970: 1_700_100_000))
        ]

        let data = try JSONEncoder().encode(metadata)
        let decoded = try JSONDecoder().decode([KeyringEntryMetadata].self, from: data)

        XCTAssertEqual(decoded, metadata)
    }

    func testEntryMetadataMatchesTheEntryItWasDerivedFrom() throws {
        let entry = try KeyringEntry(description: "Front door lock")

        XCTAssertEqual(entry.metadata.id, entry.id)
        XCTAssertEqual(entry.metadata.description, entry.description)
        XCTAssertEqual(entry.metadata.createdAt, entry.createdAt)
    }

    func testDistinctEntriesGetDistinctIdsAndKeys() throws {
        let a = try KeyringEntry(description: "Key A")
        let b = try KeyringEntry(description: "Key B")

        XCTAssertNotEqual(a.id, b.id)
        XCTAssertNotEqual(a.publicKeyData, b.publicKeyData)
        XCTAssertNotEqual(a.postQuantumPublicKeyData, b.postQuantumPublicKeyData)
    }

    func testEveryEntryIsHybrid() throws {
        let entry = try KeyringEntry(description: "Hybrid")

        XCTAssertEqual(entry.publicKeyData.count, 65) // P-256, X9.63 uncompressed
        XCTAssertEqual(entry.postQuantumPublicKeyData.count, 1184)
        XCTAssertEqual(entry.publicKeys, KeyringPublicKey(p256: entry.publicKeyData, mlkem768: entry.postQuantumPublicKeyData))
        XCTAssertNoThrow(try entry.publicKeys.parsed())
    }
}
