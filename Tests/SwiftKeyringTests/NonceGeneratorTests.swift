import XCTest
@testable import SwiftKeyring

final class NonceGeneratorTests: XCTestCase {
    func testGeneratedHashMatchesIndependentSHA256() throws {
        let pair = try NonceGenerator.generate()
        XCTAssertEqual(pair.hashed, NonceGenerator.sha256Hex(pair.raw))
    }

    func testGeneratesDistinctNoncesEachCall() throws {
        let first = try NonceGenerator.generate()
        let second = try NonceGenerator.generate()
        XCTAssertNotEqual(first.raw, second.raw)
    }

    func testRejectsNonPositiveLength() {
        XCTAssertThrowsError(try NonceGenerator.generate(length: 0)) { error in
            XCTAssertEqual(error as? KeyringError, .invalidNonce)
        }
    }
}
