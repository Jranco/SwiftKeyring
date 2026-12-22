import XCTest
@testable import SwiftKeyring

final class AuthBundleTests: XCTestCase {
    func testCanonicalJSONIsDeterministic() throws {
        let bundle = AuthBundle(
            publicKey: Data("public-key-bytes".utf8),
            identityToken: Data("identity-token-bytes".utf8),
            rawNonce: "abc123",
            userIdentifier: "001234.abcdef.5678",
            appAttestKeyId: "key-id",
            appAttestObject: Data("attest-object".utf8),
            issuedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let first = try bundle.canonicalJSONData()
        let second = try bundle.canonicalJSONData()

        XCTAssertEqual(first, second, "Encoding must be deterministic since the backend re-derives a hash from these bytes")
    }

    func testRoundTripThroughJSON() throws {
        let bundle = AuthBundle(
            publicKey: Data("public-key-bytes".utf8),
            identityToken: Data("identity-token-bytes".utf8),
            rawNonce: "abc123",
            userIdentifier: "001234.abcdef.5678"
        )

        let data = try bundle.canonicalJSONData()
        let decoded = try AuthBundle.decode(from: data)

        XCTAssertEqual(decoded, bundle)
        XCTAssertNil(decoded.appAttestKeyId)
        XCTAssertNil(decoded.appAttestObject)
    }

    func testQrPayloadStringIsValidUTF8JSON() throws {
        let bundle = AuthBundle(
            publicKey: Data("public-key-bytes".utf8),
            identityToken: Data("identity-token-bytes".utf8),
            rawNonce: "abc123",
            userIdentifier: "001234.abcdef.5678"
        )

        let payload = try bundle.qrPayloadString()
        let roundTripped = try AuthBundle.decode(from: Data(payload.utf8))

        XCTAssertEqual(roundTripped, bundle)
    }

    func testDecodeFailsOnGarbage() {
        XCTAssertThrowsError(try AuthBundle.decode(from: Data("not json".utf8))) { error in
            XCTAssertEqual(error as? KeyringError, .bundleDecodingFailed)
        }
    }
}
