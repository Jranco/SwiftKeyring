import XCTest
@testable import SwiftKeyring

/// Tests the `KeyExchangeChannel` contract (both sides sending and
/// receiving at once) and that share payloads survive a round trip over a
/// channel.
///
/// `exchangeKeyOverChannel` itself isn't tested here because the
/// `SwiftKeyring` facade uses the real Keychain and Secure Enclave.
/// `LoopbackChannel` below also works as a template for testing a real
/// channel adapter.
final class KeyExchangeChannelTests: XCTestCase {

    func testLoopbackPairDeliversBothDirectionsConcurrently() async throws {
        let (alice, bob) = LoopbackChannel.makePair()

        let aliceMessage = "alice-payload".data(using: .utf8)!
        let bobMessage = "bob-payload".data(using: .utf8)!

        async let aliceSend: Void = alice.send(aliceMessage)
        async let bobReceive: Data = bob.receive()
        async let bobSend: Void = bob.send(bobMessage)
        async let aliceReceive: Data = alice.receive()

        let (_, receivedByBob, _, receivedByAlice) = try await (aliceSend, bobReceive, bobSend, aliceReceive)

        XCTAssertEqual(receivedByBob, aliceMessage)
        XCTAssertEqual(receivedByAlice, bobMessage)
    }

    func testLoopbackChannelPreservesMessageOrderPerDirection() async throws {
        let (alice, bob) = LoopbackChannel.makePair()

        try await alice.send("first".data(using: .utf8)!)
        try await alice.send("second".data(using: .utf8)!)

        let first = try await bob.receive()
        let second = try await bob.receive()

        XCTAssertEqual(String(data: first, encoding: .utf8), "first")
        XCTAssertEqual(String(data: second, encoding: .utf8), "second")
    }

    func testReceiveOnClosedChannelThrows() async throws {
        let (alice, bob) = LoopbackChannel.makePair()
        alice.close()

        do {
            _ = try await bob.receive()
            XCTFail("Expected receive() on a closed channel to throw")
        } catch is LoopbackChannel.ClosedError {
            // expected
        }
    }

    // MARK: - Payload round-trip (no Keychain — exercises the same decode
    // path exchangeKeyOverChannel/exchangeAttestedKeyOverChannel use)

    func testPublicKeyQRPayloadSurvivesALoopbackRoundTrip() async throws {
        let (alice, bob) = LoopbackChannel.makePair()
        let payload = PublicKeyQRPayload(
            keyId: UUID(),
            description: "Alice's channel key",
            publicKey: Data(repeating: 0xAB, count: 65),
            postQuantumPublicKey: Data(repeating: 0xCD, count: 1184)
        )

        try await alice.send(try payload.canonicalJSONData())
        let received = try await bob.receive()
        let decoded = try PublicKeyQRPayload.decode(from: received)

        XCTAssertEqual(decoded, payload)
    }

    func testGarbageBytesOverAChannelFailToDecode() async throws {
        let (alice, bob) = LoopbackChannel.makePair()
        try await alice.send(Data("not json".utf8))
        let received = try await bob.receive()

        XCTAssertThrowsError(try PublicKeyQRPayload.decode(from: received)) { error in
            XCTAssertEqual(error as? KeyringError, .qrShareDecodingFailed)
        }
    }
}

/// An in-memory pair of connected `KeyExchangeChannel`s: what one side
/// sends, the other receives. Test-only.
final class LoopbackChannel: KeyExchangeChannel, @unchecked Sendable {
    struct ClosedError: Error {}

    private let outgoing: AsyncStream<Data>.Continuation
    private let incoming: AsyncStream<Data>
    private var incomingIterator: AsyncStream<Data>.AsyncIterator

    private init(outgoing: AsyncStream<Data>.Continuation, incoming: AsyncStream<Data>) {
        self.outgoing = outgoing
        self.incoming = incoming
        self.incomingIterator = incoming.makeAsyncIterator()
    }

    static func makePair() -> (LoopbackChannel, LoopbackChannel) {
        var continuationToBob: AsyncStream<Data>.Continuation!
        let streamToBob = AsyncStream<Data> { continuation in continuationToBob = continuation }

        var continuationToAlice: AsyncStream<Data>.Continuation!
        let streamToAlice = AsyncStream<Data> { continuation in continuationToAlice = continuation }

        let alice = LoopbackChannel(outgoing: continuationToBob, incoming: streamToAlice)
        let bob = LoopbackChannel(outgoing: continuationToAlice, incoming: streamToBob)
        return (alice, bob)
    }

    func send(_ data: Data) async throws {
        outgoing.yield(data)
    }

    func receive() async throws -> Data {
        guard let data = await incomingIterator.next() else {
            throw ClosedError()
        }
        return data
    }

    func close() {
        outgoing.finish()
    }
}
