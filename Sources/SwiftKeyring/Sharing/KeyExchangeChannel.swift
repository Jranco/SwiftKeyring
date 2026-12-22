import Foundation

/// A connected, two-way link between exactly two devices, used by
/// `exchangeKeyOverChannel(using:channel:)` and
/// `exchangeAttestedKeyOverChannel(using:channel:)`.
///
/// Implement it as a thin adapter over the app's own transport, such as
/// Multipeer Connectivity or SecureNearbyChannel. SwiftKeyring doesn't
/// discover, connect or authenticate the link; it must already be
/// established when `send` and `receive` are called.
///
/// Unlike a QR code, which anyone who sees or photographs it can import, a
/// channel delivers the payload to one specific device.
public protocol KeyExchangeChannel: Sendable {
    /// Sends `data` to the other device. Both devices call the exchange at
    /// the same time and `send` runs alongside `receive()`, so it must not
    /// wait for the other side's message first.
    func send(_ data: Data) async throws

    /// Returns the next message from the other device. Called once per
    /// exchange, and must return the whole payload as one message.
    func receive() async throws -> Data
}
