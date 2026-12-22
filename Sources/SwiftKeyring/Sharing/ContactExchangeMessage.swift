import Foundation

/// Messages `SwiftKeyring.exchangeCloudKitShareOverChannel(using:channel:)`
/// sends over a live channel. JSON with a version and a type tag, so a peer
/// running a different version fails cleanly instead of misreading.
enum ContactExchangeMessage: Equatable {
    /// "Here is my CloudKit user record name; share your key with it."
    case hello(userRecordName: String)
    /// "I shared my key with you; accept this URL."
    case invite(shareURL: URL)

    static let version = 1

    private struct Wire: Codable {
        let v: Int
        let type: String
        let userRecordName: String?
        let shareURL: URL?
    }

    func encoded() throws -> Data {
        let wire: Wire
        switch self {
        case .hello(let name):
            wire = Wire(v: Self.version, type: "hello", userRecordName: name, shareURL: nil)
        case .invite(let url):
            wire = Wire(v: Self.version, type: "invite", userRecordName: nil, shareURL: url)
        }
        do {
            return try JSONEncoder().encode(wire)
        } catch {
            throw KeyringError.invalidContactMessage
        }
    }

    static func decode(_ data: Data) throws -> ContactExchangeMessage {
        guard let wire = try? JSONDecoder().decode(Wire.self, from: data), wire.v == version else {
            throw KeyringError.invalidContactMessage
        }
        switch (wire.type, wire.userRecordName, wire.shareURL) {
        case ("hello", let name?, nil):
            return .hello(userRecordName: name)
        case ("invite", nil, let url?) where url.scheme == "https":
            return .invite(shareURL: url)
        default:
            throw KeyringError.invalidContactMessage
        }
    }
}
