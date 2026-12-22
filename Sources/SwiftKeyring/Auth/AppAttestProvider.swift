import Foundation
#if canImport(DeviceCheck)
import DeviceCheck

/// Async wrapper around `DCAppAttestService`.
///
/// Returns `nil` instead of throwing when App Attest isn't supported
/// (Simulator, devices without a Secure Enclave), so callers can carry on
/// without attestation.
public actor AppAttestProvider {
    /// Result of a first-time attestation: the generated key id and the
    /// attestation object your backend verifies against Apple's App Attest
    /// root of trust.
    public struct Attestation {
        public let keyId: String
        public let object: Data
    }

    public struct Assertion {
        public let keyId: String
        public let assertion: Data
    }

    private let service: DCAppAttestService
    /// Stores the App Attest key id. Device-only, because the key it refers
    /// to lives in this device's Secure Enclave.
    private let keychainStore: KeychainStore
    private static let keyIdAccount = "com.swiftkeyring.appattest.keyid"

    public init(service: DCAppAttestService = .shared, keychainService: String = Bundle.main.bundleIdentifier ?? "com.swiftkeyring.default") {
        self.service = service
        self.keychainStore = KeychainStore(service: keychainService, synchronizable: false)
    }

    public var isSupported: Bool {
        service.isSupported
    }

    /// Generates a new App Attest key and attests it against `challengeHash`
    /// (typically `sha256` of your server challenge). Returns `nil` if App
    /// Attest isn't supported on this device.
    public func attestIfSupported(challengeHash: Data) async throws -> Attestation? {
        guard isSupported else { return nil }

        let keyId = try await service.generateKey()
        do {
            let object = try await service.attestKey(keyId, clientDataHash: challengeHash)
            try keychainStore.write(Data(keyId.utf8), account: Self.keyIdAccount)
            return Attestation(keyId: keyId, object: object)
        } catch {
            throw KeyringError.appAttestFailed(error.localizedDescription)
        }
    }

    /// Produces a subsequent assertion (after the first attestation) over
    /// `clientDataHash`, using the previously stored key id.
    public func assertIfSupported(clientDataHash: Data) async throws -> Assertion? {
        guard isSupported else { return nil }
        guard
            let keyIdData = try keychainStore.read(account: Self.keyIdAccount),
            let keyId = String(data: keyIdData, encoding: .utf8)
        else {
            throw KeyringError.appAttestFailed("No App Attest key id found — call attestIfSupported first.")
        }

        do {
            let assertion = try await service.generateAssertion(keyId, clientDataHash: clientDataHash)
            return Assertion(keyId: keyId, assertion: assertion)
        } catch {
            throw KeyringError.appAttestFailed(error.localizedDescription)
        }
    }
}

#endif // canImport(DeviceCheck)
