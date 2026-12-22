import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Async wrapper around `ASAuthorizationController` for a Sign in with
/// Apple request with a fresh nonce.
///
/// Pass `presentationAnchorProvider` to choose the window the sign-in sheet
/// appears over; otherwise the coordinator uses a default anchor.
@MainActor
public final class SignInWithAppleCoordinator: NSObject {
    public struct Result {
        public let identityToken: Data
        public let rawNonce: String
        public let userIdentifier: String
    }

    private var continuation: CheckedContinuation<Result, Error>?
    private var pendingRawNonce: String?
    private var presentationAnchorProvider: (() -> ASPresentationAnchor)?

    public init(presentationAnchorProvider: (() -> ASPresentationAnchor)? = nil) {
        self.presentationAnchorProvider = presentationAnchorProvider
    }

    /// Performs the Sign in with Apple flow and returns the identity token
    /// plus the raw nonce, ready to hand to `AuthBundle` and your backend.
    public func signIn() async throws -> Result {
        let noncePair = try NonceGenerator.generate()
        pendingRawNonce = noncePair.raw

        let provider = ASAuthorizationAppleIDProvider()
        let request = provider.createRequest()
        request.requestedScopes = [.fullName, .email]
        request.nonce = noncePair.hashed

        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }
}

extension SignInWithAppleCoordinator: ASAuthorizationControllerDelegate {
    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard
            let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
            let identityToken = credential.identityToken,
            let rawNonce = pendingRawNonce
        else {
            continuation?.resume(throwing: KeyringError.signInWithAppleFailed("Missing identity token or nonce."))
            continuation = nil
            return
        }

        let result = Result(
            identityToken: identityToken,
            rawNonce: rawNonce,
            userIdentifier: credential.user
        )
        continuation?.resume(returning: result)
        continuation = nil
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        continuation?.resume(throwing: KeyringError.signInWithAppleFailed(error.localizedDescription))
        continuation = nil
    }
}

extension SignInWithAppleCoordinator: ASAuthorizationControllerPresentationContextProviding {
    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if let presentationAnchorProvider {
            return presentationAnchorProvider()
        }
        #if canImport(UIKit)
        return UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? ASPresentationAnchor()
        #elseif canImport(AppKit)
        return NSApplication.shared.windows.first ?? ASPresentationAnchor()
        #else
        return ASPresentationAnchor()
        #endif
    }
}

#endif // canImport(AuthenticationServices)
