import Foundation
import CoreImage
import CoreImage.CIFilterBuiltins

#if canImport(UIKit)
import UIKit
public typealias KeyringPlatformImage = UIImage
#elseif canImport(AppKit)
import AppKit
public typealias KeyringPlatformImage = NSImage
#endif

/// Renders a string, such as a share payload or `AuthBundle`, as a QR code
/// image using Core Image.
public enum QRCodeGenerator {
    private static let context = CIContext()

    /// - Parameter scale: integer upscaling factor applied to the raw
    ///   (very small, nearest-neighbor) CIQRCodeGenerator output so the
    ///   result renders crisply instead of blurry when displayed larger.
    public static func image(from string: String, scale: CGFloat = 10) throws -> KeyringPlatformImage {
        guard let data = string.data(using: .utf8) else {
            throw KeyringError.qrCodeGenerationFailed
        }

        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"

        guard let outputImage = filter.outputImage else {
            throw KeyringError.qrCodeGenerationFailed
        }

        let transform = CGAffineTransform(scaleX: scale, y: scale)
        let scaledImage = outputImage.transformed(by: transform)

        guard let cgImage = context.createCGImage(scaledImage, from: scaledImage.extent) else {
            throw KeyringError.qrCodeGenerationFailed
        }

        #if canImport(UIKit)
        return UIImage(cgImage: cgImage)
        #elseif canImport(AppKit)
        return NSImage(cgImage: cgImage, size: NSSize(width: scaledImage.extent.width, height: scaledImage.extent.height))
        #else
        throw KeyringError.qrCodeGenerationFailed
        #endif
    }
}
