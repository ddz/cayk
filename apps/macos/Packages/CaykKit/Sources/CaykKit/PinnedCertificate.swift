import Foundation

/// A certificate Cayk trusts by itself, from the repository's `data` folder, which says where
/// each came from and gives its fingerprint.
///
/// The files in `Pinned` are links to the ones in `data`, which the certificate authority in
/// `cayk ca` reads too, and the package compiles them into `PackageResources`.
enum PinnedCertificate {
    /// The certificate in a PEM file, as DER.
    static func der(pem: [UInt8]) -> Data {
        let body = String(decoding: pem, as: UTF8.self)
            .split(whereSeparator: \.isNewline)
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: body)!
    }
}
