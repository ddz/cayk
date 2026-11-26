import Foundation

/// Yubico PIV Root CA Serial 263751, which signs the certificate in slot F9 on firmware before
/// 5.7.4. It is `data/yubico-piv-root-ca-263751.pem`.
enum YubicoPIVRoot {
    static let der = PinnedCertificate.der(pem: PackageResources.yubico_piv_root_ca_263751_pem)
}
