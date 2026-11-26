import Foundation

/// The certificate authorities that sign the certificates of a YubiKey's Security Domain, from
/// https://developers.yubico.com/PKI/yubico-intermediate.pem, fetched on 2026-11-14. Each chains
/// through "Yubico Attestation Intermediate A 1" or "B 1" to "Yubico Attestation Root 1"
/// (https://developers.yubico.com/PKI/yubico-ca-1.pem), which `openssl verify` confirmed that day.
///
/// These are pinned, and not the root, so that only a Security Domain certificate is accepted: the
/// same root also signs the authorities for PIV, FIDO and OpenPGP attestation, whose certificates
/// say nothing about a Security Domain key.
enum YubicoSecurityDomainCAs {
    static var all: [Data] { [attestationA1, attestationB1, attestationB21] }

    /// Yubico SD Attestation A 1, `data/yubico-sd-attestation-a-1.pem`.
    static let attestationA1 = PinnedCertificate.der(pem: PackageResources.yubico_sd_attestation_a_1_pem)

    /// Yubico SD Attestation B 1, `data/yubico-sd-attestation-b-1.pem`.
    static let attestationB1 = PinnedCertificate.der(pem: PackageResources.yubico_sd_attestation_b_1_pem)

    /// Yubico SD Attestation B2 1, `data/yubico-sd-attestation-b2-1.pem`.
    static let attestationB21 = PinnedCertificate.der(pem: PackageResources.yubico_sd_attestation_b2_1_pem)
}
