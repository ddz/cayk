import Foundation

/// The certificate authorities that sign a YubiKey's PIV attestation certificate, the one in slot
/// F9, on newer firmware (5.7.4 was the first seen here; 5.7.1 has the older root), from https://developers.yubico.com/PKI/yubico-intermediate.pem,
/// fetched on 2026-11-22. Each chains through "Yubico Attestation Intermediate A 1" or "B 1" to
/// "Yubico Attestation Root 1" (https://developers.yubico.com/PKI/yubico-ca-1.pem), which
/// `openssl verify` confirmed that day. Older firmware chains to ``YubicoPIVRoot`` instead.
///
/// These are pinned, and not the root, so that only a PIV attestation is accepted: the same root
/// also signs the authorities for FIDO, OpenPGP and Security Domain attestation, whose
/// certificates say nothing about a PIV key. A YubiKey does not hold them, so they could not be
/// read from it in any case.
enum YubicoPIVAttestationCAs {
    static var all: [Data] { [attestationA1, attestationB1, attestationB21] }

    /// Yubico PIV Attestation A 1, `data/yubico-piv-attestation-a-1.pem`.
    static let attestationA1 = PinnedCertificate.der(pem: PackageResources.yubico_piv_attestation_a_1_pem)

    /// Yubico PIV Attestation B 1, `data/yubico-piv-attestation-b-1.pem`.
    static let attestationB1 = PinnedCertificate.der(pem: PackageResources.yubico_piv_attestation_b_1_pem)

    /// Yubico PIV Attestation B2 1, `data/yubico-piv-attestation-b2-1.pem`.
    static let attestationB21 = PinnedCertificate.der(pem: PackageResources.yubico_piv_attestation_b2_1_pem)
}
