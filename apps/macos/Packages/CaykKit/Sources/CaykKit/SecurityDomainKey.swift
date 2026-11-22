import Foundation
import Security
import YubiKit

/// The public key of a YubiKey's Security Domain for SCP11b, as pinned when the YubiKey was paired.
///
/// SCP11b needs no secret on the host and no write to the YubiKey: the host agrees on session keys
/// with this key, so the PIN, digests and signatures of a paired YubiKey cross USB encrypted, and
/// only the device holding the matching private key can complete the handshake. It needs firmware
/// 5.7.2. Resetting the Security Domain generates a new key, which no longer matches the pin.
public struct SecurityDomainKey: Codable, Equatable, Sendable {
    /// The key every YubiKey ships with for SCP11b.
    public static let keyRef = SCPKeyRef(kid: .scp11b, kvn: 0x01)

    /// The P-256 point, in X9.63 form.
    public var point: Data
    /// Whether its certificate chained to one of Yubico's Security Domain authorities. Firmware
    /// before 5.7.4 has no such certificate, so its key is pinned on first use, unverified.
    public var isVerified: Bool

    public init(point: Data, isVerified: Bool) {
        self.point = point
        self.isVerified = isVerified
    }

    /// Parameters that open a channel to the Security Domain holding this key, or nil when the
    /// stored point is not one.
    var params: SCP11KeyParams? {
        guard let key = EC.PublicKey(x963: point, curve: .secp256r1) else { return nil }
        return try? SCP11KeyParams(keyRef: Self.keyRef, pkSdEcka: key)
    }
}

/// Reads the SCP11b key of the YubiKey on a connection, to pin when pairing.
public protocol SecurityDomainKeyReader: Sendable {
    /// The key, or nil when the YubiKey has none to offer, as firmware before 5.7.2 does not.
    /// Reading it changes nothing on the YubiKey. It leaves the Security Domain selected.
    func key(connection: any SmartCardConnection) async throws -> SecurityDomainKey?
}

/// Reads the certificates the Security Domain holds for its SCP11b key and checks them against
/// Yubico's Security Domain authorities, which YubiKit, ykman and yubico-piv-tool all leave to the
/// caller.
public struct YubicoSecurityDomainKeyReader: SecurityDomainKeyReader {
    public init() {}

    public func key(connection: any SmartCardConnection) async throws -> SecurityDomainKey? {
        let bundle: [X509Cert]
        do {
            let securityDomain = try await SecurityDomainSession.makeSession(connection: connection)
            bundle = try await securityDomain.getCertificateBundle(for: SecurityDomainKey.keyRef)
        } catch {
            // A YubiKey that will not show a certificate for the key has no channel to pin.
            return nil
        }
        return Self.key(bundle: bundle.map(\.der), authorities: YubicoSecurityDomainCAs.all)
    }

    /// The key in the last certificate of `bundle`, which is the Security Domain's own, and
    /// whether that certificate chains to one of `authorities` through the ones before it. Nil
    /// when there is no certificate, or its key is not a P-256 one.
    static func key(bundle: [Data], authorities: [Data]) -> SecurityDomainKey? {
        guard let leaf = bundle.last, case .ec(let key) = X509Cert(der: leaf).publicKey, key.curve == .secp256r1 else {
            return nil
        }
        let isVerified = chains(leaf: leaf, intermediates: Array(bundle.dropLast()), authorities: authorities)
        return SecurityDomainKey(point: key.x963, isVerified: isVerified)
    }

    /// Verifies offline against `authorities` only, ignoring the system's trust settings.
    static func chains(leaf: Data, intermediates: [Data], authorities: [Data]) -> Bool {
        let certificates = ([leaf] + intermediates).compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        let anchors = authorities.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard certificates.count == intermediates.count + 1, !anchors.isEmpty else { return false }

        var trust: SecTrust?
        guard
            SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
            let trust,
            SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess,
            SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
            SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
        else { return false }
        return SecTrustEvaluateWithError(trust, nil)
    }
}
