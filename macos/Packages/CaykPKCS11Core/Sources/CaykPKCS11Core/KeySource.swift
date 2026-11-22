import CaykXPC
import Foundation

/// A private key offered to PKCS#11 clients. The private half stays on its token.
public struct ModuleKey: Sendable, Equatable {
    public enum PublicKey: Sendable, Equatable {
        /// `point` is the uncompressed X9.63 encoding.
        case ec(point: Data)
        case rsa(modulus: Data, exponent: Data)
    }

    /// Stable identifier for the key, used as `CKA_ID`.
    public let id: Data
    public let label: String
    public let publicKey: PublicKey

    public init(id: Data, label: String, publicKey: PublicKey) {
        self.id = id
        self.label = label
        self.publicKey = publicKey
    }

    /// Length of a raw signature: the modulus for RSA, `r || s` for ECDSA.
    var signatureLength: Int {
        switch publicKey {
        case .ec(let point): point.count - 1
        case .rsa(let modulus, _): modulus.count
        }
    }
}

public enum KeySourceError: Error, Equatable {
    case keyNotFound
    case canceledByUser
    case signingFailed
}

public protocol KeySource: Sendable {
    func keys() throws -> [ModuleKey]
    /// Signs a digest (ECDSA) or DigestInfo (RSA). Blocks while the token authorizes the use.
    func sign(_ data: Data, keyID: Data) throws -> Data
}

/// Offers the keys of paired YubiKeys through `caykd`.
///
/// This module runs inside Apple's OpenSSH binaries, so Touch ID, the stored PIN and the card all
/// stay in `caykd`. It only talks to a `caykd` signed by the team that signed this module.
public struct DaemonKeySource: KeySource {
    public init() {}

    public func keys() throws -> [ModuleKey] {
        let keys: [SSHKey] = try client().callSynchronously { $0.listKeys(reply: $1) }
        return keys.map(ModuleKey.init)
    }

    public func sign(_ data: Data, keyID: Data) throws -> Data {
        do {
            return try client().callSynchronously { $0.sign(data, keyID: keyID, reply: $1) }
        } catch DaemonError.keyNotFound {
            throw KeySourceError.keyNotFound
        } catch DaemonError.canceledByUser {
            throw KeySourceError.canceledByUser
        } catch {
            throw KeySourceError.signingFailed
        }
    }

    private func client() throws -> DaemonClient<any SSHKeyService> {
        guard let team = CodeSigning.teamIdentifier(ofImageContaining: #dsohandle) else {
            throw DaemonError.unavailable
        }
        return DaemonClient(service: Daemon.sshService, interface: SSHKeyService.self, team: team)
    }
}

extension ModuleKey {
    init(_ key: SSHKey) {
        let publicKey: PublicKey =
            switch key.publicKey {
            case .ec(let point): .ec(point: point)
            case .rsa(let modulus, let exponent): .rsa(modulus: modulus, exponent: exponent)
            }
        self.init(id: key.id, label: key.label, publicKey: publicKey)
    }
}
