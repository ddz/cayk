import CryptoTokenKit
import Foundation
import Security

@testable import CaykAgent

/// Keys in memory that sign as `caykd` does: a digest for ECDSA, a padded `DigestInfo` for RSA.
final class SoftwareBackend: AgentBackend, @unchecked Sendable {
    struct Key {
        let agentKey: AgentKey
        let privateKey: SecKey
        let publicKey: SecKey
    }

    let keys: [Key]
    private let lock = NSLock()
    private var _requests: [SignRequest] = []
    private var _lockCount = 0
    private var _available = true

    init(keys: [Key]) {
        self.keys = keys
    }

    /// What each signature was asked with, in order.
    var requests: [SignRequest] { lock.withLock { _requests } }
    /// The `confirm` flag of each signature made, in order.
    var confirmations: [Bool] { requests.map(\.confirm) }
    var lockCount: Int { lock.withLock { _lockCount } }
    /// When false, listing keys fails as it does without a YubiKey.
    var available: Bool {
        get { lock.withLock { _available } }
        set { lock.withLock { _available = newValue } }
    }

    func keys() async throws -> [AgentKey] {
        guard available else { throw AgentBackendError.failed("no token") }
        return keys.map(\.agentKey)
    }

    func sign(_ data: Data, keyID: Data, request: SignRequest) async throws -> Data {
        guard let key = keys.first(where: { $0.agentKey.id == keyID }) else { throw AgentBackendError.keyNotFound }
        lock.withLock { _requests.append(request) }
        var error: Unmanaged<CFError>?
        switch key.agentKey.publicKey {
        case .ecdsa(let curve, _):
            guard let der = SecKeyCreateSignature(key.privateKey, .ecdsaSignatureDigestX962, data as CFData, &error) else {
                throw error!.takeRetainedValue()
            }
            return DER.rawECDSA(fromDER: der as Data, coordinateLength: curve.coordinateLength)!
        case .rsa(_, let modulus):
            let padded = Data([0, 1]) + Data(repeating: 0xFF, count: modulus.count - data.count - 3) + Data([0]) + data
            guard let signature = SecKeyCreateSignature(key.privateKey, .rsaSignatureRaw, padded as CFData, &error) else {
                throw error!.takeRetainedValue()
            }
            return signature as Data
        case .ed25519, .certificate:
            throw AgentBackendError.failed("unsupported")
        }
    }

    func lock() async {
        lock.withLock { _lockCount += 1 }
    }

    static func ecdsaKey(id: UInt8, comment: String) throws -> Key {
        let (privateKey, publicKey, external) = try generate(type: kSecAttrKeyTypeECSECPrimeRandom, bits: 256)
        return Key(
            agentKey: AgentKey(id: Data([id]), publicKey: .ecdsa(curve: .p256, point: external), comment: comment),
            privateKey: privateKey,
            publicKey: publicKey
        )
    }

    static func rsaKey(id: UInt8, comment: String) throws -> Key {
        let (privateKey, publicKey, external) = try generate(type: kSecAttrKeyTypeRSA, bits: 2048)
        let (modulus, exponent) = DER.rsaPublicKey(fromPKCS1: external)!
        return Key(
            agentKey: AgentKey(id: Data([id]), publicKey: .rsa(exponent: exponent, modulus: modulus), comment: comment),
            privateKey: privateKey,
            publicKey: publicKey
        )
    }

    private static func generate(type: CFString, bits: Int) throws -> (SecKey, SecKey, Data) {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: type,
            kSecAttrKeySizeInBits: bits,
            kSecAttrIsPermanent: false,
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
            let publicKey = SecKeyCopyPublicKey(privateKey),
            let external = SecKeyCopyExternalRepresentation(publicKey, &error)
        else { throw error!.takeRetainedValue() }
        return (privateKey, publicKey, external as Data)
    }
}

enum DER {
    private static let sequence: TKTLVTag = 0x30
    private static let integer: TKTLVTag = 0x02

    static func rawECDSA(fromDER der: Data, coordinateLength: Int) -> Data? {
        guard let parts = integers(in: der), parts.count == 2 else { return nil }
        var raw = Data()
        for part in parts {
            let value = part.drop { $0 == 0 }
            guard value.count <= coordinateLength else { return nil }
            raw += Data(repeating: 0, count: coordinateLength - value.count) + value
        }
        return raw
    }

    /// Modulus and exponent of a PKCS#1 `RSAPublicKey`.
    static func rsaPublicKey(fromPKCS1 der: Data) -> (modulus: Data, exponent: Data)? {
        guard let parts = integers(in: der), parts.count == 2 else { return nil }
        return (Data(parts[0].drop { $0 == 0 }), Data(parts[1].drop { $0 == 0 }))
    }

    private static func integers(in der: Data) -> [Data]? {
        guard let record = TKBERTLVRecord(from: der), record.tag == sequence,
            let parts = TKBERTLVRecord.sequenceOfRecords(from: record.value),
            parts.allSatisfy({ $0.tag == integer })
        else { return nil }
        return parts.map(\.value)
    }
}
