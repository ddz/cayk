import CPKCS11
import Foundation
import Security
import Testing

@testable import CaykPKCS11Core

extension ModuleKey {
    /// Describes a Security framework private key, or returns nil for an unsupported key type.
    init?(privateKey: SecKey, label: String) {
        guard let attributes = SecKeyCopyAttributes(privateKey) as? [CFString: Any],
            let id = attributes[kSecAttrApplicationLabel] as? Data,
            let keyType = attributes[kSecAttrKeyType],
            let publicKey = SecKeyCopyPublicKey(privateKey),
            let encoded = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?
        else { return nil }

        switch String(describing: keyType) {
        case String(describing: kSecAttrKeyTypeECSECPrimeRandom):
            guard ECCurve(pointLength: encoded.count) != nil else { return nil }
            self.init(id: id, label: label, publicKey: .ec(point: encoded))
        case String(describing: kSecAttrKeyTypeRSA):
            guard let (modulus, exponent) = RSAPublicKeyDER.parse(encoded) else { return nil }
            self.init(id: id, label: label, publicKey: .rsa(modulus: modulus, exponent: exponent))
        default:
            return nil
        }
    }
}

/// Signs with a Security framework key, returning the raw form that PKCS#11 specifies.
private func rawSignature(of data: Data, with key: SecKey, publicKey: ModuleKey.PublicKey) throws -> Data {
    let algorithm: SecKeyAlgorithm =
        switch publicKey {
        case .ec: .ecdsaSignatureDigestRFC4754
        case .rsa: .rsaSignatureDigestPKCS1v15Raw
        }
    guard let signature = SecKeyCreateSignature(key, algorithm, data as CFData, nil) as Data? else {
        throw KeySourceError.signingFailed
    }
    return signature
}

/// Reads the PKCS#1 `RSAPublicKey` form that `SecKeyCopyExternalRepresentation` returns.
enum RSAPublicKeyDER {
    static func parse(_ der: Data) -> (modulus: Data, exponent: Data)? {
        var bytes = der[...]
        guard let sequence = readValue(tag: 0x30, from: &bytes) else { return nil }
        var fields = sequence
        guard let modulus = readValue(tag: 0x02, from: &fields),
            let exponent = readValue(tag: 0x02, from: &fields)
        else { return nil }
        return (Data(modulus.drop { $0 == 0 }), Data(exponent.drop { $0 == 0 }))
    }

    private static func readValue(tag: UInt8, from bytes: inout Data.SubSequence) -> Data.SubSequence? {
        guard bytes.popFirst() == tag, let first = bytes.popFirst() else { return nil }

        var length = Int(first)
        if first & 0x80 != 0 {
            let count = Int(first & 0x7F)
            guard count <= 4, bytes.count >= count else { return nil }
            length = bytes.prefix(count).reduce(0) { $0 << 8 | Int($1) }
            bytes = bytes.dropFirst(count)
        }
        guard bytes.count >= length else { return nil }
        defer { bytes = bytes.dropFirst(length) }
        return bytes.prefix(length)
    }
}

/// Software keys standing in for tokens. Everything above the `KeySource` line is the real module.
private final class SoftwareKeySource: KeySource, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(key: SecKey, moduleKey: ModuleKey)] = []
    var signError: Error?
    var signatures = 0

    func add(_ key: SecKey, label: String) throws -> ModuleKey {
        let moduleKey = try #require(ModuleKey(privateKey: key, label: label))
        lock.withLock { entries.append((key, moduleKey)) }
        return moduleKey
    }

    func removeAll() {
        lock.withLock { entries = [] }
    }

    func keys() throws -> [ModuleKey] {
        lock.withLock { entries.map(\.moduleKey) }
    }

    func sign(_ data: Data, keyID: Data) throws -> Data {
        try lock.withLock {
            signatures += 1
            if let signError { throw signError }
            guard let entry = entries.first(where: { $0.moduleKey.id == keyID }) else {
                throw KeySourceError.keyNotFound
            }
            return try rawSignature(of: data, with: entry.key, publicKey: entry.moduleKey.publicKey)
        }
    }
}

private func makeKey(_ type: CFString, bits: Int) throws -> SecKey {
    let attributes: [CFString: Any] = [kSecAttrKeyType: type, kSecAttrKeySizeInBits: bits]
    return try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
}

private let ckoPublicKey: CK_ULONG = 2
private let ckoPrivateKey: CK_ULONG = 3
private let ckaClass: CK_ULONG = 0
private let ckaLabel: CK_ULONG = 3
private let ckaID: CK_ULONG = 0x102
private let ckaModulus: CK_ULONG = 0x120
private let ckaPublicExponent: CK_ULONG = 0x122
private let ckaECParams: CK_ULONG = 0x180
private let ckaECPoint: CK_ULONG = 0x181
private let ckmRSAPKCS: CK_ULONG = 0x0001
private let ckmECDSA: CK_ULONG = 0x1041

/// Drives the module strictly through the C function table, the way OpenSSH does.
private struct Client {
    let list = PKCS11Module.functionList.pointee

    func find(class objectClass: CK_ULONG, id: Data? = nil) -> [CK_OBJECT_HANDLE] {
        var classValue = objectClass
        var idBytes = [UInt8](id ?? Data())
        return withUnsafeMutablePointer(to: &classValue) { classPointer in
            idBytes.withUnsafeMutableBytes { idPointer in
                var template = [CK_ATTRIBUTE(type: ckaClass, pValue: classPointer, ulValueLen: 8)]
                if id != nil {
                    template.append(
                        CK_ATTRIBUTE(type: ckaID, pValue: idPointer.baseAddress, ulValueLen: CK_ULONG(idPointer.count))
                    )
                }
                #expect(list.C_FindObjectsInit(1, &template, CK_ULONG(template.count)) == 0)
                var handles = [CK_OBJECT_HANDLE](repeating: 0, count: 16)
                var count: CK_ULONG = 0
                #expect(list.C_FindObjects(1, &handles, 16, &count) == 0)
                #expect(list.C_FindObjectsFinal(1) == 0)
                return Array(handles.prefix(Int(count)))
            }
        }
    }

    func attribute(_ type: CK_ULONG, of handle: CK_OBJECT_HANDLE) -> Data? {
        var size = CK_ATTRIBUTE(type: type, pValue: nil, ulValueLen: 0)
        guard list.C_GetAttributeValue(1, handle, &size, 1) == 0 else { return nil }

        var bytes = [UInt8](repeating: 0, count: Int(size.ulValueLen))
        let result = bytes.withUnsafeMutableBytes { buffer in
            var attribute = CK_ATTRIBUTE(type: type, pValue: buffer.baseAddress, ulValueLen: size.ulValueLen)
            return list.C_GetAttributeValue(1, handle, &attribute, 1)
        }
        return result == 0 ? Data(bytes) : nil
    }

    func sign(_ data: Data, key: CK_OBJECT_HANDLE, mechanism: CK_ULONG) -> (rv: CK_RV, signature: Data) {
        var parameters = CK_MECHANISM(mechanism: mechanism, pParameter: nil, ulParameterLen: 0)
        let begin = list.C_SignInit(1, &parameters, key)
        guard begin == 0 else { return (begin, Data()) }

        var input = [UInt8](data)
        var length: CK_ULONG = 0
        #expect(list.C_Sign(1, &input, CK_ULONG(input.count), nil, &length) == 0)
        var output = [UInt8](repeating: 0, count: Int(length))
        let rv = list.C_Sign(1, &input, CK_ULONG(input.count), &output, &length)
        return (rv, Data(output.prefix(Int(length))))
    }
}

/// `PKCS11Module.shared` is process-wide, so these run one at a time.
@Suite(.serialized) struct PKCS11ModuleTests {
    private let source = SoftwareKeySource()
    private let client = Client()

    init() {
        PKCS11Module.shared.use(source)
        _ = PKCS11Module.functionList.pointee.C_Initialize(nil)
    }

    private func finish() {
        _ = client.list.C_Finalize(nil)
    }

    @Test(arguments: [(256, 32), (384, 48)]) func ecSignatureVerifiesAgainstPublishedKey(bits: Int, digest: Int) throws {
        defer { finish() }
        let key = try makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: bits)
        let published = try source.add(key, label: "9A")

        let publicHandle = try #require(client.find(class: ckoPublicKey).first)
        let point = try #require(client.attribute(ckaECPoint, of: publicHandle))
        guard case .ec(let raw) = published.publicKey else { throw KeySourceError.signingFailed }
        #expect(point == Data([0x04, UInt8(raw.count)]) + raw)
        #expect(client.attribute(ckaECParams, of: publicHandle)?.first == 0x06)
        #expect(client.attribute(ckaLabel, of: publicHandle) == Data("9A".utf8))

        let privateHandle = try #require(client.find(class: ckoPrivateKey, id: published.id).first)
        let message = Data(repeating: 0xAB, count: digest)
        let (rv, signature) = client.sign(message, key: privateHandle, mechanism: ckmECDSA)
        #expect(rv == 0)
        #expect(signature.count == bits / 4)

        let publicKey = try #require(SecKeyCopyPublicKey(key))
        #expect(
            SecKeyVerifySignature(
                publicKey,
                .ecdsaSignatureDigestRFC4754,
                message as CFData,
                signature as CFData,
                nil
            )
        )
    }

    @Test func rsaSignatureVerifiesAndPublishesModulus() throws {
        defer { finish() }
        let key = try makeKey(kSecAttrKeyTypeRSA, bits: 2048)
        let published = try source.add(key, label: "82")

        let publicHandle = try #require(client.find(class: ckoPublicKey).first)
        #expect(client.attribute(ckaModulus, of: publicHandle)?.count == 256)
        #expect(client.attribute(ckaPublicExponent, of: publicHandle) == Data([1, 0, 1]))

        let privateHandle = try #require(client.find(class: ckoPrivateKey, id: published.id).first)
        let message = Data(repeating: 0xCD, count: 51)
        let (rv, signature) = client.sign(message, key: privateHandle, mechanism: ckmRSAPKCS)
        #expect(rv == 0)

        let publicKey = try #require(SecKeyCopyPublicKey(key))
        #expect(
            SecKeyVerifySignature(
                publicKey,
                .rsaSignatureDigestPKCS1v15Raw,
                message as CFData,
                signature as CFData,
                nil
            )
        )
    }

    @Test func publicKeyHandleCannotSign() throws {
        defer { finish() }
        _ = try source.add(makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 256), label: "9A")
        let publicHandle = try #require(client.find(class: ckoPublicKey).first)

        let (rv, _) = client.sign(Data(count: 32), key: publicHandle, mechanism: ckmECDSA)
        #expect(rv == 0x60)
        #expect(source.signatures == 0)
    }

    @Test func wrongMechanismForKeyIsRejected() throws {
        defer { finish() }
        _ = try source.add(makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 256), label: "9A")
        let privateHandle = try #require(client.find(class: ckoPrivateKey).first)

        let (rv, _) = client.sign(Data(count: 32), key: privateHandle, mechanism: ckmRSAPKCS)
        #expect(rv == 0x70)
    }

    @Test func sizeQueryNeverReachesTheToken() throws {
        defer { finish() }
        _ = try source.add(makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 384), label: "9A")
        let privateHandle = try #require(client.find(class: ckoPrivateKey).first)

        var mechanism = CK_MECHANISM(mechanism: ckmECDSA, pParameter: nil, ulParameterLen: 0)
        #expect(client.list.C_SignInit(1, &mechanism, privateHandle) == 0)
        var input = [UInt8](repeating: 0, count: 48)
        var length: CK_ULONG = 0
        #expect(client.list.C_Sign(1, &input, 48, nil, &length) == 0)
        #expect(length == 96)

        var tooSmall = [UInt8](repeating: 0, count: 10)
        length = 10
        #expect(client.list.C_Sign(1, &input, 48, &tooSmall, &length) == 0x150)
        #expect(length == 96)
        #expect(source.signatures == 0)
        #expect(client.list.C_CloseSession(1) == 0)
    }

    @Test func canceledAuthorizationIsReportedAndEndsTheOperation() throws {
        defer { finish() }
        _ = try source.add(makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 256), label: "9A")
        let privateHandle = try #require(client.find(class: ckoPrivateKey).first)
        source.signError = KeySourceError.canceledByUser

        #expect(client.sign(Data(count: 32), key: privateHandle, mechanism: ckmECDSA).rv == 0x50)

        source.signError = nil
        #expect(client.sign(Data(count: 32), key: privateHandle, mechanism: ckmECDSA).rv == 0)
    }

    @Test func removedTokenIsReportedAsRemovedDevice() throws {
        defer { finish() }
        _ = try source.add(makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 256), label: "9A")
        let privateHandle = try #require(client.find(class: ckoPrivateKey).first)
        source.removeAll()

        #expect(client.sign(Data(count: 32), key: privateHandle, mechanism: ckmECDSA).rv == 0x32)
    }

    @Test func keyListedTwiceIsOfferedOnce() throws {
        defer { finish() }
        let key = try makeKey(kSecAttrKeyTypeECSECPrimeRandom, bits: 256)
        _ = try source.add(key, label: "9A")
        _ = try source.add(key, label: "9A again")

        #expect(client.find(class: ckoPrivateKey).count == 1)
        #expect(client.find(class: ckoPublicKey).count == 1)
    }

    @Test func noTokensMeansNoObjectsRatherThanAnError() {
        defer { finish() }
        #expect(client.find(class: ckoPrivateKey).isEmpty)
    }

    @Test func tokenNeverRequiresLogin() {
        defer { finish() }
        var info = CK_TOKEN_INFO()
        #expect(client.list.C_GetTokenInfo(1, &info) == 0)
        let ckfLoginRequired: CK_ULONG = 0x04
        #expect(info.flags & ckfLoginRequired == 0)
    }

    @Test func unimplementedFunctionsReportNotSupportedInsteadOfCrashing() {
        defer { finish() }
        #expect(client.list.C_GenerateKeyPair?() == 0x54)
        #expect(client.list.C_WaitForSlotEvent?() == 0x54)
    }
}
