import CommonCrypto
import CryptoKit
import CryptoTokenKit
import Foundation
import YubiKit

@testable import CaykKit

/// An SCP03 handshake the fake card has answered with INITIALIZE UPDATE and is waiting to finish.
struct FakeHandshake {
    let kvn: UInt8
    let senc: Data
    let smac: Data
    let srmac: Data
    let dek: Data
    let hostCryptogram: Data
}

/// An open SCP03 channel on the fake card.
struct FakeChannel {
    let kvn: UInt8
    let senc: Data
    let smac: Data
    let srmac: Data
    let dek: Data
    var macChain: Data
    var counter: UInt32 = 1
}

/// The fake card's Security Domain: the SCP03 handshake, secure messaging around every applet, and
/// the key set commands Cayk uses. Follows GlobalPlatform SCP03 the way YubiKit speaks it, so the
/// real `PIVSession` and `SecurityDomainSession` drive it unchanged.
extension FakeCard {
    static let securityDomainAID = Data([0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00])
    static let factoryKeyVersion: UInt8 = 0xFF
    static let factoryChannelKeys: ChannelKeySet = {
        let key = Data((0x40...0x4F).map { UInt8($0) })
        return ChannelKeySet(enc: key, mac: key, dek: key)
    }()

    /// Whether the YubiKey still has its factory key set and nothing else.
    var hasFactoryKeySet: Bool { keySets == [Self.factoryKeyVersion: Self.factoryChannelKeys] }

    /// Whether the card is as it left the factory: PIV applet and Security Domain both.
    var isErased: Bool {
        pin == Self.factoryPIN && puk == Self.factoryPUK && managementKeyIsDefault && hasFactoryKeySet && !hasKey(in: 0x9a)
    }

    /// Whether the card still has this PIN, this key set alone, and this public key in slot 9A.
    func holds(pin: String, keySet: ChannelKeySet, key: Data) -> Bool {
        self.pin == pin && keySets == [ChannelKeySet.kvn: keySet] && publicKey(in: 0x9a) == key
    }

    /// Puts `keys` on the card as its only set, as taking ownership leaves it.
    func install(_ keys: ChannelKeySet) {
        keySets = [ChannelKeySet.kvn: keys]
    }

    /// Gives the card an SCP11b key, as firmware 5.7.2 and later has.
    func enableSCP11b() {
        scp11Key = P256.KeyAgreement.PrivateKey()
    }

    /// The public half of the SCP11b key, in X9.63 form.
    var scp11PublicKey: Data? { scp11Key?.publicKey.x963Representation }

    /// What a Security Domain reset leaves: the factory set alone, and a new SCP11b key.
    func resetSecurityDomain() {
        if scp11Key != nil { enableSCP11b() }
        keySets = [Self.factoryKeyVersion: Self.factoryChannelKeys]
        handshake = nil
        channel = nil
        unfinishedHandshakes = 0
    }

    // MARK: Handshake

    /// How many handshakes may begin without one finishing before the key set is blocked.
    static let handshakeLimit = 64

    /// INITIALIZE UPDATE: answers with a challenge and the card cryptogram for key version `kvn`,
    /// where 0 means whichever set the card has. Like a YubiKey, the card counts handshakes that
    /// never finish, and once its keys are blocked that way it resets its Security Domain. That is
    /// the only reset there is, and it needs no credential.
    func initializeUpdate(kvn: UInt8, hostChallenge: Data) -> Data {
        channel = nil
        let version = kvn == 0 ? (keySets[Self.factoryKeyVersion] != nil ? Self.factoryKeyVersion : keySets.keys.min() ?? 0) : kvn
        guard hostChallenge.count == 8, let keys = keySets[version] else {
            handshake = nil
            return Data([0x6A, 0x88])
        }
        unfinishedHandshakes += 1
        guard unfinishedHandshakes <= Self.handshakeLimit else {
            resetSecurityDomain()
            return Data([0x69, 0x83])
        }
        var cardChallenge = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, cardChallenge.count, &cardChallenge)
        let context = hostChallenge + Data(cardChallenge)
        let smac = Self.derive(key: keys.mac, t: 6, context: context, bits: 128)
        handshake = FakeHandshake(
            kvn: version,
            senc: Self.derive(key: keys.enc, t: 4, context: context, bits: 128),
            smac: smac,
            srmac: Self.derive(key: keys.mac, t: 7, context: context, bits: 128),
            dek: keys.dek,
            hostCryptogram: Self.derive(key: smac, t: 1, context: context, bits: 64)
        )
        let cardCryptogram = Self.derive(key: smac, t: 0, context: context, bits: 64)
        return Data(count: 10) + Data([version, 0x03, 0x70]) + Data(cardChallenge) + cardCryptogram + Data([0x90, 0x00])
    }

    /// INTERNAL AUTHENTICATE: the whole SCP11b handshake. The host sends an ephemeral public key;
    /// the card answers with its own and a receipt made with keys both sides derive from two key
    /// agreements, one of them with the card's static key, which is what proves the card. There is
    /// no EXTERNAL AUTHENTICATE: the channel is open at once, with the receipt as its MAC chain.
    func internalAuthenticate(kvn: UInt8, kid: UInt8, command: Data) -> Data {
        handshake = nil
        channel = nil
        guard kid == 0x13, kvn == 0x01, let staticKey = scp11Key else { return Data([0x6A, 0x88]) }
        guard let records = TKBERTLVRecord.sequenceOfRecords(from: command), records.count == 2,
            records[0].tag == 0xA6, records[1].tag == 0x5F49,
            let hostKey = try? P256.KeyAgreement.PublicKey(x963Representation: records[1].value)
        else { return Data([0x6A, 0x80]) }

        let ephemeral = P256.KeyAgreement.PrivateKey()
        guard let ephemeralSecret = try? ephemeral.sharedSecretFromKeyAgreement(with: hostKey),
            let staticSecret = try? staticKey.sharedSecretFromKeyAgreement(with: hostKey)
        else { return Data([0x6A, 0x80]) }
        let material = ephemeralSecret.withUnsafeBytes { Data($0) } + staticSecret.withUnsafeBytes { Data($0) }
        // Key usage, key type and key length, as the host sent them in the control template.
        let sharedInfo = Data([0x3C, 0x88, 0x10])
        var keys: [Data] = []
        for counter: UInt32 in 1...3 {
            let digest = Data(SHA256.hash(data: material + counter.bigEndianData + sharedInfo))
            keys += [digest.prefix(16), digest.suffix(16)]
        }

        let point = TKBERTLVRecord(tag: 0x5F49, value: ephemeral.publicKey.x963Representation).data
        let receipt = Self.cmac(key: keys[0], data: command + point)
        channel = FakeChannel(kvn: kvn, senc: keys[1], smac: keys[2], srmac: keys[3], dek: keys[4], macChain: receipt)
        return point + TKBERTLVRecord(tag: 0x86, value: receipt).data + Data([0x90, 0x00])
    }

    /// A command with the secure messaging bit set: EXTERNAL AUTHENTICATE finishing a handshake,
    /// or a wrapped command for the selected applet.
    func respondSecure(to apdu: Data) -> Data {
        secureCommands += 1
        let bytes = [UInt8](apdu)
        guard bytes.count > 5, bytes.count >= 5 + Int(bytes[4]) else { return Data([0x67, 0x00]) }
        let body = apdu.subdata(in: 5..<5 + Int(bytes[4]))
        guard body.count >= 8 else { return Data([0x6A, 0x80]) }
        let payload = body.dropLast(8)
        let mac = body.suffix(8)
        // The MAC covers the chain, the header with the full length, and the payload.
        let macInput = apdu.prefix(5 + payload.count)

        if bytes[1] == 0x82, bytes[0] == 0x84 {  // EXTERNAL AUTHENTICATE
            guard let handshake else { return Data([0x69, 0x85]) }
            self.handshake = nil
            let chain = Self.cmac(key: handshake.smac, data: Data(count: 16) + macInput)
            guard chain.prefix(8) == mac, payload == handshake.hostCryptogram else { return Data([0x69, 0x82]) }
            unfinishedHandshakes = 0
            channel = FakeChannel(
                kvn: handshake.kvn,
                senc: handshake.senc,
                smac: handshake.smac,
                srmac: handshake.srmac,
                dek: handshake.dek,
                macChain: chain
            )
            return Data([0x90, 0x00])
        }

        guard var channel else { return Data([0x69, 0x85]) }
        let chain = Self.cmac(key: channel.smac, data: channel.macChain + macInput)
        guard chain.prefix(8) == mac else {
            self.channel = nil
            return Data([0x69, 0x82])
        }
        channel.macChain = chain

        var clear = Data([bytes[0] & ~0x04, bytes[1], bytes[2], bytes[3]])
        if !payload.isEmpty {
            let iv = Self.aesECB(Data(count: 12) + channel.counter.bigEndianData, key: channel.senc)
            guard let data = Self.unpad(Self.aesCBC(payload, key: channel.senc, iv: iv, encrypt: false)) else {
                self.channel = nil
                return Data([0x69, 0x82])
            }
            if !data.isEmpty {
                clear += Data([UInt8(data.count)]) + data
            }
        }

        inSecureDispatch = true
        let response = dispatch(clear)
        inSecureDispatch = false
        // Dispatching a SELECT ends the channel.
        guard self.channel != nil else { return response }

        let status = response.suffix(2)
        let data = response.dropLast(2)
        var wrapped = Data()
        if !data.isEmpty {
            let iv = Self.aesECB(Data([0x80]) + Data(count: 11) + channel.counter.bigEndianData, key: channel.senc)
            let encrypted = Self.aesCBC(Self.pad(data), key: channel.senc, iv: iv, encrypt: true)
            wrapped = encrypted + Self.cmac(key: channel.srmac, data: channel.macChain + encrypted + status).prefix(8)
        }
        channel.counter += 1
        self.channel = channel
        return wrapped + status
    }

    // MARK: Security Domain applet

    /// GET DATA on the Security Domain. Only the key information is answered.
    func securityDomainData(tag: UInt16) -> Data {
        guard tag == 0xE0 else { return Data([0x6A, 0x88]) }
        var records = Data()
        for kvn in keySets.keys.sorted() {
            for kid: UInt8 in 1...3 {
                records += TKBERTLVRecord(tag: 0xC0, value: Data([kid, kvn, 0x88, 0x10])).data
            }
        }
        return records + Data([0x90, 0x00])
    }

    /// PUT KEY: adds an SCP03 set wrapped under the channel's key-encryption key. The first set
    /// added to a card with the factory set displaces it, as on a YubiKey.
    func putKey(replacing: UInt8, kid: UInt8, command: Data) -> Data {
        guard let channel else { return Data([0x69, 0x82]) }
        guard kid == 0x81, command.count == 1 + 3 * 22, let kvn = command.first, kvn != 0 else {
            return Data([0x6A, 0x80])
        }
        var keys: [Data] = []
        var checks = Data([kvn])
        var rest = command.dropFirst()
        for _ in 0..<3 {
            guard rest.prefix(2) == Data([0x88, 0x10]) else { return Data([0x6A, 0x80]) }
            let key = Self.aesCBC(rest.dropFirst(2).prefix(16), key: channel.dek, iv: Data(count: 16), encrypt: false)
            rest = rest.dropFirst(18)
            guard rest.first == 3 else { return Data([0x6A, 0x80]) }
            let check = Self.aesECB(Data(repeating: 0x01, count: 16), key: key).prefix(3)
            guard rest.dropFirst().prefix(3) == check else { return Data([0x6A, 0x80]) }
            rest = rest.dropFirst(4)
            keys.append(key)
            checks += check
        }
        if replacing == 0 {
            keySets[Self.factoryKeyVersion] = nil
            guard keySets[kvn] == nil else { return Data([0x6A, 0x80]) }
            guard keySets.count < 3 else { return Data([0x6A, 0x84]) }
        } else {
            guard keySets[replacing] != nil else { return Data([0x6A, 0x88]) }
            keySets[replacing] = nil
        }
        keySets[kvn] = ChannelKeySet(enc: keys[0], mac: keys[1], dek: keys[2])
        return checks + Data([0x90, 0x00])
    }

    /// DELETE KEY: removes the set with the given key version. Deleting the last one needs
    /// `deleteLast`, and leaves the factory set in its place.
    func deleteKey(deleteLast: Bool, command: Data) -> Data {
        guard channel != nil else { return Data([0x69, 0x82]) }
        guard let records = TKBERTLVRecord.sequenceOfRecords(from: command),
            let kvn = records.first(where: { $0.tag == 0xD2 })?.value.first
        else { return Data([0x6A, 0x80]) }
        guard keySets[kvn] != nil else { return Data([0x6A, 0x88]) }
        if keySets.count == 1 {
            guard deleteLast else { return Data([0x69, 0x85]) }
            keySets = [Self.factoryKeyVersion: Self.factoryChannelKeys]
        } else {
            keySets[kvn] = nil
        }
        return Data([0x90, 0x00])
    }

    // MARK: Crypto

    /// The SCP03 key derivation: a one-block counter-mode KDF with AES-CMAC.
    static func derive(key: Data, t: UInt8, context: Data, bits: UInt16) -> Data {
        var input = Data(count: 11)
        input.append(t)
        input.append(0)
        input.append(contentsOf: withUnsafeBytes(of: bits.bigEndian) { Data($0) })
        input.append(1)
        input.append(context)
        return cmac(key: key, data: input).prefix(Int(bits / 8))
    }

    static func cmac(key: Data, data: Data) -> Data {
        func doubled(_ block: Data) -> Data {
            var out = Data(count: 16)
            var carry: UInt8 = 0
            for index in stride(from: 15, through: 0, by: -1) {
                out[index] = (block[index] << 1) | carry
                carry = block[index] >> 7
            }
            if block[0] & 0x80 != 0 { out[15] ^= 0x87 }
            return out
        }
        let subkey1 = doubled(aesECB(Data(count: 16), key: key))
        let subkey2 = doubled(subkey1)

        var last: Data
        var head: Data
        if !data.isEmpty, data.count % 16 == 0 {
            head = data.dropLast(16)
            last = Data(zip(data.suffix(16), subkey1).map(^))
        } else {
            head = data.prefix(data.count - data.count % 16)
            last = Data(zip(pad(data.suffix(data.count % 16)), subkey2).map(^))
        }
        return aesCBC(head + last, key: key, iv: Data(count: 16), encrypt: true).suffix(16)
    }

    static func pad(_ data: Data) -> Data {
        var padded = data + Data([0x80])
        padded += Data(count: (16 - padded.count % 16) % 16)
        return padded
    }

    static func unpad(_ data: Data) -> Data? {
        guard let end = data.lastIndex(where: { $0 != 0 }), data[end] == 0x80 else { return nil }
        return data.prefix(upTo: end)
    }

    static func aesCBC(_ data: Data, key: Data, iv: Data, encrypt: Bool) -> Data {
        var out = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let status = key.withUnsafeBytes { key in
            iv.withUnsafeBytes { iv in
                data.withUnsafeBytes { input in
                    CCCrypt(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), 0,
                        key.baseAddress, key.count, iv.baseAddress,
                        input.baseAddress, input.count, &out, out.count, &moved
                    )
                }
            }
        }
        precondition(status == kCCSuccess)
        return Data(out.prefix(moved))
    }
}

extension UInt32 {
    fileprivate var bigEndianData: Data {
        withUnsafeBytes(of: bigEndian) { Data($0) }
    }
}

/// In-memory key set store that records what was done to it.
final class FakeChannelKeyStore: ChannelKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var sets: [UInt: ChannelKeySet]

    init(sets: [UInt: ChannelKeySet] = [:]) {
        self.sets = sets
    }

    func save(_ keys: ChannelKeySet, serial: UInt) throws {
        lock.withLock { sets[serial] = keys }
    }

    func keys(serial: UInt) throws -> ChannelKeySet? {
        lock.withLock { sets[serial] }
    }

    func delete(serial: UInt) throws {
        lock.withLock { sets[serial] = nil }
    }
}

/// In-memory management key store.
final class FakeManagementKeyStore: ManagementKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [UInt: Data]

    init(keys: [UInt: Data] = [:]) {
        self.keys = keys
    }

    func save(_ key: Data, serial: UInt) throws {
        lock.withLock { keys[serial] = key }
    }

    func key(serial: UInt) throws -> Data? {
        lock.withLock { keys[serial] }
    }

    func delete(serial: UInt) throws {
        lock.withLock { keys[serial] = nil }
    }
}

final class FakeRelationshipStore: RelationshipStore, @unchecked Sendable {
    private let lock = NSLock()
    private var records: [UInt: RelationshipRecord]
    /// Thrown by every save while set.
    var saveError: Error?

    init(records: [UInt: RelationshipRecord] = [:]) {
        self.records = records
    }

    func save(_ record: RelationshipRecord, serial: UInt) throws {
        if let saveError { throw saveError }
        lock.withLock { records[serial] = record }
    }

    func record(serial: UInt) throws -> RelationshipRecord? {
        lock.withLock { records[serial] }
    }

    func all() throws -> [UInt: RelationshipRecord] {
        lock.withLock { records }
    }

    func delete(serial: UInt) throws {
        lock.withLock { records[serial] = nil }
    }
}

final class FakePUKStore: PUKStore, @unchecked Sendable {
    private let lock = NSLock()
    private var puks: [UInt: String]
    private(set) var reads = 0

    init(puks: [UInt: String] = [:]) {
        self.puks = puks
    }

    func save(_ puk: String, serial: UInt) throws {
        lock.withLock { puks[serial] = puk }
    }

    func exists(serial: UInt) -> Bool {
        lock.withLock { puks[serial] != nil }
    }

    func puk(serial: UInt, reason: String) throws -> String {
        try lock.withLock {
            reads += 1
            guard let puk = puks[serial] else { throw PINVaultError.notPaired }
            return puk
        }
    }

    func delete(serial: UInt) throws {
        lock.withLock { puks[serial] = nil }
    }
}

/// Stands in for reading the Security Domain's certificates: answers with the fake card's SCP11b
/// key, if it has one, as the real reader would after checking the chain.
struct FakeSecurityDomainKeyReader: SecurityDomainKeyReader {
    var isVerified = true

    func key(connection: any SmartCardConnection) async throws -> SecurityDomainKey? {
        guard let card = (connection as? FakeConnection)?.card, let point = await card.scp11PublicKey else { return nil }
        // Like the real reader, this leaves the Security Domain selected.
        _ = try await SecurityDomainSession.makeSession(connection: connection)
        return SecurityDomainKey(point: point, isVerified: isVerified)
    }
}

/// A certificate chain made with openssl for the tests, shaped like a YubiKey's: an authority, a
/// device certificate it signed, and under that the certificate of a Security Domain's P-256 key.
/// `other` is an authority that signed none of them. All are valid until 2126.
enum SecurityDomainFixture {
    static func der(_ base64: String) -> Data { Data(base64Encoded: base64, options: .ignoreUnknownCharacters)! }

    /// The private scalar of the key in `leaf`.
    static let leafKey = try! P256.KeyAgreement.PrivateKey(
        rawRepresentation: Data([
            0xc2, 0xad, 0xee, 0x17, 0x35, 0x1f, 0x3e, 0x8e, 0xaf, 0xb0, 0xc9, 0x1d, 0x0c, 0x09, 0x46, 0x32,
            0xd5, 0x38, 0x9d, 0xb1, 0x77, 0x5a, 0x86, 0x64, 0x04, 0x17, 0x97, 0xc0, 0x68, 0x42, 0x5c, 0xf0,
        ])
    )

    static let authority = der(
        """
        MIIBXzCCAQSgAwIBAgIJAJy4b4aewNcpMAoGCCqGSM49BAMCMCExHzAdBgNVBAMM
        FlRlc3QgU0QgQXR0ZXN0YXRpb24gQ0EwIBcNMjYxMTE0MTcwMjQ4WhgPMjEyNjEw
        MjExNzAyNDhaMCExHzAdBgNVBAMMFlRlc3QgU0QgQXR0ZXN0YXRpb24gQ0EwWTAT
        BgcqhkjOPQIBBggqhkjOPQMBBwNCAARdbC3HC88l/Uqf6i7X6ThQ8kwgwlBC0oO9
        CaboS4g+IAObZa6aV1UCP52L7X0+T4IvjXJ+fUo9vuGA4fE+kWMYoyMwITAPBgNV
        HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggqhkjOPQQDAgNJADBGAiEA
        /8aK7ef6Asm5WC5eo/GEbHMb5d1PKkg0V53Ge9/fh+YCIQCQ29iMJ4iinFZX+COr
        gYvMPygYv0BzHn72WYc28CA6ZQ==
        """
    )
    static let other = der(
        """
        MIIBSjCB8qADAgECAgkA5nAcrOT0BscwCgYIKoZIzj0EAwIwGDEWMBQGA1UEAwwN
        U29tZSBPdGhlciBDQTAgFw0yNjExMTQxNzAyNDhaGA8yMTI2MTAyMTE3MDI0OFow
        GDEWMBQGA1UEAwwNU29tZSBPdGhlciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
        A0IABARNVv1sf8i8+ey7/oMYOV7jEP1XSItlJx70+xtR/oEBOpiCELAtak+a6JxN
        E3dK/VYx1XzBhCNds7jofjtP14GjIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
        AQH/BAQDAgIEMAoGCCqGSM49BAMCA0cAMEQCIFd+JPvqU13mhkKWX8aZt3Gx7eTl
        aUGfC/8PBHeV+5bWAiBqu1u/+p0iUaB02UvZZRB0JbNlHDjfs2vKSQnABIqgJg==
        """
    )
    static let device = der(
        """
        MIIBYDCCAQegAwIBAgIJAK1hY2f2SOudMAkGByqGSM49BAEwITEfMB0GA1UEAwwW
        VGVzdCBTRCBBdHRlc3RhdGlvbiBDQTAgFw0yNjExMTQxNzAyNDhaGA8yMTI2MTAy
        MTE3MDI0OFowJTEjMCEGA1UEAwwaVGVzdCBTRCBBdHRlc3RhdGlvbiBEZXZpY2Uw
        WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQw7xi3koGDXEsgesjv1/SBUPcgh8Re
        OFymccMlxFy9Qhk0Hqoa+dWYo/tjF76vwielFHog218gHYGWa06kUb4HoyMwITAP
        BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAJBgcqhkjOPQQBA0gAMEUC
        IDB4WgtahLGXTn/BKrpZ47HqoCWRsKc4WiWBKlg5jD0vAiEAiabCnh90Fm431z/C
        f8Yet7KdtLJZ64Byzhd/x1xI0NA=
        """
    )
    static let leaf = der(
        """
        MIIBVTCB/KADAgECAgkArjqM5S7bCUMwCQYHKoZIzj0EATAlMSMwIQYDVQQDDBpU
        ZXN0IFNEIEF0dGVzdGF0aW9uIERldmljZTAgFw0yNjExMTQxNzAyNDhaGA8yMTI2
        MTAyMTE3MDI0OFowGTEXMBUGA1UEAwwOVGVzdCBTRCBTQ1AxMWIwWTATBgcqhkjO
        PQIBBggqhkjOPQMBBwNCAATFkRYRiNp3kqY7SGDVwgh6z74/fUwjhIDuKtCgH4nc
        9zUSvUav39Bo5/J12F7QN8fkWQ0lRoz/DdjO821WDFvkoyAwHjAMBgNVHRMBAf8E
        AjAAMA4GA1UdDwEB/wQEAwIDCDAJBgcqhkjOPQQBA0kAMEYCIQCabN0t/jPlD/XB
        5YpBQSYG/P6GTo81hcZm6Y5jXix7gQIhAJ7hkHk0kZcQHmNUsKiY84MYvtdAglMC
        l92rt2jSBI+i
        """
    )
}
