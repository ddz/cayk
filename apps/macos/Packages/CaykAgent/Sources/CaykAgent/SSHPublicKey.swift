import CryptoKit
import Foundation

public enum SSHPublicKeyError: Error, Equatable, Sendable {
    case unsupportedType(String)
    case malformed(String)
    /// The certificate's signature is bad, or made with an algorithm no CA may use.
    case invalidCertificate(String)
}

public enum ECDSACurve: String, CaseIterable, Hashable, Sendable {
    case p256 = "nistp256"
    case p384 = "nistp384"
    case p521 = "nistp521"

    public var keyType: String { "ecdsa-sha2-\(rawValue)" }

    public var coordinateLength: Int {
        switch self {
        case .p256: 32
        case .p384: 48
        case .p521: 66
        }
    }

    /// The curve whose uncompressed X9.63 points have `count` bytes.
    public init?(pointLength count: Int) {
        guard let curve = Self.allCases.first(where: { 1 + 2 * $0.coordinateLength == count }) else { return nil }
        self = curve
    }
}

/// A public key as the agent protocol carries it: a plain key, or a certificate over one.
public enum SSHPublicKey: Hashable, Sendable {
    /// Big-endian magnitudes, without leading zeros.
    case rsa(exponent: Data, modulus: Data)
    /// `point` is the uncompressed X9.63 encoding.
    case ecdsa(curve: ECDSACurve, point: Data)
    case ed25519(Data)
    indirect case certificate(SSHCertificate)

    static let rsaType = "ssh-rsa"
    static let ed25519Type = "ssh-ed25519"
    static let certificateSuffix = "-cert-v01@openssh.com"
    private static let ecdsaPrefix = "ecdsa-sha2-"

    public var keyType: String {
        switch self {
        case .rsa: Self.rsaType
        case .ecdsa(let curve, _): curve.keyType
        case .ed25519: Self.ed25519Type
        case .certificate(let certificate): certificate.publicKey.keyType + Self.certificateSuffix
        }
    }

    /// The key itself: a certificate's certified key, or the key.
    public var plain: SSHPublicKey {
        if case .certificate(let certificate) = self { return certificate.publicKey }
        return self
    }

    public var isCertificate: Bool {
        if case .certificate = self { return true }
        return false
    }

    public var blob: Data {
        if case .certificate(let certificate) = self { return certificate.blob }
        var writer = WireWriter()
        writer.text(keyType)
        writeFields(to: &writer)
        return writer.data
    }

    /// Parses a key or a certificate. A certificate is parsed as `sshkey_froms` parses it: its
    /// format is checked and its CA signature verified, so a certificate that parsed is genuine.
    public init(blob: Data) throws {
        var reader = WireReader(blob)
        let type = try reader.text()
        if type.hasSuffix(Self.certificateSuffix) {
            let baseType = String(type.dropLast(Self.certificateSuffix.count))
            self = .certificate(try SSHCertificate(blob: blob, keyType: baseType, reader: &reader))
        } else {
            self = try Self.readFields(type: type, from: &reader)
        }
        try reader.finish()
    }

    /// The fingerprint `ssh-keygen -l` shows, which is the certified key's for a certificate.
    public var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: plain.blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// The line `ssh-add -L` prints.
    public func authorizedKeysLine(comment: String) -> String {
        "\(keyType) \(blob.base64EncodedString()) \(comment)"
    }

    /// Whether `name`, a public key algorithm from a signature or userauth request, names this
    /// key's type: `rsa-sha2-256` names an RSA key, `rsa-sha2-256-cert-v01@openssh.com` an RSA
    /// certificate.
    public func isNamed(by name: String) -> Bool {
        var name = name
        var isCertificate = false
        if name.hasSuffix(Self.certificateSuffix) {
            isCertificate = true
            name = String(name.dropLast(Self.certificateSuffix.count))
        }
        guard isCertificate == self.isCertificate else { return false }
        switch plain {
        case .rsa: return [Self.rsaType, "rsa-sha2-256", "rsa-sha2-512"].contains(name)
        case .ecdsa(let curve, _): return name == curve.keyType
        case .ed25519: return name == Self.ed25519Type
        case .certificate: return false
        }
    }

    /// Reads the fields that follow a plain key's type, which a certificate shares.
    static func readFields(type: String, from reader: inout WireReader) throws -> SSHPublicKey {
        switch type {
        case rsaType:
            let exponent = try reader.mpint()
            let modulus = try reader.mpint()
            guard !exponent.isEmpty, !modulus.isEmpty else { throw SSHPublicKeyError.malformed("zero RSA parameter") }
            return .rsa(exponent: exponent, modulus: modulus)
        case ed25519Type:
            let key = try reader.string()
            guard key.count == 32 else { throw SSHPublicKeyError.malformed("Ed25519 key of \(key.count) bytes") }
            return .ed25519(key)
        default:
            guard type.hasPrefix(ecdsaPrefix), let curve = ECDSACurve(rawValue: String(type.dropFirst(ecdsaPrefix.count)))
            else { throw SSHPublicKeyError.unsupportedType(type) }
            guard try reader.text() == curve.rawValue else { throw SSHPublicKeyError.malformed("curve name") }
            let point = try reader.string()
            guard point.first == 4, ECDSACurve(pointLength: point.count) == curve else {
                throw SSHPublicKeyError.malformed("ECDSA point")
            }
            return .ecdsa(curve: curve, point: point)
        }
    }

    func writeFields(to writer: inout WireWriter) {
        switch self {
        case .rsa(let exponent, let modulus):
            writer.mpint(exponent)
            writer.mpint(modulus)
        case .ecdsa(let curve, let point):
            writer.text(curve.rawValue)
            writer.string(point)
        case .ed25519(let key):
            writer.string(key)
        case .certificate(let certificate):
            certificate.publicKey.writeFields(to: &writer)
        }
    }
}

/// An OpenSSH certificate (PROTOCOL.certkeys), parsed and verified.
public struct SSHCertificate: Hashable, Sendable {
    public enum Kind: UInt32, Sendable {
        case user = 1
        case host = 2
    }

    /// As `ssh-keygen` limits it.
    static let maxPrincipals = 256

    /// The certified key.
    public let publicKey: SSHPublicKey
    public let serial: UInt64
    public let kind: Kind
    public let keyID: String
    public let principals: [String]
    /// Seconds since 1970, inclusive.
    public let validAfter: UInt64
    /// Seconds since 1970, exclusive.
    public let validBefore: UInt64
    /// Encoded as received; a host certificate may not have any.
    public let criticalOptions: Data
    /// The CA key.
    public let signatureKey: SSHPublicKey
    public let signatureType: String
    /// The whole certificate, as the agent lists it.
    public let blob: Data

    /// Parses the fields after the key type, which `reader` has read from `blob`.
    init(blob: Data, keyType: String, reader: inout WireReader) throws {
        _ = try reader.string()  // nonce
        publicKey = try SSHPublicKey.readFields(type: keyType, from: &reader)
        serial = try reader.uint64()
        guard let kind = Kind(rawValue: try reader.uint32()) else { throw SSHPublicKeyError.malformed("certificate type") }
        self.kind = kind
        keyID = try reader.text()

        var principalReader = WireReader(try reader.string())
        var principals: [String] = []
        while !principalReader.isAtEnd {
            guard principals.count < Self.maxPrincipals else { throw SSHPublicKeyError.malformed("too many principals") }
            principals.append(try principalReader.text())
        }
        self.principals = principals

        validAfter = try reader.uint64()
        validBefore = try reader.uint64()
        criticalOptions = try reader.string()
        let extensions = try reader.string()
        _ = try reader.string()  // reserved
        for section in [criticalOptions, extensions] {
            // Each is a list of name and data pairs.
            var pairs = WireReader(section)
            while !pairs.isAtEnd {
                _ = try pairs.string()
                _ = try pairs.string()
            }
        }

        signatureKey = try SSHPublicKey(blob: try reader.string())
        guard !signatureKey.isCertificate else { throw SSHPublicKeyError.invalidCertificate("CA is a certificate") }
        let signedLength = reader.offset
        let signature = try reader.string()
        guard let signatureType = SSHSignature.type(of: signature), SSHSignature.caSignatureTypes.contains(signatureType)
        else { throw SSHPublicKeyError.invalidCertificate("CA signature algorithm") }
        self.signatureType = signatureType
        self.blob = Data(blob)
        guard SSHSignature.verify(signature, over: blob.prefix(signedLength), with: signatureKey) else {
            throw SSHPublicKeyError.invalidCertificate("CA signature")
        }
    }

    /// Whether this is a valid host certificate for `hostname` at `now`, as
    /// `sshkey_cert_check_host` decides: the right kind, in its validity period, naming the host
    /// among its principals, with no critical options. Principals may hold `*` and `?`.
    public func isValidHostCertificate(for hostname: String, at now: Date) -> Bool {
        guard kind == .host, !principals.isEmpty, criticalOptions.isEmpty else { return false }
        let time = now.timeIntervalSince1970
        guard time >= 0 else { return false }
        let seconds = UInt64(time)
        guard seconds >= validAfter, seconds < validBefore else { return false }
        return principals.contains { Pattern.matches(hostname, pattern: $0) }
    }
}

/// OpenSSH's `match_pattern`: `*` matches any run of characters, `?` any one, case-sensitively.
enum Pattern {
    static func matches(_ string: String, pattern: String) -> Bool {
        matches(Array(string.utf8)[...], Array(pattern.utf8)[...])
    }

    private static func matches(_ s: ArraySlice<UInt8>, _ p: ArraySlice<UInt8>) -> Bool {
        var s = s
        var p = p
        while true {
            guard let head = p.first else { return s.isEmpty }
            if head == UInt8(ascii: "*") {
                p = p.drop { $0 == UInt8(ascii: "*") }
                guard let next = p.first else { return true }
                if next != UInt8(ascii: "?") && next != UInt8(ascii: "*") {
                    // A literal follows: try each place it occurs.
                    while let current = s.first {
                        if current == next, matches(s.dropFirst(), p.dropFirst()) { return true }
                        s = s.dropFirst()
                    }
                    return false
                }
                while !s.isEmpty {
                    if matches(s, p) { return true }
                    s = s.dropFirst()
                }
                return false
            }
            guard let current = s.first else { return false }
            if head != UInt8(ascii: "?") && head != current { return false }
            s = s.dropFirst()
            p = p.dropFirst()
        }
    }
}
