import Foundation
import Security
import Testing

@testable import CaykKit

/// Builds the smallest DER certificate shape `AttestedProperties` reads.
private func certificate(extensions: [(arc: UInt8, value: [UInt8])], critical: Bool = false) -> Data {
    func tlv(_ tag: UInt8, _ value: [UInt8]) -> [UInt8] {
        precondition(value.count < 0x8000)
        let length: [UInt8] =
            value.count < 0x80
            ? [UInt8(value.count)]
            : [0x82, UInt8(value.count >> 8), UInt8(value.count & 0xFF)]
        return [tag] + length + value
    }
    let prefix: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03]
    let items = extensions.flatMap { item -> [UInt8] in
        let flag = critical ? tlv(0x01, [0xFF]) : []
        return tlv(0x30, tlv(0x06, prefix + [item.arc]) + flag + tlv(0x04, item.value))
    }
    let tbs = tlv(0x30, tlv(0x02, [0x01]) + tlv(0xA3, tlv(0x30, items)))
    return Data(tlv(0x30, tbs + tlv(0x30, [0x05, 0x00]) + tlv(0x03, [0x00])))
}

private let impostorRoot = """
MIIBRjCB7gIJAJ/fspLl3+z8MAoGCCqGSM49BAMCMCsxKTAnBgNVBAMMIFl1Ymlj
byBQSVYgUm9vdCBDQSBTZXJpYWwgMjYzNzUxMCAXDTI2MTEwMTE4MDgxMloYDzIx
MjYxMDA4MTgwODEyWjArMSkwJwYDVQQDDCBZdWJpY28gUElWIFJvb3QgQ0EgU2Vy
aWFsIDI2Mzc1MTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLloRhhgrWyRUaHi
uKdCpfI8CaSmt3OiQ4IFHS6nkSU2rZpVmaxLrAff56poxqvbmeAUTHDhNk4vwlGd
wh71Iv0wCgYIKoZIzj0EAwIDRwAwRAIgHcJeY+86yOf4v3BjMG8ECUldUxUUl1RN
HIY22KmWmCACIH1Pt2R1mvytBg4NXGCjGjI3OLTsxsI8vWTOKCF9JuyL
"""

@Suite struct AttestedPropertiesTests {
    private let serial: (arc: UInt8, value: [UInt8]) = (7, [0x02, 0x04, 0x01, 0xEA, 0x3C, 0x75])
    private let policy: (arc: UInt8, value: [UInt8]) = (8, [0x02, 0x03])

    @Test func readsSerialAndPolicies() throws {
        let attested = try #require(AttestedProperties(certificate: certificate(extensions: [serial, policy])))

        #expect(attested.serial == 32_128_117)
        #expect(attested.pinPolicy == 2)
        #expect(attested.touchPolicy == 3)
    }

    @Test func readsCriticalExtensions() throws {
        let der = certificate(extensions: [serial, policy], critical: true)
        #expect(AttestedProperties(certificate: der)?.serial == 32_128_117)
    }

    @Test func ignoresOtherYubicoExtensions() {
        let der = certificate(extensions: [(3, [5, 7, 1]), serial, policy, (9, [0x04])])
        #expect(AttestedProperties(certificate: der)?.touchPolicy == 3)
    }

    @Test func serialWithLeadingZeroByte() {
        // DER prefixes a zero when the top bit of the value is set.
        let high: (arc: UInt8, value: [UInt8]) = (7, [0x02, 0x05, 0x00, 0xF0, 0x00, 0x00, 0x01])
        #expect(AttestedProperties(certificate: certificate(extensions: [high, policy]))?.serial == 0xF000_0001)
    }

    @Test func missingExtensionsAreRejected() {
        #expect(AttestedProperties(certificate: certificate(extensions: [serial])) == nil)
        #expect(AttestedProperties(certificate: certificate(extensions: [policy])) == nil)
    }

    @Test func malformedInputIsRejected() {
        #expect(AttestedProperties(certificate: Data()) == nil)
        #expect(AttestedProperties(certificate: Data([0x30, 0x7F, 0x00])) == nil)
        let shortPolicy: (arc: UInt8, value: [UInt8]) = (8, [0x02])
        #expect(AttestedProperties(certificate: certificate(extensions: [serial, shortPolicy])) == nil)
    }

    @Test func pinnedRootParses() {
        #expect(SecCertificateCreateWithData(nil, YubicoPIVRoot.der as CFData) != nil)
    }

    @Test func pinnedAuthoritiesParse() {
        for authority in YubicoPIVAttestationCAs.all {
            #expect(SecCertificateCreateWithData(nil, authority as CFData) != nil)
        }
    }

    /// Firmware 5.7.4 chains to "Yubico PIV Attestation B 1", not to the root of earlier firmware.
    @Test func firmware574AttestationChains() {
        #expect(
            YubicoKeyAttestor.chainsToYubicoRoot(
                leaf: Firmware574Attestation.slot9A,
                intermediate: Firmware574Attestation.intermediate
            )
        )
        let attested = AttestedProperties(certificate: Firmware574Attestation.slot9A)
        #expect(attested?.serial == 33_924_476)
    }

    /// An authority Yubico's newer root signed for something other than PIV is no anchor.
    @Test func securityDomainAuthorityDoesNotAnchorPIV() {
        #expect(
            !YubicoSecurityDomainKeyReader.chains(
                leaf: Firmware574Attestation.slot9A,
                intermediates: [Firmware574Attestation.intermediate],
                authorities: YubicoSecurityDomainCAs.all
            )
        )
    }

    /// The slot's certificate does not chain without the YubiKey's own, which signed it.
    @Test func firmware574AttestationNeedsItsIntermediate() {
        #expect(
            !YubicoKeyAttestor.chainsToYubicoRoot(
                leaf: Firmware574Attestation.slot9A,
                intermediate: YubicoPIVAttestationCAs.attestationB1
            )
        )
    }

    @Test func garbageCertificatesDoNotChain() {
        #expect(!YubicoKeyAttestor.chainsToYubicoRoot(leaf: Data([0x30]), intermediate: YubicoPIVRoot.der))
    }

    @Test func impostorRootDoesNotChain() throws {
        // Self-signed with the subject of the real Yubico root, but a different key.
        let impostor = try #require(Data(base64Encoded: impostorRoot, options: .ignoreUnknownCharacters))
        #expect(!YubicoKeyAttestor.chainsToYubicoRoot(leaf: impostor, intermediate: impostor))
    }
}
