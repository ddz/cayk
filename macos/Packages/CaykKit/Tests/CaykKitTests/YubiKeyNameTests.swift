import Testing
import YubiKit

@testable import CaykKit

/// The names `ykman` gives the same devices, without the edition suffixes.
@Suite struct YubiKeyNameTests {
    private func name(
        _ formFactor: FormFactor,
        version: String = "5.7.1",
        nfc: Bool = false,
        fips: Bool = false,
        sky: Bool = false
    ) -> String {
        YubiKeyName.name(version: Version(version)!, formFactor: formFactor, hasNFC: nfc, isFIPS: fips, isSKY: sky)
    }

    @Test func series5FormFactors() {
        #expect(name(.usbAKeychain, nfc: true) == "YubiKey 5 NFC")
        #expect(name(.usbAKeychain) == "YubiKey 5A")
        #expect(name(.usbANano) == "YubiKey 5 Nano")
        #expect(name(.usbCKeychain) == "YubiKey 5C")
        #expect(name(.usbCKeychain, nfc: true) == "YubiKey 5C NFC")
        #expect(name(.usbCNano) == "YubiKey 5C Nano")
        #expect(name(.usbCLightning) == "YubiKey 5Ci")
    }

    @Test func bioAndFIPSWithoutEditionSuffixes() {
        #expect(name(.usbABio) == "YubiKey Bio")
        #expect(name(.usbCBio) == "YubiKey C Bio")
        #expect(name(.usbCNano, fips: true) == "YubiKey 5C Nano FIPS")
        #expect(name(.usbCKeychain, nfc: true, sky: true) == "Security Key C NFC")
    }

    @Test func olderSeries() {
        #expect(name(.usbAKeychain, version: "5.0.2", nfc: true) == "YubiKey Preview")
        #expect(name(.usbCKeychain, version: "5.2.1") == "YubiKey Preview")
        #expect(name(.unknown, version: "4.3.7") == "YubiKey 4")
        #expect(name(.unknown, version: "4.4.5", fips: true) == "YubiKey 4 FIPS")
        #expect(name(.unknown, version: "3.4.9") == "YubiKey NEO")
        #expect(name(.usbCKeychain, version: "0.0.1") == "YubiKey (0.0.1)")
    }

    /// The widest name has to fit the card's one line.
    @Test func namesStayShort() {
        for formFactor in [FormFactor.usbAKeychain, .usbANano, .usbCKeychain, .usbCNano, .usbCLightning, .usbABio, .usbCBio] {
            for nfc in [false, true] {
                #expect(name(formFactor, nfc: nfc, fips: true).count <= 20)
            }
        }
    }
}
