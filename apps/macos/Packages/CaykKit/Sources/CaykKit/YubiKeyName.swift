import YubiKit

/// The product name of a YubiKey, "YubiKey 5C Nano", from what its Management applet reports.
///
/// The rules are those of Yubico's own `ykman` (`yubikit/support.py`, `get_name`), cut down to
/// fit a menu card: the edition suffixes are dropped, and so are the branches for keys without a
/// PIV applet, which Cayk never sees. FIPS stays, since a FIPS key is a different product.
public enum YubiKeyName {
    public static func name(for info: DeviceInfo) -> String {
        name(
            version: info.version,
            formFactor: info.formFactor,
            hasNFC: info.hasTransport(.nfc),
            isFIPS: info.isFIPS,
            isSKY: info.isSKY
        )
    }

    static func name(
        version: Version,
        formFactor: FormFactor,
        hasNFC: Bool,
        isFIPS: Bool,
        isSKY: Bool = false
    ) -> String {
        switch version.major {
        case 0: return "YubiKey (\(version))"
        case 1, 2: return "YubiKey"
        case 3: return "YubiKey NEO"
        case 4: return isFIPS ? "YubiKey 4 FIPS" : "YubiKey 4"
        default: break
        }

        if isPreview(version) {
            return "YubiKey Preview"
        }
        guard version >= Version("5.1.0")! else { return "YubiKey" }

        let isNano = formFactor == .usbANano || formFactor == .usbCNano
        let isBio = formFactor == .usbABio || formFactor == .usbCBio
        // Not the Lightning key, which is "Ci".
        let isC = formFactor == .usbCKeychain || formFactor == .usbCNano || formFactor == .usbCBio

        var parts: [String] = isSKY ? ["Security Key"] : ["YubiKey"]
        if !isSKY, !isBio {
            parts.append("5")
        }

        if isC {
            parts.append("C")
        } else if formFactor == .usbCLightning {
            parts.append("Ci")
        }

        if isNano {
            parts.append("Nano")
        } else if hasNFC {
            parts.append("NFC")
        } else if formFactor == .usbAKeychain {
            // Only the keychain without NFC is called 5A.
            parts.append("A")
        } else if isBio {
            parts.append("Bio")
        }

        if isFIPS {
            parts.append("FIPS")
        }

        return parts.joined(separator: " ")
            .replacingOccurrences(of: "5 C", with: "5C")
            .replacingOccurrences(of: "5 A", with: "5A")
    }

    /// Firmware that shipped before a series was named.
    private static func isPreview(_ version: Version) -> Bool {
        let ranges = [("5.0.0", "5.1.0"), ("5.2.0", "5.2.3"), ("5.5.0", "5.5.2")]
        return ranges.contains { start, end in
            Version(start)! <= version && version < Version(end)!
        }
    }
}
