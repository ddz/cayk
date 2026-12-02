# Pinned certificates

The certificates Cayk trusts by itself, one to a file, in PEM. This is
the only copy: change a file here and both programs that pin it change
with it.

| File | Certificate | Used by |
| --- | --- | --- |
| `yubico-piv-root-ca-263751.pem` | Yubico PIV Root CA Serial 263751 | `caykd`, `cayk ca` |
| `yubico-piv-attestation-a-1.pem` | Yubico PIV Attestation A 1 | `caykd`, `cayk ca` |
| `yubico-piv-attestation-b-1.pem` | Yubico PIV Attestation B 1 | `caykd`, `cayk ca` |
| `yubico-piv-attestation-b2-1.pem` | Yubico PIV Attestation B2 1 | `caykd`, `cayk ca` |
| `yubico-sd-attestation-a-1.pem` | Yubico SD Attestation A 1 | `caykd` |
| `yubico-sd-attestation-b-1.pem` | Yubico SD Attestation B 1 | `caykd` |
| `yubico-sd-attestation-b2-1.pem` | Yubico SD Attestation B2 1 | `caykd` |
| `apple-app-attestation-root-ca.pem` | Apple App Attestation Root CA | `cayk ca` |

## How they are pulled in

- **`cayk ca`**, in Go: `certs.go` makes this folder a package that
  embeds the files, which `internal/userrequest` imports. Go embeds only
  files inside a package's own folder, which is why the package is here.
- **`caykd`**, in Swift:
  `apps/macos/Packages/CaykKit/Sources/CaykKit/Pinned` holds a link to
  each Yubico file, and the package compiles them into the binary
  (`.embedInCode` in `Package.swift`). A new file needs a new link
  there.

## Where they came from

**Yubico PIV Root CA Serial 263751** signs the certificate in a
YubiKey's slot F9 on firmware before 5.7.4. From
https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem.

**Yubico PIV Attestation A 1, B 1 and B2 1** sign it on newer firmware:
5.7.4 was the first seen here, and 5.7.1 has the older root. **Yubico SD
Attestation A 1, B 1 and B2 1** sign the certificates of a YubiKey's
Security Domain. All six are from
https://developers.yubico.com/PKI/yubico-intermediate.pem, the Security
Domain ones fetched on 2026-11-14 and the PIV ones on 2026-11-22. Each
chains through "Yubico Attestation Intermediate A 1" or "B 1" to "Yubico
Attestation Root 1" (https://developers.yubico.com/PKI/yubico-ca-1.pem),
which `openssl verify` confirmed on those days.

These are pinned, and not the root above them, so that only an
attestation of the right kind is accepted: the same root also signs the
authorities for FIDO and OpenPGP attestation, and a PIV authority's
certificates say nothing about a Security Domain key, nor the other way
round. A YubiKey does not hold them, so they could not be read from it
in any case.

**Apple App Attestation Root CA** is the root of an App Attest key's
certificate chain. From https://www.apple.com/certificateauthority/.

## SHA-256 fingerprints

| File | Fingerprint |
| --- | --- |
| `yubico-piv-root-ca-263751.pem` | `63:EC:E9:14:E5:4D:D8:79:15:F3:40:33:C8:5A:F4:C0:69:6B:A1:51:2F:8A:DD:66:CE:D7:38:33:12:07:B5:46` |
| `yubico-piv-attestation-a-1.pem` | `6D:E6:93:F0:53:76:F5:D8:CA:29:06:92:61:E1:C8:62:6C:75:D5:03:BD:2E:DB:FD:75:35:4C:AD:1F:72:28:70` |
| `yubico-piv-attestation-b-1.pem` | `2D:55:B7:99:8F:4E:42:56:9D:6D:8F:A3:82:B6:DC:77:D1:DA:CF:07:35:8B:19:70:11:63:89:29:22:B1:70:52` |
| `yubico-piv-attestation-b2-1.pem` | `0C:90:B7:D1:84:A3:6E:DF:50:A3:5F:9B:E9:35:F0:C5:68:9B:FD:CF:E5:BD:D0:73:36:6C:AF:B4:90:61:A4:40` |
| `yubico-sd-attestation-a-1.pem` | `D4:08:B2:84:25:DE:CD:EA:93:66:44:F7:4B:A4:60:A4:E9:53:B9:2A:86:B3:E3:35:6E:B3:6D:9C:C1:6C:36:8D` |
| `yubico-sd-attestation-b-1.pem` | `8F:30:BD:F4:AC:57:ED:79:75:EF:7C:74:AE:8D:6C:05:12:E6:78:D6:95:00:1B:7C:C7:81:B5:34:A0:DB:5D:FE` |
| `yubico-sd-attestation-b2-1.pem` | `97:6C:A9:2B:73:69:9B:89:61:F4:F8:DC:2F:BB:41:F1:99:DB:87:68:E6:B2:9C:DA:83:EA:3C:87:3C:8F:40:A5` |
| `apple-app-attestation-root-ca.pem` | `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32` |

Check one with:

```bash
openssl x509 -in internal/certs/yubico-piv-root-ca-263751.pem -noout -fingerprint -sha256
```
