import Foundation

/// The certificate authorities that sign the certificates of a YubiKey's Security Domain, from
/// https://developers.yubico.com/PKI/yubico-intermediate.pem, fetched on 2026-11-14. Each chains
/// through "Yubico Attestation Intermediate A 1" or "B 1" to "Yubico Attestation Root 1"
/// (https://developers.yubico.com/PKI/yubico-ca-1.pem), which `openssl verify` confirmed that day.
///
/// These are pinned, and not the root, so that only a Security Domain certificate is accepted: the
/// same root also signs the authorities for PIV, FIDO and OpenPGP attestation, whose certificates
/// say nothing about a Security Domain key.
enum YubicoSecurityDomainCAs {
    static var all: [Data] { [attestationA1, attestationB1, attestationB21] }

    /// Yubico SD Attestation A 1. SHA-256 fingerprint:
    /// D4:08:B2:84:25:DE:CD:EA:93:66:44:F7:4B:A4:60:A4
    /// E9:53:B9:2A:86:B3:E3:35:6E:B3:6D:9C:C1:6C:36:8D
    static let attestationA1 = Data(
        base64Encoded: """
        MIIDiDCCAnCgAwIBAgIUctm9Z8Xoe5SV7zFyLdXA5uQkTGQwDQYJKoZIhvcNAQEL
        BQAwLjEsMCoGA1UEAwwjWXViaWNvIEF0dGVzdGF0aW9uIEludGVybWVkaWF0ZSBB
        IDEwIBcNMjQxMjAxMDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMCQxIjAgBgNVBAMM
        GVl1YmljbyBTRCBBdHRlc3RhdGlvbiBBIDEwggEiMA0GCSqGSIb3DQEBAQUAA4IB
        DwAwggEKAoIBAQCxuLwF/2S7Kjj5HheMgUV0dZn+5eBSXuyYaXp3vGpvqKi8zbD3
        qkKIB/E8OZC2ZDbd481EfoX3sLryaNkZi32zoieMSyRsZxJNr88VpFh5nqpJTSsg
        uSMkmuB5u42x7Ju3mvewffXVN+gWkZzrDPF+AqwHgLDgXfPcYcFJY12IifdHCqsV
        aOdVIcggCJxk8F+Ke+RSA4ac1xy7/k9PXHGXmGccN1ZIkV0c7A32lO9fdgVxH6NU
        i3YgoB9lBCI7lpzNEPEwj+vXOTBazZkFQ0qWr9AZrm5O3b2axAFND5yxtrcSljDd
        7EJMhDjLvw4A8u92KFB6fFnoPlMDf2iTnZ7JAgMBAAGjgaUwgaIwHQYDVR0OBBYE
        FFNCDtoWikRUfP2+7fCfZsme5BcyMBIGA1UdEwEB/wQIMAYBAf8CAQEwPAYDVR0g
        AQH/BDIwMDAOBgwqhkiG/GtkAAoCAR4wDgYMKoZIhvxrZAAKAgEyMA4GDCqGSIb8
        a2QACgIBCjAOBgNVHQ8BAf8EBAMCAQYwHwYDVR0jBBgwFoAUIChQIRukWlvoU8ud
        ncXk/Gwveh8wDQYJKoZIhvcNAQELBQADggEBABK4n+QsjaOW7P2kCyuajGxVz5ea
        EgL3ywGY43CKi0m0WzS+UR7EQrH4YMUvaGy3vWdUMgMPyEYJtgDg24WadtKR4F+G
        kXSH/XZ5H8hhDF82UkitQWzXWUKi5zh31Amiftbp2wxTDSNtz2aCwGXcuttuJmq/
        9po/JwKoQg/YvqmoYpQDIpFhhq3icfhWxBXz2/c1TCHFXtqhJCVlg4vU4ynZYq5g
        ek87LEme7c8u8oTibpQ7UcRFLhnof2FCXtuL86RDctiIlEeEFk95b92yj9hmzpE5
        M8AX+S2QRCxlFxCPlRYmJWnBIi0/nJzMsvIP/U1BK5XcI+ULWb7TbdWZwsw=
        """,
        options: .ignoreUnknownCharacters
    )!

    /// Yubico SD Attestation B 1. SHA-256 fingerprint:
    /// 8F:30:BD:F4:AC:57:ED:79:75:EF:7C:74:AE:8D:6C:05
    /// 12:E6:78:D6:95:00:1B:7C:C7:81:B5:34:A0:DB:5D:FE
    static let attestationB1 = Data(
        base64Encoded: """
        MIIDiDCCAnCgAwIBAgIUNMnXoUJn5ZzmbP5XTm5QMlSYunMwDQYJKoZIhvcNAQEL
        BQAwLjEsMCoGA1UEAwwjWXViaWNvIEF0dGVzdGF0aW9uIEludGVybWVkaWF0ZSBC
        IDEwIBcNMjQxMjAxMDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMCQxIjAgBgNVBAMM
        GVl1YmljbyBTRCBBdHRlc3RhdGlvbiBCIDEwggEiMA0GCSqGSIb3DQEBAQUAA4IB
        DwAwggEKAoIBAQDPplSmdu7IGPUL3x5BqXa1T2X/Ldrp72xovlExLQ1EclTPzJse
        7KX6+18eKbhVZZ6H06iaOYtHDnV/a/nI0YIhkxVKu+C9tJVoLsElCbvKEqGzuEkV
        45TH28cKXNItAZ0toEpCFYmM0TR7ZqQFIsZQclw3jMY5ot00JkLLG5m1qNSftJwe
        jlcO3XRwmiCBD1TAf1C0uBpQSQI+RmruaMJr2F0143ramCLPmRvqN6UvCUcCZ8un
        U0w7tVLXRz5Zj6sJOuoHsYAlxftZr2fcz5F7bHJXlBhRTuKgpkP0LA81Iaz1fF9I
        CyI70YP9AmIeYqf/KvME1AwPl+mcSkSHvmIvAgMBAAGjgaUwgaIwHQYDVR0OBBYE
        FM5bfqu8aCjdFhM6WwCMOj8YX4riMBIGA1UdEwEB/wQIMAYBAf8CAQEwPAYDVR0g
        AQH/BDIwMDAOBgwqhkiG/GtkAAoCAR4wDgYMKoZIhvxrZAAKAgEyMA4GDCqGSIb8
        a2QACgIBCjAOBgNVHQ8BAf8EBAMCAQYwHwYDVR0jBBgwFoAU6rdCkJ4Me2R621R8
        A7p8Tp/YoWEwDQYJKoZIhvcNAQELBQADggEBAI3BS49G+1CoO7DaqdGQkCPkrpBA
        SmPM6fT0B1kpDD+nFqt1CdmEWJ9rq1ms7CP1XiQeSWAkkbZN5RSifZvj5Wlj9cCM
        ek4Vx6a/4bNS5IqYdZliBWFVT5a3TWr/G9+kBaJ+xIzYkFY9/WJVnHLqIC/R4/9J
        9cIl+w5L5CeGd5WfJFsvYmrhggSvU9uX5I5RnKdK5lvnXNQXHYOZaGDeRb7StB55
        7MXa9HtCnMSPEEy6p4U3dBBfHAsEXkf4O5xxKg1XyI1EM4kx8GSoolTHf2WDE4K4
        CV2c5zRbvbtqF32mMnOVmA+7wzzBOLrt2FN5JBMNMXW+akbCO4b1Fx6bkNM=
        """,
        options: .ignoreUnknownCharacters
    )!

    /// Yubico SD Attestation B2 1. SHA-256 fingerprint:
    /// 97:6C:A9:2B:73:69:9B:89:61:F4:F8:DC:2F:BB:41:F1
    /// 99:DB:87:68:E6:B2:9C:DA:83:EA:3C:87:3C:8F:40:A5
    static let attestationB21 = Data(
        base64Encoded: """
        MIIDhTCCAm+gAwIBAgIUPoXIGLpJJOQTy1uCfvbVebgnahQwCwYJKoZIhvcNAQEL
        MC4xLDAqBgNVBAMMI1l1YmljbyBBdHRlc3RhdGlvbiBJbnRlcm1lZGlhdGUgQiAx
        MCAXDTI1MDgwMTAwMDAwMFoYDzk5OTkxMjMxMjM1OTU5WjAlMSMwIQYDVQQDDBpZ
        dWJpY28gU0QgQXR0ZXN0YXRpb24gQjIgMTCCASIwDQYJKoZIhvcNAQEBBQADggEP
        ADCCAQoCggEBAO0sqelPklvY6hfXtO0pDBS/gWVWzZuSzIxsVC6c1Dn8xyKBm+W8
        xnxGi6QmQATrdvbEhckvYju8Ncp0jyDEnd2c7K/wyWk9rSja7ZKRBBG+huDqXSnD
        e/6nWiBS6Jf492zUPCTT+FnYGaqGyQ57IBYgKHj1NbO/W9tmyhT344jLby2S3NM2
        wPAe+/WQkqLFofWEssgkHmBKsIDy0RDfCZjdSMN3Tuo1TLzRpTUmgd6ds4YooHTg
        cA2kPgbKFJLKgi6WGhze6XgqDOupfTGF224jaTycsupfoSrFOBbN3++FHiXTLsNm
        sWydAZ3Ja6g81dl8xHsKjMKK4KXWgH/+SYcCAwEAAaOBpTCBojAdBgNVHQ4EFgQU
        UOKU9Nsl5F/Snvx8j4ujwwRl9WEwEgYDVR0TAQH/BAgwBgEB/wIBATA8BgNVHSAB
        Af8EMjAwMA4GDCqGSIb8a2QACgIBHjAOBgwqhkiG/GtkAAoCATIwDgYMKoZIhvxr
        ZAAKAgEKMA4GA1UdDwEB/wQEAwIBBjAfBgNVHSMEGDAWgBTqt0KQngx7ZHrbVHwD
        unxOn9ihYTALBgkqhkiG9w0BAQsDggEBALQwGUCimQSdEF3UF8z9Ttr0IamaF/gf
        1KkSpjxRez6nX0LUHJg+GBrpl6G7cs4VxjDFhyFgR8bYuc+D0YWIGL6eslQZjz39
        D5cz/ab785cYsQSqnelto9b1M47PwAeZlDtfGzd1/9A7D8KlrlK6pd53Trt1vTx6
        1RRbm41gWLnBGMzUUEpHM/RlGpbi2XtvPql6p88L4A77PIZ2TzQ3RzrS4fI/y9cM
        6PEEh6uOaFFnTqkjafNHE5U1fZj6a+zJlgEn/ooIFLJsPqUWEDpoePKReVL8Uyl9
        Ul7JyG1uCaJZmGhrnRc6WHGvW2t2tJKUKuq3VbdV+MQcnuPPQxodQ98=
        """,
        options: .ignoreUnknownCharacters
    )!
}
