import Foundation

/// The PIV attestation of a YubiKey 5 Nano on firmware 5.7.4 (serial 33924476), read with
/// `ykman piv certificates export f9` and `ykman piv keys attest 9a` on 2026-11-22: what a
/// YubiKey under Yubico's newer authorities presents. Both are public certificates.
enum Firmware574Attestation {
    /// The certificate in slot F9, issued by "Yubico PIV Attestation B 1".
    static let intermediate = Data(
        base64Encoded: """
        MIIC9TCCAd2gAwIBAgIJAJXcF5k7Lbf8MA0GCSqGSIb3DQEBCwUAMCUxIzAhBgNV
        BAMMGll1YmljbyBQSVYgQXR0ZXN0YXRpb24gQiAxMCAXDTI0MTIwMTAwMDAwMFoY
        Dzk5OTkxMjMxMjM1OTU5WjAiMSAwHgYDVQQDDBdZdWJpS2V5IFBJViBBdHRlc3Rh
        dGlvbjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALfGsJlUJlSFW9U1
        LiPJe2J0HEy0wacxa53c0UEexr/ZtgmrIf/CVh8kqE4qpMs5igeyqxqZqLjdNqZZ
        mdYFfHJL6AKSppCcWYnaHN6rSj6OgBpidg9uaQlNx+03fXn7GJHQhWYgvTX9qczm
        fkqh2rh4a14Bg2ipgBePwwvPUidHSdqytfMgq+H1YzbouamXyHdcpW/OPPOeoTwv
        +X4fr3bldpwABqHDT/mM/znh16dhQu7QlPFgnG3rNK6ddCIdVuFs+LqYlU7Ute+f
        QbVp8FiravxczUb1GRRKMNkWGtA6m5P87zyAw8vUbnMlsflj6paHAwOpzXfAT4/G
        k65UhqUCAwEAAaMpMCcwEQYKKwYBBAGCxAoDAwQDBQcEMBIGA1UdEwEB/wQIMAYB
        Af8CAQAwDQYJKoZIhvcNAQELBQADggEBAEsyUM3GxUCWSHliTfcF9+r5BEILfR/5
        2cdpRfaJWSdW+/bHUffdGWRD6PckY3AQBpgap3zBgzE5yq2Kv3A1bnAFo6DHjPCn
        waos9hFm/YVidxjWvi0brHwKHHGGQdSmQzLAG7/aabpfaVfEurQDBBUoZAnBxdMP
        tLaS+HGhAVbTgyh9glZrfqZi/aoM57JB5yBZ8GCzUazN6CdE5TnEs+ooVQXfQNP2
        wNkM2IMOE/CNXa/UVp9s3JH7hloW/VNoynK5SlMrJ+acoehM3fDM4NgIpE+q8ei8
        +sjUk8NEdie+vPIEgpS8ZEGX1030kuRfw47GG4CJEN9fbB2jaqzU/Mg=
        """,
        options: .ignoreUnknownCharacters
    )!

    /// The attestation of the P-384 key in slot 9A, issued by the certificate in F9.
    static let slot9A = Data(
        base64Encoded: """
        MIICczCCAVugAwIBAgIQATvmr09boZCY1veNVv8g7TANBgkqhkiG9w0BAQsFADAi
        MSAwHgYDVQQDDBdZdWJpS2V5IFBJViBBdHRlc3RhdGlvbjAgFw0yNDEyMDEwMDAw
        MDBaGA85OTk5MTIzMTIzNTk1OVowJTEjMCEGA1UEAwwaWXViaUtleSBQSVYgQXR0
        ZXN0YXRpb24gOWEwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAThPShtuKkuldbq2sTJ
        Jl687kM++A27TGq4FOw5H7vw7IBPqW0yQSx6fbe2tW4Au6fyG+QAtOIY5auMaxdp
        0y5s6343WrbC2lgdybe3JD+ZU4s5UTfpef8oToUhB8a1hPujTjBMMBEGCisGAQQB
        gsQKAwMEAwUHBDAUBgorBgEEAYLECgMHBAYCBAIFpXwwEAYKKwYBBAGCxAoDCAQC
        AgIwDwYKKwYBBAGCxAoDCQQBAjANBgkqhkiG9w0BAQsFAAOCAQEAbctxXZxk5Mzr
        KNgXt0JOxaKXdy0CACtCbh+sPTzHww50orpFaUJHrO01F/XC5xIofnAX5oSjNHky
        ju/la7QnXeb7i4hfqyMk282Bqy2A4irQ/ELEsuO3LTgBbRXwe6ZxKoHETKTgzy5r
        VoSppO1z7J+sRODejJ16dlAB9WdTBpKdwAujbCLmAr7q3LrBdYywIbdF4AsE73qx
        kwbFY5O6XLvAoeADcmVWESU3RkJiVYq+6c79MHvPjVhsYG4Mh1UNXnd7mkxIwf1g
        QWUMlw4YzkayVXC4D6eAjGFpgintCgLZhHanudiYr159InBR34rwIrMPElClFCKC
        ImoHYgx17A==
        """,
        options: .ignoreUnknownCharacters
    )!
}
