// Package certs holds the certificates Cayk trusts by itself: the authorities a YubiKey's
// attestations chain to and the root of Apple's App Attest. README.md says where each came from
// and gives its fingerprint.
//
// The certificate authority around it reads them from here, and caykd compiles the same files in
// through links in macos/Packages/CaykKit/Sources/CaykKit/Pinned.
package certs

import _ "embed"

// Yubico PIV Root CA Serial 263751, which signs the certificate in a YubiKey's slot F9 on
// firmware before 5.7.4.
//
//go:embed yubico-piv-root-ca-263751.pem
var yubicoPIVRootCA []byte

// Yubico PIV Attestation A 1, B 1 and B2 1, which sign it from firmware 5.7.4.
//
//go:embed yubico-piv-attestation-a-1.pem
var yubicoPIVAttestationA1 []byte

//go:embed yubico-piv-attestation-b-1.pem
var yubicoPIVAttestationB1 []byte

//go:embed yubico-piv-attestation-b2-1.pem
var yubicoPIVAttestationB21 []byte

//go:embed apple-app-attestation-root-ca.pem
var appleAppAttestationRootCA []byte

// YubicoPIVAuthorities are the authorities that sign the certificate in a YubiKey's slot F9, in
// PEM. The last three are pinned in place of Yubico Attestation Root 1 above them, which also
// signs authorities that attest no PIV key.
func YubicoPIVAuthorities() [][]byte {
	return [][]byte{yubicoPIVRootCA, yubicoPIVAttestationA1, yubicoPIVAttestationB1, yubicoPIVAttestationB21}
}

// AppleAppAttestationRootCA is the root of an App Attest key's certificate chain, in PEM.
func AppleAppAttestationRootCA() []byte {
	return appleAppAttestationRootCA
}
