// Package certs holds the certificates Cayk trusts by itself: the
// authorities a YubiKey's attestations chain to and the root of Apple's
// App Attest. README.md says where each came from and gives its
// fingerprint.
//
// cayk ca reads them from here, and caykd compiles the same files in
// through links in apps/macos/Packages/CaykKit/Sources/CaykKit/Pinned.
package certs

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
)

// Yubico PIV Root CA Serial 263751, which signs the certificate in a
// YubiKey's slot F9 on firmware before 5.7.4.
//
//go:embed yubico-piv-root-ca-263751.pem
var yubicoPIVRootCA []byte

// Yubico PIV Attestation A 1, B 1 and B2 1, which sign it from firmware
// 5.7.4.
//
//go:embed yubico-piv-attestation-a-1.pem
var yubicoPIVAttestationA1 []byte

//go:embed yubico-piv-attestation-b-1.pem
var yubicoPIVAttestationB1 []byte

//go:embed yubico-piv-attestation-b2-1.pem
var yubicoPIVAttestationB21 []byte

//go:embed apple-app-attestation-root-ca.pem
var appleAppAttestationRootCA []byte

// YubicoPIVAuthorities are the authorities that sign the certificate in
// a YubiKey's slot F9, in PEM. The last three are pinned in place of
// Yubico Attestation Root 1 above them, which also signs authorities
// that attest no PIV key.
func YubicoPIVAuthorities() [][]byte {
	return [][]byte{yubicoPIVRootCA, yubicoPIVAttestationA1, yubicoPIVAttestationB1, yubicoPIVAttestationB21}
}

// AppleAppAttestationRootCA is the root of an App Attest key's
// certificate chain, in PEM.
func AppleAppAttestationRootCA() []byte {
	return appleAppAttestationRootCA
}

// Parse reads every certificate in a PEM file, which must hold at least
// one and nothing else.
func Parse(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %s is where a certificate should be", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, errors.New("something that is not a certificate follows the certificates")
	}
	if len(certificates) == 0 {
		return nil, errors.New("no certificates")
	}
	return certificates, nil
}
