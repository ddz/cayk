package tpmkey

import (
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// A TPM that has only what is listed, of curves and of hashes.
func having(properties ...uint32) func(tpm2.TPMCap, uint32) (bool, error) {
	return func(_ tpm2.TPMCap, property uint32) (bool, error) {
		for _, held := range properties {
			if held == property {
				return true, nil
			}
		}
		return false, nil
	}
}

func TestTheStrongestCurveIsOneTheTPMHasWithItsHash(t *testing.T) {
	const (
		p256, p384, p521       = uint32(tpm2.TPMECCNistP256), uint32(tpm2.TPMECCNistP384), uint32(tpm2.TPMECCNistP521)
		sha256, sha384, sha512 = uint32(tpm2.TPMAlgSHA256), uint32(tpm2.TPMAlgSHA384), uint32(tpm2.TPMAlgSHA512)
	)
	for name, test := range map[string]struct {
		has   []uint32
		curve tpm2.TPMECCCurve
		hash  tpm2.TPMAlgID
	}{
		"every curve":               {[]uint32{p256, p384, p521, sha256, sha384, sha512}, tpm2.TPMECCNistP521, tpm2.TPMAlgSHA512},
		"no P-521":                  {[]uint32{p256, p384, sha256, sha384, sha512}, tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384},
		"P-521 with no SHA-512":     {[]uint32{p256, p384, p521, sha256, sha384}, tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384},
		"P-384 with no SHA-384":     {[]uint32{p256, p384, sha256}, tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256},
		"P-256 alone, as most TPMs": {[]uint32{p256, sha256}, tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256},
	} {
		template, err := strongest(strengths, having(test.has...))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		parameters, err := template.Parameters.ECCDetail()
		if err != nil {
			t.Fatal(err)
		}
		scheme, err := parameters.Scheme.Details.ECDSA()
		if err != nil {
			t.Fatal(err)
		}
		if parameters.CurveID != test.curve || scheme.HashAlg != test.hash {
			t.Errorf("%s: the key is on curve %#x with hash %#x", name, parameters.CurveID, scheme.HashAlg)
		}
		// All else is as for any key.
		if template.ObjectAttributes != Template.ObjectAttributes {
			t.Errorf("%s: the key's attributes are not Template's", name)
		}
	}
	if _, err := strongest(strengths, having()); err == nil {
		t.Error("a TPM with no curve was given a template")
	}
}

// A host's key and a user's are on P-384 at most.
func TestThePreferredCurveIsP384WhereTheTPMHasIt(t *testing.T) {
	const (
		p256, p384, p521       = uint32(tpm2.TPMECCNistP256), uint32(tpm2.TPMECCNistP384), uint32(tpm2.TPMECCNistP521)
		sha256, sha384, sha512 = uint32(tpm2.TPMAlgSHA256), uint32(tpm2.TPMAlgSHA384), uint32(tpm2.TPMAlgSHA512)
	)
	for name, test := range map[string]struct {
		has   []uint32
		curve tpm2.TPMECCCurve
	}{
		"every curve":           {[]uint32{p256, p384, p521, sha256, sha384, sha512}, tpm2.TPMECCNistP384},
		"P-384 with no SHA-384": {[]uint32{p256, p384, sha256}, tpm2.TPMECCNistP256},
		"P-256 alone":           {[]uint32{p256, sha256}, tpm2.TPMECCNistP256},
	} {
		template, err := strongest(strengths[1:], having(test.has...))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if parameters, err := template.Parameters.ECCDetail(); err != nil || parameters.CurveID != test.curve {
			t.Errorf("%s: the key is on curve %#x: %v", name, parameters.CurveID, err)
		}
	}
}
