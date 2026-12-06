// Package tpmattesttest is a made-up TPM maker for tests: an authority
// that certifies a simulated TPM's endorsement key, and puts the
// certificate where a TPM keeps one.
package tpmattesttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ddz/cayk/internal/tpmattest"
)

// A Maker is a TPM maker's authority, which certifies endorsement keys.
type Maker struct {
	Certificate *x509.Certificate
	Key         *ecdsa.PrivateKey
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// NewMaker makes a maker, whose authority signed itself.
func NewMaker(t testing.TB) *Maker {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Made-up TPM Maker Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	check(t, err)
	certificate, err := x509.ParseCertificate(der)
	check(t, err)
	return &Maker{Certificate: certificate, Key: key}
}

// Certify has the maker certify a TPM's endorsement key of a kind, and
// returns the certificate.
func (maker *Maker) Certify(t testing.TB, tpm transport.TPM, kind *tpmattest.EndorsementKind) *x509.Certificate {
	t.Helper()
	endorsement, err := tpmattest.EndorsementKey(tpm, kind)
	check(t, err)
	defer endorsement.Flush(tpm)
	key, err := tpm2.Pub(*endorsement.Public)
	check(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x5eed),
		Subject:      pkix.Name{CommonName: "Made-up TPM"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, maker.Certificate, key, maker.Key)
	check(t, err)
	certificate, err := x509.ParseCertificate(der)
	check(t, err)
	return certificate
}

// The most that is written to an NV index at a time, which every TPM
// allows.
const nvChunk = 512

// Store keeps a certificate in the TPM where its maker would, in an
// index larger than it.
func Store(t testing.TB, tpm transport.TPM, index tpm2.TPMHandle, certificate *x509.Certificate) {
	t.Helper()
	public := tpm2.TPMSNVPublic{
		NVIndex: index,
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			OwnerWrite: true,
			OwnerRead:  true,
			AuthRead:   true,
			NoDA:       true,
			NT:         tpm2.TPMNTOrdinary,
		},
		DataSize: uint16(len(certificate.Raw) + 40),
	}
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(public),
	}.Execute(tpm)
	check(t, err)
	name, err := tpm2.NVName(&public)
	check(t, err)
	contents := append(append([]byte{}, certificate.Raw...), bytes.Repeat([]byte{0xff}, 40)...)
	for offset := 0; offset < len(contents); offset += nvChunk {
		_, err := tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: *name},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: contents[offset:min(offset+nvChunk, len(contents))]},
			Offset:     uint16(offset),
		}.Execute(tpm)
		check(t, err)
	}
}

// CertifiedTPM has a new maker certify a TPM's ECC endorsement key and
// keeps the certificate in the TPM, as most tests want one.
func CertifiedTPM(t testing.TB, tpm transport.TPM) *Maker {
	t.Helper()
	maker := NewMaker(t)
	Store(t, tpm, tpmattest.ECCEndorsement.Certificate, maker.Certify(t, tpm, tpmattest.ECCEndorsement))
	return maker
}
