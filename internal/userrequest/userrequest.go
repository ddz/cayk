// Package userrequest is the certificate request a user makes for an
// SSH key in a YubiKey's PIV slot, and the wrapped certificate a
// certificate authority answers one of them with.
//
// A request is a zip archive of an SSH public key and the YubiKey's
// attestation of it. One the Cayk app saves holds a third file, an App
// Attest assertion over that attestation, whose format is described
// with the app. One cayk user saves holds the two, and is answered with
// a wrapped certificate: the user certificate, encrypted with HPKE to
// the attested key, so that only the YubiKey opens it.
// docs/cayk-user.md describes both.
//
// cayk user makes requests and opens wrapped certificates. Verify and
// Wrap are the authority's half, and docs/certificate-authority.md says
// what Verify checks.
package userrequest

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ddz/cayk/internal/archive"
	"github.com/ddz/cayk/internal/certs"
)

// What a request's files end with, after the name they share, as in
// "yubikey-12345678-9A.pub".
const (
	PublicKeySuffix   = ".pub"
	AttestationSuffix = "-attestation.pem"
	AppAttestSuffix   = "-appattest.json"
)

// CertificateSuffix is what a wrapped certificate's encrypted file ends
// with. Its other file is the request's attestation, named as it was.
const CertificateSuffix = "-cert.hpke"

// WrappedCertificateSuffix is what a wrapped certificate's archive ends
// with, after the request's name.
const WrappedCertificateSuffix = "-cert.zip"

// What HPKE's info is, before the hash of the attestation file.
const wrapContext = "cayk-user-certificate-v1"

// Files are a request's files, as they were read.
type Files struct {
	// Name is the public key file's name without ".pub", as in
	// "yubikey-12345678-9A".
	Name string
	// PublicKey is the SSH public key, one line as ssh-keygen
	// writes it.
	PublicKey []byte
	// Attestation is the key's attestation certificate in PEM, then
	// the certificate from slot F9 that signed it.
	Attestation []byte
	// AppAttest is the App Attest file, and nil in a request from
	// cayk user.
	AppAttest []byte
}

// Write saves the request as an archive at location.
func (files *Files) Write(location string) error {
	contents := map[string][]byte{
		files.Name + PublicKeySuffix:   files.PublicKey,
		files.Name + AttestationSuffix: files.Attestation,
	}
	if files.AppAttest != nil {
		contents[files.Name+AppAttestSuffix] = files.AppAttest
	}
	return archive.Write(location, contents)
}

// Read reads a request from the zip archive at location.
func Read(location string) (*Files, error) {
	files, err := archive.Read(location)
	if err != nil {
		return nil, err
	}
	request := &Files{}
	name, contents, err := archive.Only(files, "public key (.pub)", PublicKeySuffix)
	if err != nil {
		return nil, err
	}
	request.Name, request.PublicKey = strings.TrimSuffix(name, PublicKeySuffix), contents
	if _, request.Attestation, err = archive.Only(files, "attestation (-attestation.pem)", AttestationSuffix); err != nil {
		return nil, err
	}
	// A request from cayk user has no App Attest file.
	for name := range files {
		if strings.HasSuffix(name, AppAttestSuffix) {
			if _, request.AppAttest, err = archive.Only(files, "App Attest file (-appattest.json)", AppAttestSuffix); err != nil {
				return nil, err
			}
			break
		}
	}
	return request, nil
}

// A WrappedCertificate is a wrapped certificate's two files.
type WrappedCertificate struct {
	// Name is the request's.
	Name string
	// Attestation is the request's attestation file, which says
	// which request this answers and which YubiKey opens it.
	Attestation []byte
	// Certificate is the user certificate, sealed with HPKE: the
	// encapsulated key, then the ciphertext.
	Certificate []byte
}

// Write saves the wrapped certificate as an archive at location.
func (wrapped *WrappedCertificate) Write(location string) error {
	return archive.Write(location, map[string][]byte{
		wrapped.Name + AttestationSuffix: wrapped.Attestation,
		wrapped.Name + CertificateSuffix: wrapped.Certificate,
	})
}

// ReadWrappedCertificate reads a wrapped certificate from the archive
// at location.
func ReadWrappedCertificate(location string) (*WrappedCertificate, error) {
	files, err := archive.Read(location)
	if err != nil {
		return nil, err
	}
	wrapped := &WrappedCertificate{}
	name, contents, err := archive.Only(files, "encrypted certificate (-cert.hpke)", CertificateSuffix)
	if err != nil {
		return nil, err
	}
	wrapped.Name, wrapped.Certificate = strings.TrimSuffix(name, CertificateSuffix), contents
	if _, wrapped.Attestation, err = archive.Only(files, "attestation (-attestation.pem)", AttestationSuffix); err != nil {
		return nil, err
	}
	return wrapped, nil
}

// An Attested key is what a YubiKey's attestation of a slot says, as it
// is read and before anyone's signature on it is checked.
type Attested struct {
	// Key is the key in the slot.
	Key crypto.PublicKey
	// YubiKeySerial is the YubiKey's serial number.
	YubiKeySerial uint64
	// PINPolicy and TouchPolicy are the slot's, as Yubico numbers
	// them: for the PIN, 1 is never, 2 once and 3 always.
	PINPolicy, TouchPolicy byte
}

// ReadAttestation reads what an attestation file says of its key. It
// checks no signature: Verify does.
func ReadAttestation(attestation []byte) (*Attested, error) {
	certificates, err := certs.Parse(attestation)
	if err != nil {
		return nil, fmt.Errorf("the attestation file holds no certificates: %v", err)
	}
	if len(certificates) != 2 {
		return nil, fmt.Errorf("the attestation file holds %d certificates, not 2", len(certificates))
	}
	return readSlot(certificates[0])
}

// readSlot reads a slot's attestation certificate.
func readSlot(slot *x509.Certificate) (*Attested, error) {
	serial := extension(slot, yubicoExtensions+".7")
	policy := extension(slot, yubicoExtensions+".8")
	if serial == nil || policy == nil {
		return nil, errors.New("the attestation lacks Yubico's serial number or policy extension")
	}
	var number *big.Int
	if rest, err := asn1.Unmarshal(serial, &number); err != nil || len(rest) != 0 || !number.IsUint64() {
		return nil, errors.New("the serial number extension is malformed")
	}
	if len(policy) != 2 {
		return nil, errors.New("the policy extension is malformed")
	}
	return &Attested{Key: slot.PublicKey, YubiKeySerial: number.Uint64(), PINPolicy: policy[0], TouchPolicy: policy[1]}, nil
}

// recipient is the key a certificate is wrapped for, as ECDH has it. A
// key on P-256 or P-384 does both ECDSA, for SSH, and ECDH, for this.
// An RSA key has no part in HPKE, and a YubiKey's Ed25519 key only
// signs.
func recipient(key crypto.PublicKey) (*ecdh.PublicKey, error) {
	refused := errors.New("a certificate is wrapped only for a key on P-256 or P-384, which this key is not")
	public, isEC := key.(*ecdsa.PublicKey)
	if !isEC {
		return nil, refused
	}
	point, err := public.ECDH()
	if err != nil || (point.Curve() != ecdh.P256() && point.Curve() != ecdh.P384()) {
		return nil, refused
	}
	return point, nil
}

// CanWrap says whether a certificate can be wrapped for key, and why
// not when it can't.
func CanWrap(key crypto.PublicKey) error {
	_, err := recipient(key)
	return err
}

// The rest of HPKE's suite, after the KEM that the key's curve
// chooses: the hash of that curve's KEM, and AES-256-GCM.
func suite(curve ecdh.Curve) (hpke.KDF, hpke.AEAD) {
	if curve == ecdh.P384() {
		return hpke.HKDFSHA384(), hpke.AES256GCM()
	}
	return hpke.HKDFSHA256(), hpke.AES256GCM()
}

// info ties a wrapped certificate to the request it answers.
func info(attestation []byte) []byte {
	sum := sha256.Sum256(attestation)
	return append([]byte(wrapContext+"\x00"), sum[:]...)
}

// Wrap seals a certificate for the key a verified request attests, so
// that only the YubiKey that holds the key opens it.
func Wrap(files *Files, facts *Facts, certificate []byte) (*WrappedCertificate, error) {
	point, err := recipient(facts.attested)
	if err != nil {
		return nil, err
	}
	public, err := hpke.NewDHKEMPublicKey(point)
	if err != nil {
		return nil, err
	}
	kdf, aead := suite(point.Curve())
	sealed, err := hpke.Seal(public, kdf, aead, info(files.Attestation), certificate)
	if err != nil {
		return nil, err
	}
	return &WrappedCertificate{Name: files.Name, Attestation: files.Attestation, Certificate: sealed}, nil
}

// A hardwareKey is a private key that is somewhere it can't leave, by
// its public key and the one thing it does here.
type hardwareKey struct {
	public   *ecdh.PublicKey
	exchange func(*ecdh.PublicKey) ([]byte, error)
}

func (key hardwareKey) PublicKey() *ecdh.PublicKey { return key.public }
func (key hardwareKey) Curve() ecdh.Curve          { return key.public.Curve() }
func (key hardwareKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	return key.exchange(peer)
}

// Open opens a wrapped certificate with the private key of public,
// which exchange does ECDH with, as a YubiKey does for a key in a
// slot. It returns the certificate as the authority wrote its file.
func Open(wrapped *WrappedCertificate, public crypto.PublicKey, exchange func(*ecdh.PublicKey) ([]byte, error)) ([]byte, error) {
	point, err := recipient(public)
	if err != nil {
		return nil, err
	}
	private, err := hpke.NewDHKEMPrivateKey(hardwareKey{public: point, exchange: exchange})
	if err != nil {
		return nil, err
	}
	kdf, aead := suite(point.Curve())
	return hpke.Open(private, kdf, aead, info(wrapped.Attestation), wrapped.Certificate)
}
