// Package userrequesttest makes certificate requests for tests, with
// authorities of its own standing in for Yubico and Apple.
package userrequesttest

import (
	"archive/zip"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/ssh"
)

// AppID is the App ID a request is made for unless a Spec names
// another.
const AppID = "TBB7ALYZ7D.org.theta44.cayk.daemon"

// Spec says how a made-up request differs from the usual one.
type Spec struct {
	// AppID is the App ID of the Cayk that made the request.
	AppID string
	// Development makes the App Attest key one from Apple's
	// development environment.
	Development bool
	// Key is the key in the YubiKey's slot. A P-256 key is made
	// when it is nil.
	Key crypto.Signer
	// NoAppAttest leaves out the App Attest file, as cayk user
	// does.
	NoAppAttest bool
	// KeyCertificateExpired dates Apple's certificate for the App
	// Attest key from ten days ago for three days, as a request's
	// is once it is a few days old.
	KeyCertificateExpired bool
}

// Request is a made-up request and the authorities it chains to.
type Request struct {
	Name        string
	PublicKey   []byte
	Attestation []byte
	AppAttest   []byte

	// YubiKey is the made-up YubiKey that attested the key.
	YubiKey *YubiKey
	// YubicoCA and AppleRoot are the made-up authorities, in PEM.
	YubicoCA  []byte
	AppleRoot []byte

	// AppAttestKey signs assertions, as the Secure Enclave would.
	AppAttestKey *ecdsa.PrivateKey
	appID        string
	keyID        []byte
	attestation  []byte
}

func digest(parts ...[]byte) []byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

// A lifetime is when a certificate starts and ends, from now.
type lifetime struct{ from, to time.Duration }

const day = 24 * time.Hour

var usual = lifetime{-30 * day, 30 * day}

func certificate(
	t testing.TB, name string, key crypto.PublicKey, issuer string, issuerKey crypto.Signer,
	isAuthority bool, lifetime lifetime, extensions ...pkix.Extension,
) []byte {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(lifetime.from),
		NotAfter:              time.Now().Add(lifetime.to),
		BasicConstraintsValid: isAuthority,
		IsCA:                  isAuthority,
		ExtraExtensions:       extensions,
	}
	// Only the issuer's name is taken from the parent.
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: issuer}}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func encodePEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func extension(oid asn1.ObjectIdentifier, value []byte) pkix.Extension {
	return pkix.Extension{Id: oid, Value: value}
}

func must[Value any](t testing.TB) func(Value, error) Value {
	return func(value Value, err error) Value {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

// Serial is the made-up YubiKey's serial number.
const Serial = 12345678

// A YubiKey is a made-up one, on firmware 5.7.1, with a key in slot 9A
// whose PIN policy is once and whose touch policy is cached, and an
// authority of its own standing in for Yubico.
type YubiKey struct {
	t testing.TB
	// Key is the key in slot 9A.
	Key crypto.Signer
	// CA is the made-up Yubico authority, in PEM.
	CA []byte
	// F9 is the certificate in slot F9, which signs attestations.
	F9    *x509.Certificate
	f9Key *rsa.PrivateKey
}

// NewYubiKey makes a YubiKey that holds key in slot 9A.
func NewYubiKey(t testing.TB, key crypto.Signer) *YubiKey {
	t.Helper()
	yubico := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))
	f9 := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))
	return &YubiKey{
		t:   t,
		Key: key,
		CA:  encodePEM(certificate(t, "Made-up Yubico PIV Root", yubico.Public(), "Made-up Yubico PIV Root", yubico, true, usual)),
		F9: must[*x509.Certificate](t)(x509.ParseCertificate(
			certificate(t, "Yubico PIV Attestation", f9.Public(), "Made-up Yubico PIV Root", yubico, true, usual))),
		f9Key: f9,
	}
}

// Attest is the YubiKey's attestation of slot 9A, with a serial number
// of its own each time.
func (yubiKey *YubiKey) Attest() *x509.Certificate {
	t := yubiKey.t
	t.Helper()
	yubicoExtensions := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3}
	return must[*x509.Certificate](t)(x509.ParseCertificate(
		certificate(t, "YubiKey PIV Attestation 9a", yubiKey.Key.Public(), "Yubico PIV Attestation", yubiKey.f9Key, false, usual,
			extension(append(yubicoExtensions[:8:8], 3), []byte{5, 7, 1}),
			extension(append(yubicoExtensions[:8:8], 7), must[[]byte](t)(asn1.Marshal(Serial))),
			extension(append(yubicoExtensions[:8:8], 8), []byte{2, 3}),
		)))
}

// AttestationFile is a new attestation as a request holds it: the
// key's certificate, then the one from slot F9.
func (yubiKey *YubiKey) AttestationFile() []byte {
	return append(encodePEM(yubiKey.Attest().Raw), encodePEM(yubiKey.F9.Raw)...)
}

// Make makes a request for slot 9A of YubiKey 12345678, on firmware
// 5.7.1, with a PIN policy of once and a touch policy of cached.
func Make(t testing.TB, spec Spec) *Request {
	t.Helper()
	if spec.AppID == "" {
		spec.AppID = AppID
	}
	if spec.Key == nil {
		spec.Key = must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	}
	request := &Request{Name: "yubikey-12345678-9A", appID: spec.AppID}

	// Yubico's side: a YubiKey whose authority is made up, and its
	// attestation of the slot.
	yubiKey := NewYubiKey(t, spec.Key)
	request.YubiKey = yubiKey
	request.YubicoCA = yubiKey.CA
	request.Attestation = yubiKey.AttestationFile()
	key := must[ssh.PublicKey](t)(ssh.NewPublicKey(spec.Key.Public()))
	line := ssh.MarshalAuthorizedKey(key)
	request.PublicKey = append(line[:len(line)-1], " Authentication 9A (YubiKey 12345678)\n"...)
	if spec.NoAppAttest {
		return request
	}

	// Apple's side: a root, an intermediate, and the App Attest
	// key's certificate.
	root := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	intermediate := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	request.AppAttestKey = must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	point := must[[]byte](t)(request.AppAttestKey.PublicKey.Bytes())
	request.keyID = digest(point)
	aaguid := append([]byte("appattest"), make([]byte, 7)...)
	if spec.Development {
		aaguid = []byte("appattestdevelop")
	}
	authenticatorData := digest([]byte(spec.AppID))
	authenticatorData = append(authenticatorData, 0x40, 0, 0, 0, 0)
	authenticatorData = append(authenticatorData, aaguid...)
	authenticatorData = binary.BigEndian.AppendUint16(authenticatorData, uint16(len(request.keyID)))
	authenticatorData = append(authenticatorData, request.keyID...)
	authenticatorData = append(authenticatorData, "\xa5a made-up COSE key"...)
	nonce := digest(authenticatorData, digest([]byte("cayk-appattest-key-v1")))
	credentialLifetime := lifetime{-day, 2 * day}
	if spec.KeyCertificateExpired {
		credentialLifetime = lifetime{-10 * day, -7 * day}
	}
	credential := certificate(t, "App Attest key", request.AppAttestKey.Public(), "Made-up Apple CA 1", intermediate, false,
		credentialLifetime,
		extension(asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}, append([]byte{0x30, 0x24, 0xA1, 0x22, 0x04, 0x20}, nonce...)),
	)
	request.AppleRoot = encodePEM(certificate(t, "Made-up Apple Root", root.Public(), "Made-up Apple Root", root, true, usual))
	request.attestation = must[[]byte](t)(cbor.Marshal(map[string]any{
		"fmt": "apple-appattest",
		"attStmt": map[string]any{
			"x5c": [][]byte{
				credential,
				certificate(t, "Made-up Apple CA 1", intermediate.Public(), "Made-up Apple Root", root, true, usual),
			},
			"receipt": make([]byte, 2000),
		},
		"authData": authenticatorData,
	}))
	request.Assert(t, 7)
	return request
}

// Assert makes the App Attest file again, with an assertion over the
// attestation file as it is now and the given counter.
func (request *Request) Assert(t testing.TB, counter uint32) {
	t.Helper()
	authenticatorData := append(digest([]byte(request.appID)), 0)
	authenticatorData = binary.BigEndian.AppendUint32(authenticatorData, counter)
	signed := digest(authenticatorData, digest(request.Attestation))
	signature := must[[]byte](t)(ecdsa.SignASN1(rand.Reader, request.AppAttestKey, digest(signed)))
	assertion := must[[]byte](t)(cbor.Marshal(map[string]any{
		"signature":         signature,
		"authenticatorData": authenticatorData,
	}))
	file := must[[]byte](t)(json.MarshalIndent(map[string]string{
		"keyId":             base64.StdEncoding.EncodeToString(request.keyID),
		"attestationObject": base64.StdEncoding.EncodeToString(request.attestation),
		"assertionObject":   base64.StdEncoding.EncodeToString(assertion),
	}, "", "  "))
	request.AppAttest = append(file, '\n')
}

// Write saves the request as a zip archive in folder, with the made-up
// authorities beside it as yubico-ca.pem and apple-root.pem, and
// returns the archive's path.
func (request *Request) Write(t testing.TB, folder string) string {
	t.Helper()
	archive := filepath.Join(folder, request.Name+".zip")
	file := must[*os.File](t)(os.Create(archive))
	writer := zip.NewWriter(file)
	for name, contents := range map[string][]byte{
		request.Name + ".pub":             request.PublicKey,
		request.Name + "-attestation.pem": request.Attestation,
		request.Name + "-appattest.json":  request.AppAttest,
	} {
		if contents == nil {
			continue
		}
		entry := must[io.Writer](t)(writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store}))
		must[int](t)(entry.Write(contents))
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{"yubico-ca.pem": request.YubicoCA, "apple-root.pem": request.AppleRoot} {
		if contents == nil {
			continue
		}
		if err := os.WriteFile(filepath.Join(folder, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return archive
}
