// Package hostrequesttest makes host certificate requests with no TPM,
// and opens their wrapped certificates as a TPM would, for the tests of
// a certificate authority.
//
// The keys of such a request are in memory, which is what a real
// request shows its keys are not. It verifies all the same, since the
// public areas say what a TPM's would.
package hostrequesttest

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
)

// A Host is a made-up host with a made-up TPM, and the request it
// makes.
type Host struct {
	// Name is the host's name, and the request is named "host-" and
	// that, or "tpm-" and that for a user's.
	Name string
	// Maker is the root that certifies the TPM's endorsement key.
	Maker *x509.Certificate
	// HostKey is the key the request is for.
	HostKey ssh.PublicKey
	// Request is the request, which a test may change before it is
	// written.
	Request *hostrequest.Request

	endorsement     *rsa.PrivateKey
	attestationName []byte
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

func eccPoint(key *ecdsa.PublicKey) tpm2.TPMUPublicID {
	return tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, 32))},
		Y: tpm2.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, 32))},
	})
}

// eccKey is the public area of a P-256 key that is fixed to its TPM and
// was generated there.
func eccKey(key *ecdsa.PublicKey, restricted bool) tpm2.TPMTPublic {
	public := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			Restricted:          restricted,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}),
		Unique:     eccPoint(key),
	}
	if restricted {
		public.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		})
	}
	return public
}

// Make makes a host of a name, with an RSA endorsement key that a new
// maker certifies, and its request.
func Make(t testing.TB, name string) *Host {
	t.Helper()
	return makeRequest(t, name, hostrequest.HostPrefix, name)
}

// MakeUser makes a machine of a name whose TPM has a user's key, as
// cayk user --tpm has one, and the user's request, with a comment.
func MakeUser(t testing.TB, name, comment string) *Host {
	t.Helper()
	return makeRequest(t, name, hostrequest.UserPrefix, comment)
}

func makeRequest(t testing.TB, name, prefix, comment string) *Host {
	t.Helper()
	host := &Host{Name: name}

	makerKey := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Made-up TPM Maker Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	host.Maker = must[*x509.Certificate](t)(x509.ParseCertificate(
		must[[]byte](t)(x509.CreateCertificate(rand.Reader, root, root, &makerKey.PublicKey, makerKey))))

	host.endorsement = must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(0x5eed),
		Subject:      pkix.Name{CommonName: "Made-up TPM"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	endorsement := must[[]byte](t)(x509.CreateCertificate(rand.Reader, leaf, host.Maker, &host.endorsement.PublicKey, makerKey))

	attestationKey := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	attestation := eccKey(&attestationKey.PublicKey, true)
	host.attestationName = must[*tpm2.TPM2BName](t)(tpm2.ObjectName(&attestation)).Buffer

	hostKey := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	hostPublic := eccKey(&hostKey.PublicKey, false)
	host.HostKey = must[ssh.PublicKey](t)(ssh.NewPublicKey(&hostKey.PublicKey))
	publicKey := append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(host.HostKey), []byte("\n")), " "+comment+"\n"...)
	host.Request = &hostrequest.Request{Name: prefix + name, PublicKey: publicKey}

	// The certification, as TPM2_Certify makes one.
	hostName := must[*tpm2.TPM2BName](t)(tpm2.ObjectName(&hostPublic))
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestCertify,
		ExtraData:       tpm2.TPM2BData{Buffer: host.Request.QualifyingData()},
		ClockInfo:       tpm2.TPMSClockInfo{Clock: 123456, ResetCount: 3, RestartCount: 1},
		FirmwareVersion: 0x0007003e,
		Attested:        tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *hostName, QualifiedName: *hostName}),
	})
	digest := sha256.Sum256(attest)
	r, s, err := ecdsa.Sign(rand.Reader, attestationKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	host.Request = &hostrequest.Request{
		Name:        prefix + name,
		PublicKey:   publicKey,
		Endorsement: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endorsement}),
		Key:         tpm2.Marshal(tpm2.New2B(hostPublic)),
		Attestation: tpm2.Marshal(tpm2.New2B(attestation)),
		Certification: hostrequest.JoinCertification(attest, tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgECDSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
				Hash:       tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
				SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
			}),
		}),
	}
	return host
}

// Write saves the request in a folder, with the maker's root beside it
// as tpm-maker.pem, and returns where the request is.
func (host *Host) Write(t testing.TB, folder string) string {
	t.Helper()
	maker := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: host.Maker.Raw})
	if err := os.WriteFile(filepath.Join(folder, "tpm-maker.pem"), maker, 0o644); err != nil {
		t.Fatal(err)
	}
	location := filepath.Join(folder, host.Request.Name+".zip")
	if err := host.Request.Write(location); err != nil {
		t.Fatal(err)
	}
	return location
}

// Open opens the wrapped certificate at a location as the host's TPM
// would, with TPM2_ActivateCredential for its endorsement key and
// attestation key, and returns the certificate.
func (host *Host) Open(location string) ([]byte, error) {
	wrapped, err := hostrequest.ReadWrappedCertificate(location)
	if err != nil {
		return nil, err
	}
	idObject, secret, err := hostrequest.SplitCredential(wrapped.Credential)
	if err != nil {
		return nil, err
	}
	key, err := activate(host.endorsement, host.attestationName, idObject, secret)
	if err != nil {
		return nil, err
	}
	return hostrequest.OpenCertificate(key, wrapped.Certificate)
}

// activate is TPM2_ActivateCredential for an RSA endorsement key of the
// standard template: the seed is decrypted with the key, and from it
// come the key that checks the credential, by name, and the key that
// decrypts it.
func activate(endorsement *rsa.PrivateKey, name, idObject, secret []byte) ([]byte, error) {
	seed, err := rsa.DecryptOAEP(sha256.New(), nil, endorsement, secret, []byte("IDENTITY\x00"))
	if err != nil {
		return nil, errors.New("the credential was made for another endorsement key")
	}
	if len(idObject) < 2+sha256.Size || idObject[0] != 0 || idObject[1] != sha256.Size {
		return nil, errors.New("the credential is not one")
	}
	integrity, encrypted := idObject[2:2+sha256.Size], idObject[2+sha256.Size:]
	check := hmac.New(sha256.New, tpm2.KDFa(crypto.SHA256, seed, "INTEGRITY", nil, nil, 256))
	check.Write(encrypted)
	check.Write(name)
	if !hmac.Equal(check.Sum(nil), integrity) {
		return nil, errors.New("the credential names another attestation key")
	}
	block, err := aes.NewCipher(tpm2.KDFa(crypto.SHA256, seed, "STORAGE", name, nil, 128))
	if err != nil {
		return nil, err
	}
	credential := make([]byte, len(encrypted))
	cipher.NewCFBDecrypter(block, make([]byte, block.BlockSize())).XORKeyStream(credential, encrypted)
	if len(credential) < 2 || int(credential[0])<<8|int(credential[1]) != len(credential)-2 {
		return nil, errors.New("the credential holds no key")
	}
	return credential[2:], nil
}
