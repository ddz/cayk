// Package hostrequest is the certificate request a host makes for an
// SSH host key in its TPM, and the wrapped certificate a certificate
// authority answers it with. A user's request for a key in a TPM, which
// cayk user --tpm makes, is the same but for its name and what it is
// certified as.
//
// A request is five files in a zip archive: the SSH public key, the
// certificate of the TPM's endorsement key, the public areas of the
// host key and of an attestation key, and that attestation key's
// certification of the host key. A wrapped certificate is two: the host
// certificate, encrypted, and a credential that only the request's TPM
// can turn into the key that decrypts it.
// docs/host-certificate-request.md describes both.
//
// cayk host and cayk user --tpm make requests and open wrapped
// certificates, with tpmattest. Verify and Wrap are the authority's
// half.
package hostrequest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/go-tpm/tpm2"

	"github.com/ddz/cayk/internal/archive"
)

// What a request's files end with, after the name they share, as in
// "host-web1.pub".
const (
	PublicKeySuffix     = ".pub"
	EndorsementSuffix   = "-ek.pem"
	KeySuffix           = "-key.tpm"
	AttestationSuffix   = "-ak.tpm"
	CertificationSuffix = "-certify.tpm"
)

// What a wrapped certificate's files end with.
const (
	CredentialSuffix  = "-credential.tpm"
	CertificateSuffix = "-cert.enc"
)

// WrappedCertificateSuffix is what a wrapped certificate's archive ends
// with, after the request's name.
const WrappedCertificateSuffix = "-cert.zip"

const (
	// What the certification's qualifying data is a hash of, before
	// the public key file.
	qualifyingContext = "cayk-request-v1"
	// The same for a user's request.
	userQualifyingContext = "cayk-user-request-v1"
	// The additional data the certificate is encrypted with.
	wrapContext = "cayk-certificate-v1"
)

// KeySize is the size of the key a wrapped certificate is encrypted
// with, which is as much as a credential for an endorsement key that
// names with SHA-256 holds.
const KeySize = 32

// A Request is a request's five files, as they are in the archive.
type Request struct {
	// Name is the public key file's name without ".pub", as in
	// "host-web1".
	Name string
	// PublicKey is the SSH public key, one line as ssh-keygen
	// writes it.
	PublicKey []byte
	// Endorsement is the endorsement key's certificate in PEM, then
	// any certificates the TPM holds of the authorities that issued
	// it.
	Endorsement []byte
	// Key and Attestation are the host key's and the attestation
	// key's public areas, each a TPM2B_PUBLIC.
	Key, Attestation []byte
	// Certification is what TPM2_Certify returned: a TPM2B_ATTEST,
	// then a TPMT_SIGNATURE.
	Certification []byte
}

// A WrappedCertificate is a wrapped certificate's two files.
type WrappedCertificate struct {
	// Name is the request's.
	Name string
	// Credential is what TPM2_MakeCredential makes: a
	// TPM2B_ID_OBJECT, then a TPM2B_ENCRYPTED_SECRET.
	Credential []byte
	// Certificate is the host certificate, sealed with the key in
	// the credential.
	Certificate []byte
}

// What a request's name starts with says whose key it is for: a
// host's, as in "host-web1", or a user's, as in "tpm-alice-laptop", which is
// a key in the TPM of the machine a user works at. The authority signs
// a host's certificate for the one and a user's for the other.
const (
	HostPrefix = "host-"
	UserPrefix = "tpm-"
)

// ForUser says whether the request is for a user's key, by its name.
func (request *Request) ForUser() bool {
	return strings.HasPrefix(request.Name, UserPrefix)
}

// QualifyingData is what the request's certification carries as its
// qualifying data, which ties it to the public key file and so to the
// comment in it, and to whose key the request says it is for: a
// request that is renamed from a host's to a user's, or back, is no
// longer the one its TPM certified.
func (request *Request) QualifyingData() []byte {
	if request.ForUser() {
		return qualifyingData(userQualifyingContext, request.PublicKey)
	}
	return QualifyingData(request.PublicKey)
}

// QualifyingData is the qualifying data of a host's request with the
// given public key file.
func QualifyingData(publicKeyFile []byte) []byte {
	return qualifyingData(qualifyingContext, publicKeyFile)
}

func qualifyingData(context string, publicKeyFile []byte) []byte {
	hash := sha256.New()
	hash.Write([]byte(context))
	hash.Write([]byte{0})
	hash.Write(publicKeyFile)
	return hash.Sum(nil)
}

// Fingerprint names a public key by the SHA-256 of its
// SubjectPublicKeyInfo, written as ssh-keygen writes a key's
// fingerprint.
func Fingerprint(subjectPublicKeyInfo []byte) string {
	sum := sha256.Sum256(subjectPublicKeyInfo)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Write saves the request as an archive at location, its files stored
// without compression.
func (request *Request) Write(location string) error {
	return archive.Write(location, map[string][]byte{
		request.Name + PublicKeySuffix:     request.PublicKey,
		request.Name + EndorsementSuffix:   request.Endorsement,
		request.Name + KeySuffix:           request.Key,
		request.Name + AttestationSuffix:   request.Attestation,
		request.Name + CertificationSuffix: request.Certification,
	})
}

// Read reads a request from the archive at location.
func Read(location string) (*Request, error) {
	files, err := archive.Read(location)
	if err != nil {
		return nil, err
	}
	request := &Request{}
	name, contents, err := archive.Only(files, "public key (.pub)", PublicKeySuffix)
	if err != nil {
		return nil, err
	}
	request.Name, request.PublicKey = strings.TrimSuffix(name, PublicKeySuffix), contents
	for _, part := range []struct {
		what, suffix string
		into         *[]byte
	}{
		{"endorsement key certificate (-ek.pem)", EndorsementSuffix, &request.Endorsement},
		{"host key public area (-key.tpm)", KeySuffix, &request.Key},
		{"attestation key public area (-ak.tpm)", AttestationSuffix, &request.Attestation},
		{"certification (-certify.tpm)", CertificationSuffix, &request.Certification},
	} {
		if _, *part.into, err = archive.Only(files, part.what, part.suffix); err != nil {
			return nil, err
		}
	}
	return request, nil
}

// Write saves the wrapped certificate as an archive at location.
func (wrapped *WrappedCertificate) Write(location string) error {
	return archive.Write(location, map[string][]byte{
		wrapped.Name + CredentialSuffix:  wrapped.Credential,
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
	name, contents, err := archive.Only(files, "credential (-credential.tpm)", CredentialSuffix)
	if err != nil {
		return nil, err
	}
	wrapped.Name, wrapped.Credential = strings.TrimSuffix(name, CredentialSuffix), contents
	if _, wrapped.Certificate, err = archive.Only(files, "encrypted certificate (-cert.enc)", CertificateSuffix); err != nil {
		return nil, err
	}
	return wrapped, nil
}

// SplitCredential gives the two parts of a wrapped certificate's
// credential as TPM2_ActivateCredential takes them: the contents of
// the TPM2B_ID_OBJECT and of the TPM2B_ENCRYPTED_SECRET.
func SplitCredential(credential []byte) (idObject, secret []byte, err error) {
	idObject, rest, err := sized(credential)
	if err == nil {
		secret, rest, err = sized(rest)
	}
	if err != nil || len(rest) != 0 {
		return nil, nil, errors.New("the credential is not a TPM2B_ID_OBJECT and a TPM2B_ENCRYPTED_SECRET")
	}
	return idObject, secret, nil
}

func joinCredential(idObject, secret []byte) []byte {
	return append(withSize(idObject), withSize(secret)...)
}

// SplitCertification gives the two parts of a request's certification:
// the contents of the TPM2B_ATTEST, and the TPMT_SIGNATURE.
func SplitCertification(certification []byte) (attest, signature []byte, err error) {
	attest, signature, err = sized(certification)
	if err != nil || len(signature) == 0 {
		return nil, nil, errors.New("the certification is not a TPM2B_ATTEST and a TPMT_SIGNATURE")
	}
	return attest, signature, nil
}

// JoinCertification is what SplitCertification undoes.
func JoinCertification(attest []byte, signature tpm2.TPMTSignature) []byte {
	return append(withSize(attest), tpm2.Marshal(signature)...)
}

// sized reads what a TPM2B holds: two bytes of size, then that many
// bytes.
func sized(data []byte) (contents, rest []byte, err error) {
	if len(data) < 2 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	size := int(binary.BigEndian.Uint16(data))
	if len(data)-2 < size {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return data[2 : 2+size], data[2+size:], nil
}

func withSize(contents []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(contents))), contents...)
}

// seal encrypts a certificate with the key in a credential, which is
// used this once.
func seal(key, certificate []byte, random io.Reader) ([]byte, error) {
	aead, err := wrapCipher(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, certificate, []byte(wrapContext)), nil
}

// OpenCertificate decrypts a wrapped certificate with the key its
// credential held.
func OpenCertificate(key, sealed []byte) ([]byte, error) {
	aead, err := wrapCipher(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("the encrypted certificate is too short")
	}
	certificate, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(wrapContext))
	if err != nil {
		return nil, errors.New("the certificate does not decrypt with the key from the credential")
	}
	return certificate, nil
}

func wrapCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("the key from the credential is %d bytes, not %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
