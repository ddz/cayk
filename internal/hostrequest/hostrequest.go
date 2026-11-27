// Package hostrequest is the certificate request a host makes for an
// SSH host key in its TPM, and the reply a certificate authority makes
// to it.
//
// A request is five files in a zip archive: the SSH public key, the
// certificate of the TPM's endorsement key, the public areas of the
// host key and of an attestation key, and that attestation key's
// certification of the host key. A reply is two: the host certificate,
// encrypted, and a credential that only the request's TPM can turn into
// the key that decrypts it. docs/host-certificate-request.md describes
// both.
//
// cayk host makes requests and opens replies. Verify and Wrap are the
// authority's half.
package hostrequest

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/google/go-tpm/tpm2"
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

// What a reply's files end with.
const (
	CredentialSuffix  = "-credential.tpm"
	CertificateSuffix = "-cert.enc"
)

// ReplySuffix is what a reply's archive ends with, after the request's
// name.
const ReplySuffix = "-reply.zip"

const (
	// What the certification's qualifying data is a hash of, before
	// the public key file.
	qualifyingContext = "cayk-request-v1"
	// The additional data the certificate is encrypted with.
	replyContext = "cayk-reply-v1"
)

// KeySize is the size of the key a reply's certificate is encrypted
// with, which is as much as a credential for an endorsement key that
// names with SHA-256 holds.
const KeySize = 32

// No file of a request or reply comes near this.
const maxFileSize = 1 << 20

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

// A Reply is a reply's two files.
type Reply struct {
	// Name is the request's.
	Name string
	// Credential is what TPM2_MakeCredential makes: a
	// TPM2B_ID_OBJECT, then a TPM2B_ENCRYPTED_SECRET.
	Credential []byte
	// Certificate is the host certificate, sealed with the key in
	// the credential.
	Certificate []byte
}

// QualifyingData is what a request's certification carries as its
// qualifying data, which ties it to the public key file and so to the
// host name in that file's comment.
func QualifyingData(publicKeyFile []byte) []byte {
	hash := sha256.New()
	hash.Write([]byte(qualifyingContext))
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
	return writeArchive(location, []member{
		{request.Name + PublicKeySuffix, request.PublicKey},
		{request.Name + EndorsementSuffix, request.Endorsement},
		{request.Name + KeySuffix, request.Key},
		{request.Name + AttestationSuffix, request.Attestation},
		{request.Name + CertificationSuffix, request.Certification},
	})
}

// Read reads a request from the archive at location.
func Read(location string) (*Request, error) {
	files, err := readArchive(location)
	if err != nil {
		return nil, err
	}
	request := &Request{}
	name, contents, err := only(files, "public key (.pub)", PublicKeySuffix)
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
		if _, *part.into, err = only(files, part.what, part.suffix); err != nil {
			return nil, err
		}
	}
	return request, nil
}

// Write saves the reply as an archive at location.
func (reply *Reply) Write(location string) error {
	return writeArchive(location, []member{
		{reply.Name + CredentialSuffix, reply.Credential},
		{reply.Name + CertificateSuffix, reply.Certificate},
	})
}

// ReadReply reads a reply from the archive at location.
func ReadReply(location string) (*Reply, error) {
	files, err := readArchive(location)
	if err != nil {
		return nil, err
	}
	reply := &Reply{}
	name, contents, err := only(files, "credential (-credential.tpm)", CredentialSuffix)
	if err != nil {
		return nil, err
	}
	reply.Name, reply.Credential = strings.TrimSuffix(name, CredentialSuffix), contents
	if _, reply.Certificate, err = only(files, "encrypted certificate (-cert.enc)", CertificateSuffix); err != nil {
		return nil, err
	}
	return reply, nil
}

// SplitCredential gives the two parts of a reply's credential as
// TPM2_ActivateCredential takes them: the contents of the
// TPM2B_ID_OBJECT and of the TPM2B_ENCRYPTED_SECRET.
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

// seal encrypts a certificate with a reply's key, which is used this
// once.
func seal(key, certificate []byte, random io.Reader) ([]byte, error) {
	aead, err := replyCipher(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, certificate, []byte(replyContext)), nil
}

// OpenCertificate decrypts a reply's certificate with the key its
// credential held.
func OpenCertificate(key, sealed []byte) ([]byte, error) {
	aead, err := replyCipher(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("the encrypted certificate is too short")
	}
	certificate, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(replyContext))
	if err != nil {
		return nil, errors.New("the certificate does not decrypt with the key from the credential")
	}
	return certificate, nil
}

func replyCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("the key from the credential is %d bytes, not %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type member struct {
	name     string
	contents []byte
}

func writeArchive(location string, members []member) error {
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, member := range members {
		file, err := writer.CreateHeader(&zip.FileHeader{Name: member.name, Method: zip.Store})
		if err != nil {
			return err
		}
		if _, err := file.Write(member.contents); err != nil {
			return err
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return os.WriteFile(location, archive.Bytes(), 0o644)
}

func readArchive(location string) (map[string][]byte, error) {
	archive, err := zip.OpenReader(location)
	if err != nil {
		return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
	}
	defer archive.Close()
	files := map[string][]byte{}
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		name := path.Base(entry.Name)
		file, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
		}
		contents, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("%s can't be read: %v", name, err)
		}
		if len(contents) > maxFileSize {
			return nil, fmt.Errorf("%s is too large to be part of a request", name)
		}
		if _, twice := files[name]; twice {
			return nil, fmt.Errorf("the archive holds %s twice", name)
		}
		files[name] = contents
	}
	return files, nil
}

func only(files map[string][]byte, what, suffix string) (string, []byte, error) {
	var found []string
	for name := range files {
		if strings.HasSuffix(name, suffix) {
			found = append(found, name)
		}
	}
	if len(found) != 1 {
		return "", nil, fmt.Errorf("expected one %s, found %d", what, len(found))
	}
	return found[0], files[found[0]], nil
}
