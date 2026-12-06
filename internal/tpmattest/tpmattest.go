// Package tpmattest is what a TPM is asked for a certificate request
// and its wrapped certificate: its endorsement key and that key's
// certificate, an attestation key beside it, that key's certification
// of the key the request is for, and the key in a credential. cayk host
// asks it for a host's key, and cayk user --tpm for a user's.
// hostrequest is the files, and the authority's half.
package tpmattest

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// Of the keys a request takes, only the one it is for is kept, in a
// file, as tpmkey has it. The endorsement key and the attestation key are
// primary keys, which a TPM makes the same from the same template for
// as long as the seed of their hierarchy lasts, so each run makes them
// again.

// An EndorsementKind is one of the two endorsement keys the TCG gives a
// template for, and where a TPM keeps the certificate for it.
type EndorsementKind struct {
	Description string
	Template    tpm2.TPMTPublic
	Certificate tpm2.TPMHandle
}

// The two kinds. ECC comes first, since a TPM makes that key sooner.
var (
	ECCEndorsement = &EndorsementKind{"ECC P-256", tpm2.ECCEKTemplate, 0x01c0000a}
	RSAEndorsement = &EndorsementKind{"RSA 2048", tpm2.RSAEKTemplate, 0x01c00002}
)

// AttestationTemplate is the attestation key: ECDSA on P-256, restricted, so that it signs
// only what its TPM made. It is made in the endorsement hierarchy,
// beside the endorsement key, whose word it stands in for.
var AttestationTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Restricted:          true,
		SignEncrypt:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
	Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
	}),
}

// EndorsementKey has the TPM make its endorsement key of a kind.
func EndorsementKey(tpm transport.TPM, kind *EndorsementKind) (*tpmkey.Key, error) {
	key, err := tpmkey.Primary(tpm, tpm2.TPMRHEndorsement, kind.Template)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make its %s endorsement key: %v", kind.Description, err)
	}
	return key, nil
}

// AttestationKey has the TPM make the attestation key.
func AttestationKey(tpm transport.TPM) (*tpmkey.Key, error) {
	key, err := tpmkey.Primary(tpm, tpm2.TPMRHEndorsement, AttestationTemplate)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make the attestation key: %v", err)
	}
	return key, nil
}

// The most that is read from an NV index at a time, which every TPM
// allows.
const nvChunk = 512

func readNV(tpm transport.TPM, index tpm2.TPMHandle) ([]byte, error) {
	read, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	public, err := read.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	var contents []byte
	for len(contents) < int(public.DataSize) {
		size := min(int(public.DataSize)-len(contents), nvChunk)
		chunk, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: index, Name: read.NVName, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: read.NVName},
			Size:       uint16(size),
			Offset:     uint16(len(contents)),
		}.Execute(tpm)
		if err != nil {
			return nil, err
		}
		if len(chunk.Data.Buffer) == 0 {
			return nil, errors.New("the TPM returned nothing")
		}
		contents = append(contents, chunk.Data.Buffer...)
	}
	return contents, nil
}

// HeldEndorsement gives the endorsement key the TPM holds a
// certificate for, and that certificate. An index is often larger than
// its certificate, and padded.
func HeldEndorsement(tpm transport.TPM) (*EndorsementKind, *x509.Certificate, error) {
	for _, kind := range []*EndorsementKind{ECCEndorsement, RSAEndorsement} {
		contents, err := readNV(tpm, kind.Certificate)
		if errors.Is(err, tpm2.TPMRCHandle) {
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the endorsement key's certificate can't be read from the TPM: %v", err)
		}
		var der asn1.RawValue
		if _, err := asn1.Unmarshal(contents, &der); err != nil {
			return nil, nil, fmt.Errorf("what the TPM holds as its endorsement key's certificate is not one: %v", err)
		}
		certificate, err := x509.ParseCertificate(der.FullBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("what the TPM holds as its endorsement key's certificate is not one: %v", err)
		}
		return kind, certificate, nil
	}
	return nil, nil, errors.New("the TPM holds no certificate for an endorsement key, so --ek-cert must name one from its maker")
}

// RSASecretSize is the size of the secret in a credential for the RSA endorsement key,
// which is that of its modulus. One for the ECC key holds a point on
// P-256, which is smaller.
const RSASecretSize = 256

// Certify has the attestation key certify a key, and returns the
// request's certification.
func Certify(tpm transport.TPM, key *tpmkey.Key, attestation *tpmkey.Key, qualifying []byte) ([]byte, error) {
	certified, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: attestation.Handle, Name: attestation.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not certify the key: %v", err)
	}
	return hostrequest.JoinCertification(certified.CertifyInfo.Bytes(), certified.Signature), nil
}

// Activate has the TPM give up the key in a credential, which it does
// only if the credential was made for this endorsement key and names
// this attestation key.
func Activate(tpm transport.TPM, endorsement, attestation *tpmkey.Key, idObject, secret []byte) ([]byte, error) {
	// The endorsement key is used by policy: that the endorsement
	// hierarchy's authorization is known.
	policy := tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(tpm transport.TPM, session tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
		_, err := tpm2.PolicySecret{
			AuthHandle:    tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
			PolicySession: session,
			NonceTPM:      nonce,
		}.Execute(tpm)
		return err
	})
	activated, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: attestation.Handle, Name: attestation.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle:      tpm2.AuthHandle{Handle: endorsement.Handle, Name: endorsement.Name, Auth: policy},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idObject},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: secret},
	}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	return activated.CertInfo.Buffer, nil
}

// ReadCertificates reads a file of certificates in PEM, or of one in
// DER, as a TPM's maker gives out an endorsement key's certificate.
func ReadCertificates(path string) ([]*x509.Certificate, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if certificate, err := x509.ParseCertificate(contents); err == nil {
		return []*x509.Certificate{certificate}, nil
	}
	return certs.Parse(contents)
}

// A Made request is a request, with what there is to say of it.
type Made struct {
	Request *hostrequest.Request
	// Key is the key the request is for, as SSH has it.
	Key ssh.PublicKey
	// Kind is the endorsement key the request names, Fingerprint
	// that key's, and Certificate its certificate.
	Kind        *EndorsementKind
	Fingerprint string
	Certificate *x509.Certificate
}

// Request has the TPM make a request of a name for a key it generated.
// comment is what follows the key in the public key file, which the
// certification is made for too. certificates are the endorsement
// key's certificate and any of the authorities that issued it, as its
// maker gave them, or none for the certificate the TPM holds. A
// request whose name says it is a user's is certified as one.
func Request(tpm transport.TPM, stored *tpmkey.Stored, name, comment string, certificates []*x509.Certificate) (*Made, error) {
	// A certificate that was given says which endorsement key it is
	// for. Without one, it is the key the TPM holds a certificate
	// for.
	var kind *EndorsementKind
	if len(certificates) != 0 {
		public, err := hostrequest.EndorsementKey(certificates[0])
		if err != nil {
			return nil, err
		}
		kind = ECCEndorsement
		if public.Type == RSAEndorsement.Template.Type {
			kind = RSAEndorsement
		}
	} else {
		var held *x509.Certificate
		var err error
		if kind, held, err = HeldEndorsement(tpm); err != nil {
			return nil, err
		}
		certificates = []*x509.Certificate{held}
	}
	// A TPM has room for few keys at once, so the endorsement key,
	// which a request only names, is let go before the others are
	// loaded.
	endorsement, err := EndorsementKey(tpm, kind)
	if err != nil {
		return nil, err
	}
	endorsement.Flush(tpm)
	// The authority wraps the certificate for the key in this one,
	// so that must be the key this TPM makes again when the wrapped
	// certificate comes.
	if !hostrequest.SameKey(certificates[0], endorsement.Public) {
		return nil, fmt.Errorf("the endorsement key's certificate is for another key than the %s endorsement key this TPM makes from the standard template", kind.Description)
	}
	fingerprint, err := hostrequest.PublicFingerprint(endorsement.Public)
	if err != nil {
		return nil, err
	}

	key, err := tpmkey.Load(tpm, stored)
	if err != nil {
		return nil, err
	}
	defer key.Flush(tpm)
	attestation, err := AttestationKey(tpm)
	if err != nil {
		return nil, err
	}
	defer attestation.Flush(tpm)

	sshKey, err := hostrequest.SSHPublicKey(key.Public)
	if err != nil {
		return nil, fmt.Errorf("the key is of a kind SSH can't use: %v", err)
	}
	// One line, as ssh-keygen writes it, with its comment.
	publicKey := append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshKey), []byte("\n")), []byte(" "+comment+"\n")...)
	request := &hostrequest.Request{
		Name:        name,
		PublicKey:   publicKey,
		Key:         tpm2.Marshal(tpm2.New2B(*stored.Public)),
		Attestation: tpm2.Marshal(tpm2.New2B(*attestation.Public)),
	}
	if request.Certification, err = Certify(tpm, key, attestation, request.QualifyingData()); err != nil {
		return nil, err
	}
	var chain bytes.Buffer
	for _, certificate := range certificates {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	request.Endorsement = chain.Bytes()
	return &Made{Request: request, Key: sshKey, Kind: kind, Fingerprint: fingerprint, Certificate: certificates[0]}, nil
}

// Open has the TPM open a wrapped certificate, and returns the
// certificate as the authority wrote its file. The TPM does that only
// if the certificate was wrapped for its endorsement key and for the
// attestation key it makes beside it.
func Open(tpm transport.TPM, wrapped *hostrequest.WrappedCertificate) ([]byte, error) {
	idObject, secret, err := hostrequest.SplitCredential(wrapped.Credential)
	if err != nil {
		return nil, err
	}
	// The credential says which endorsement key it was made for.
	kind := ECCEndorsement
	if len(secret) == RSASecretSize {
		kind = RSAEndorsement
	}
	endorsement, err := EndorsementKey(tpm, kind)
	if err != nil {
		return nil, err
	}
	defer endorsement.Flush(tpm)
	attestation, err := AttestationKey(tpm)
	if err != nil {
		return nil, err
	}
	defer attestation.Flush(tpm)
	key, err := Activate(tpm, endorsement, attestation, idObject, secret)
	if err != nil {
		return nil, fmt.Errorf("the certificate was not wrapped for this TPM, which did not open it: %v", err)
	}
	return hostrequest.OpenCertificate(key, wrapped.Certificate)
}
