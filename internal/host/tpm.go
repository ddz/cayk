package host

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// Of the keys cayk host uses, only the host key is kept, in a file, as
// tpmkey has it. The endorsement key and the attestation key are
// primary keys, which a TPM makes the same from the same template for
// as long as the seed of their hierarchy lasts, so each run makes them
// again.

// An endorsementKind is one of the two endorsement keys the TCG gives a
// template for, and where a TPM keeps the certificate for it.
type endorsementKind struct {
	description string
	template    tpm2.TPMTPublic
	certificate tpm2.TPMHandle
}

// ECC comes first, since a TPM makes that key sooner.
var (
	eccEndorsement = &endorsementKind{"ECC P-256", tpm2.ECCEKTemplate, 0x01c0000a}
	rsaEndorsement = &endorsementKind{"RSA 2048", tpm2.RSAEKTemplate, 0x01c00002}
)

// The attestation key: ECDSA on P-256, restricted, so that it signs
// only what its TPM made. It is made in the endorsement hierarchy,
// beside the endorsement key, whose word it stands in for.
var attestationTemplate = tpm2.TPMTPublic{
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

func endorsementKey(tpm transport.TPM, kind *endorsementKind) (*tpmkey.Key, error) {
	key, err := tpmkey.Primary(tpm, tpm2.TPMRHEndorsement, kind.template)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make its %s endorsement key: %v", kind.description, err)
	}
	return key, nil
}

func attestationKey(tpm transport.TPM) (*tpmkey.Key, error) {
	key, err := tpmkey.Primary(tpm, tpm2.TPMRHEndorsement, attestationTemplate)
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

// heldEndorsement gives the endorsement key the TPM holds a
// certificate for, and that certificate. An index is often larger than
// its certificate, and padded.
func heldEndorsement(tpm transport.TPM) (*endorsementKind, *x509.Certificate, error) {
	for _, kind := range []*endorsementKind{eccEndorsement, rsaEndorsement} {
		contents, err := readNV(tpm, kind.certificate)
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

// The size of the secret in a credential for the RSA endorsement key,
// which is that of its modulus. One for the ECC key holds a point on
// P-256, which is smaller.
const rsaSecretSize = 256

// certify has the attestation key certify the host key, and returns the
// request's certification.
func certify(tpm transport.TPM, hostKey *tpmkey.Key, attestation *tpmkey.Key, qualifying []byte) ([]byte, error) {
	certified, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: hostKey.Handle, Name: hostKey.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: attestation.Handle, Name: attestation.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: qualifying},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not certify the host key: %v", err)
	}
	return hostrequest.JoinCertification(certified.CertifyInfo.Bytes(), certified.Signature), nil
}

// activate has the TPM give up the key in a credential, which it does
// only if the credential was made for this endorsement key and names
// this attestation key.
func activate(tpm transport.TPM, endorsement, attestation *tpmkey.Key, idObject, secret []byte) ([]byte, error) {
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
