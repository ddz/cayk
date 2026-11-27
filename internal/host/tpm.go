package host

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/ddz/cayk/internal/hostrequest"
)

// cayk host keeps nothing between a request and its reply. The
// endorsement key and the attestation key are both primary keys, which
// a TPM makes the same from the same template for as long as its
// endorsement seed lasts, so each run makes them again.

// A key is one that is loaded in the TPM.
type key struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	public *tpm2.TPMTPublic
}

func (key *key) flush(tpm transport.TPM) {
	tpm2.FlushContext{FlushHandle: key.handle}.Execute(tpm)
}

// An endorsementKind is one of the two endorsement keys the TCG gives a
// template for, and where a TPM keeps the certificate for it.
type endorsementKind struct {
	name, description string
	template          tpm2.TPMTPublic
	certificate       tpm2.TPMHandle
}

var (
	eccEndorsement = &endorsementKind{"ecc", "ECC P-256", tpm2.ECCEKTemplate, 0x01c0000a}
	rsaEndorsement = &endorsementKind{"rsa", "RSA 2048", tpm2.RSAEKTemplate, 0x01c00002}
)

// Where a TPM keeps the certificates of the authorities that issued its
// endorsement key's.
const (
	firstChainIndex tpm2.TPMHandle = 0x01c00100
	lastChainIndex  tpm2.TPMHandle = 0x01c001ff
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

// endorsementPrimary makes a primary key in the endorsement hierarchy,
// whose authorization is taken to be empty, as it is unless the host's
// owner set one.
func endorsementPrimary(tpm transport.TPM, template tpm2.TPMTPublic) (*key, error) {
	created, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(template),
	}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	public, err := created.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	return &key{handle: created.ObjectHandle, name: created.Name, public: public}, nil
}

func endorsementKey(tpm transport.TPM, kind *endorsementKind) (*key, error) {
	key, err := endorsementPrimary(tpm, kind.template)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make its %s endorsement key: %v", kind.description, err)
	}
	return key, nil
}

func attestationKey(tpm transport.TPM) (*key, error) {
	key, err := endorsementPrimary(tpm, attestationTemplate)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make the attestation key: %v", err)
	}
	return key, nil
}

// defined says whether the TPM has an NV index.
func defined(tpm transport.TPM, index tpm2.TPMHandle) (bool, error) {
	_, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, tpm2.TPMRCHandle):
		return false, nil
	default:
		return false, err
	}
}

// chooseEndorsement gives the endorsement key to use: the one named, or
// else the one the TPM holds a certificate for, ECC before RSA, since a
// TPM makes that one sooner.
func chooseEndorsement(tpm transport.TPM, named string) (*endorsementKind, error) {
	switch named {
	case eccEndorsement.name:
		return eccEndorsement, nil
	case rsaEndorsement.name:
		return rsaEndorsement, nil
	case "", "auto":
	default:
		return nil, usageError{fmt.Errorf("--ek is auto, ecc or rsa, not %q", named)}
	}
	for _, kind := range []*endorsementKind{eccEndorsement, rsaEndorsement} {
		has, err := defined(tpm, kind.certificate)
		if err != nil {
			return nil, fmt.Errorf("the TPM can't be asked for its endorsement key's certificate: %v", err)
		}
		if has {
			return kind, nil
		}
	}
	return nil, errors.New("the TPM holds no certificate for an endorsement key, so --ek must say which key to use")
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

// firstCertificate reads the certificate an NV index starts with. An
// index is often larger than its certificate, and padded.
func firstCertificate(contents []byte) (*x509.Certificate, error) {
	var der asn1.RawValue
	if _, err := asn1.Unmarshal(contents, &der); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der.FullBytes)
}

// endorsementCertificates reads the certificate the TPM holds for an
// endorsement key, and then those it holds of the authorities that
// issued it, which few TPMs do.
func endorsementCertificates(tpm transport.TPM, kind *endorsementKind) ([]*x509.Certificate, error) {
	contents, err := readNV(tpm, kind.certificate)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil, fmt.Errorf("the TPM holds no certificate for its %s endorsement key, so --ek-cert must name one from its maker", kind.description)
	}
	if err != nil {
		return nil, fmt.Errorf("the endorsement key's certificate can't be read from the TPM: %v", err)
	}
	certificate, err := firstCertificate(contents)
	if err != nil {
		return nil, fmt.Errorf("what the TPM holds as its endorsement key's certificate is not one: %v", err)
	}
	certificates := []*x509.Certificate{certificate}

	handles, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      uint32(firstChainIndex),
		PropertyCount: uint32(lastChainIndex - firstChainIndex + 1),
	}.Execute(tpm)
	if err != nil {
		return certificates, nil
	}
	list, err := handles.CapabilityData.Data.Handles()
	if err != nil {
		return certificates, nil
	}
	for _, index := range list.Handle {
		if index < firstChainIndex || index > lastChainIndex {
			continue
		}
		// The chain is a help to the authority, which may hold
		// these already.
		contents, err := readNV(tpm, index)
		if err != nil {
			continue
		}
		for len(contents) != 0 {
			var der asn1.RawValue
			rest, err := asn1.Unmarshal(contents, &der)
			if err != nil {
				break
			}
			if issuer, err := x509.ParseCertificate(der.FullBytes); err == nil {
				certificates = append(certificates, issuer)
			}
			contents = rest
		}
	}
	return certificates, nil
}

// loadHostKey loads the host key under its parent, the primary key of
// its tpm2-pkcs11 token.
func loadHostKey(tpm transport.TPM, exported *exportedKey) (*key, error) {
	parent, err := tpm2.ReadPublic{ObjectHandle: exported.parent}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM has no key at 0x%08x, where the token's primary key should be: %v", uint32(exported.parent), err)
	}
	if exported.parentName != nil && !bytes.Equal(exported.parentName, parent.Name.Buffer) {
		return nil, fmt.Errorf("the key at 0x%08x is not the token's primary key", uint32(exported.parent))
	}
	contents, err := unwrap2B(exported.public)
	if err != nil {
		return nil, errors.New("the exported public area is not a TPM2B_PUBLIC")
	}
	public, err := tpm2.Unmarshal[tpm2.TPMTPublic](contents)
	if err != nil {
		return nil, fmt.Errorf("the exported public area can't be read: %v", err)
	}
	private, err := unwrap2B(exported.private)
	if err != nil {
		return nil, errors.New("the exported private area is not a TPM2B_PRIVATE")
	}
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: exported.parent, Name: parent.Name, Auth: tpm2.PasswordAuth(exported.parentAuth)},
		InPrivate:    tpm2.TPM2BPrivate{Buffer: private},
		InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](contents),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not load the host key: %v", err)
	}
	return &key{handle: loaded.ObjectHandle, name: loaded.Name, public: public}, nil
}

// marshalPublic gives a key's public area as a TPM2B_PUBLIC, which is
// how tpm2-tools keeps one.
func marshalPublic(key *key) []byte {
	return tpm2.Marshal(tpm2.New2B(*key.public))
}

// unwrap2B gives what a file holding one TPM2B holds.
func unwrap2B(file []byte) ([]byte, error) {
	if len(file) < 2 || int(file[0])<<8|int(file[1]) != len(file)-2 {
		return nil, errors.New("not a TPM2B")
	}
	return file[2:], nil
}

// certify has the attestation key certify the host key, which takes the
// host key's own authorization, and returns the request's
// certification.
func certify(tpm transport.TPM, hostKey *key, auth []byte, attestation *key, qualifying []byte) ([]byte, error) {
	certified, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: hostKey.handle, Name: hostKey.name, Auth: tpm2.PasswordAuth(auth)},
		SignHandle:     tpm2.AuthHandle{Handle: attestation.handle, Name: attestation.name, Auth: tpm2.PasswordAuth(nil)},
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
func activate(tpm transport.TPM, endorsement, attestation *key, idObject, secret []byte) ([]byte, error) {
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
		ActivateHandle: tpm2.AuthHandle{Handle: attestation.handle, Name: attestation.name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle:      tpm2.AuthHandle{Handle: endorsement.handle, Name: endorsement.name, Auth: policy},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idObject},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: secret},
	}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	return activated.CertInfo.Buffer, nil
}
